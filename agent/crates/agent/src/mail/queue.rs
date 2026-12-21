use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, Seek, SeekFrom},
    os::{
        fd::OwnedFd,
        unix::{fs::MetadataExt, net::UnixStream, process::ExitStatusExt},
    },
    path::Path,
    process::Output,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, MailQueue, QueueAction},
};
use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{
    command::Command,
    fs_root::FsRoot,
    operations::{Operations, timed_out},
};

use super::conflict;

const SPOOL: &str = "/var/spool/postfix";
const LIST_LIMIT: usize = 100;
const RECIPIENT_PREVIEW: usize = 10;
const LOCATION_BYTES: usize = 1024;
const HEADER_BYTES: usize = 32 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
const SCAN_TIMEOUT: Duration = Duration::from_secs(20);
const POSTSUPER: &str = "/usr/sbin/postsuper";

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Queue {
    Active,
    Deferred,
    Hold,
    Incoming,
    #[serde(other)]
    Other,
}

impl Queue {
    fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deferred => "deferred",
            Self::Hold => "hold",
            Self::Incoming => "incoming",
            Self::Other => "",
        }
    }
}

// Only the fields used by the panel are decoded. Postfix can add fields
// to its JSON listing without changing the agent protocol.
#[derive(Deserialize)]
struct Recipient {
    address: String,
    delay_reason: Option<String>,
}

struct Recipients {
    preview: Vec<Recipient>,
    count: usize,
}

impl<'de> Deserialize<'de> for Recipients {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Preview;

        impl<'de> Visitor<'de> for Preview {
            type Value = Recipients;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a Postfix recipient list")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Recipients, A::Error> {
                let mut preview = Vec::new();
                for _ in 0..RECIPIENT_PREVIEW {
                    let Some(recipient) = entries.next_element()? else {
                        return Ok(Recipients {
                            count: preview.len(),
                            preview,
                        });
                    };
                    preview.push(recipient);
                }
                let mut count = preview.len();
                while entries.next_element::<IgnoredAny>()?.is_some() {
                    count += 1;
                }
                Ok(Recipients { preview, count })
            }
        }

        deserializer.deserialize_seq(Preview)
    }
}

#[derive(Deserialize)]
struct Message {
    queue_id: String,
    queue_name: Queue,
    arrival_time: u64,
    message_size: u64,
    sender: String,
    recipients: Recipients,
}

impl Message {
    fn token(&self) -> Option<String> {
        // postcat reports this same envelope timestamp using UTC in the
        // cleared command environment.
        let arrival = time::OffsetDateTime::from_unix_timestamp(self.arrival_time.try_into().ok()?)
            .ok()?
            .format(time::macros::format_description!(
                "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]"
            ))
            .ok()?;
        Some(selection_token(
            &self.queue_id,
            self.queue_name,
            &arrival,
            self.message_size,
            &self.sender,
        ))
    }

    fn view(&self) -> Option<Value> {
        Some(json!({
            "id": self.queue_id,
            "queue": self.queue_name,
            "arrival_time": self.arrival_time,
            "size_bytes": self.message_size,
            "sender": display(&self.sender, 254),
            "recipient_count": self.recipients.count,
            "recipients": self.recipients.preview.iter().map(|recipient| json!({
                "address": display(&recipient.address, 254),
                "delay_reason": recipient.delay_reason.as_ref().map(|reason| display(reason, 250)),
            })).collect::<Vec<_>>(),
            "token": self.token()?,
        }))
    }
}

fn selection_token(id: &str, queue: Queue, arrival: &str, size: u64, sender: &str) -> String {
    // These envelope fields survive recipient delivery. Include the queue
    // so a moved message requires a fresh selection.
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    for field in [id, queue.name(), arrival, sender] {
        hash.update(&(field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.update(&size.to_be_bytes());
    data_encoding::HEXLOWER.encode(hash.finish().as_ref())
}

fn envelope_token(output: &[u8], id: &str, queue: Queue) -> Option<String> {
    let mut size = None;
    let mut arrival = None;
    for line in output.split_inclusive(|&byte| byte == b'\n') {
        let line = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
        if let Some(value) = line.strip_prefix("message_size: ") {
            size = value.split_whitespace().next()?.parse().ok();
        } else if let Some(value) = line.strip_prefix("message_arrival_time: ") {
            arrival = Some(value);
        } else if let Some(sender) = line.strip_prefix("sender: ") {
            return Some(selection_token(id, queue, arrival?, size?, sender));
        } else if line.starts_with("*** MESSAGE CONTENTS") {
            break;
        }
    }
    None
}

fn display(value: &str, count: usize) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(count)
        .collect()
}

fn command_error(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, message)
}

fn missing() -> ResponseError {
    ResponseError::new(
        ErrorCode::NotFound,
        "The queued message is no longer available",
    )
}

fn completed(output: &Output, stdout_limit: usize) -> bool {
    output.status.success()
        || output.stdout.len() == stdout_limit && output.status.signal() == Some(nix::libc::SIGKILL)
}

async fn capture(
    ops: &Operations,
    command: Command,
    deadline: Instant,
    failure: &str,
) -> Result<Output, ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    timeout_at(deadline, ops.runner.run(&command.clear_environment()))
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| command_error(failure))
}

async fn scan_queue<T: Send + 'static>(
    ops: &Operations,
    deadline: Instant,
    mut result: T,
    mut visit: impl FnMut(&mut T, Message) + Send + 'static,
) -> Result<T, ResponseError> {
    let failure = || command_error("Could not read the Postfix queue");
    let (reader, writer) = UnixStream::pair().map_err(|_| failure())?;
    let read = spawn_blocking(move || {
        // The socket bounds unread bytes. Decode one JSON object at a time
        // and retain at most the displayed recipients.
        let mut reader = BufReader::new(reader);
        let entries = serde_json::Deserializer::from_reader(&mut reader).into_iter::<Message>();
        for entry in entries {
            let message = entry?;
            if message.queue_name != Queue::Other && validate::valid_postfix_id(&message.queue_id) {
                visit(&mut result, message);
            }
        }
        Ok::<_, serde_json::Error>(result)
    });
    timeout_at(deadline, async {
        let command = Command::new("/usr/sbin/postqueue", SCAN_TIMEOUT)
            .args(["-j"])
            .with_output_file(File::from(OwnedFd::from(writer)))
            .clear_environment();
        let output = ops.runner.run(&command).await;
        drop(command); // Close our copy before waiting for EOF.
        let result = read.await.map_err(|_| failure())?.map_err(|_| failure())?;
        if !output.map_err(|_| failure())?.status.success() {
            return Err(failure());
        }
        Ok(result)
    })
    .await
    .map_err(|_| timed_out())?
}

fn queue_path<'a>(output: &'a [u8], id: &str) -> Option<(&'a str, &'a str)> {
    let path = std::str::from_utf8(output.split(|&byte| byte == b'\n').next()?)
        .ok()?
        .strip_prefix("*** ENVELOPE RECORDS ")?
        .strip_suffix(" ***")?;
    let (queue, name) = path.split_once('/')?;
    let mut components = name.split('/').peekable();
    while let Some(component) = components.next() {
        if components.peek().is_none() {
            if component != id {
                return None;
            }
        } else if component.len() != 1
            || !component
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'_')
        {
            return None;
        }
    }
    Some((queue, path))
}

fn pin_queue_file(fs: &FsRoot, path: &str) -> std::io::Result<File> {
    let spool = fs.trusted_directory(Path::new(SPOOL))?;
    let how = OpenHow::new()
        .flags(OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC)
        .resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_XDEV,
        );
    let file = File::from(openat2(&spool, path, how)?);
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular Postfix queue file"));
    }
    Ok(file)
}

async fn select_message(
    ops: &Operations,
    id: &str,
    token: &str,
    deadline: Instant,
) -> Result<(File, Queue), ResponseError> {
    let config = capture(
        ops,
        Command::new("/usr/sbin/postconf", TIMEOUT).args(["-h", "queue_directory"]),
        deadline,
        "Could not read the Postfix spool location",
    )
    .await?;
    if !config.status.success() {
        return Err(command_error("Could not read the Postfix spool location"));
    }
    if config.stdout.trim_ascii() != SPOOL.as_bytes() {
        return Err(conflict("Postfix is using a different spool directory"));
    }
    // Ask Postfix to resolve its current hashing layout. Accept only the
    // queue marker on the first line and independently confine the open.
    let location = capture(
        ops,
        Command::new("/usr/sbin/postcat", TIMEOUT)
            .args(["-q", "-e", id])
            .stdout_limit(LOCATION_BYTES)
            .stop_after_stdout_limit(),
        deadline,
        "Could not locate the queued message",
    )
    .await?;
    if !completed(&location, LOCATION_BYTES) && !location.stdout.is_empty() {
        return Err(command_error("Could not locate the queued message"));
    }
    let (queue, path) = queue_path(&location.stdout, id).ok_or_else(missing)?;
    let selected = match queue {
        "active" => Queue::Active,
        "deferred" => Queue::Deferred,
        "hold" => Queue::Hold,
        "incoming" => Queue::Incoming,
        _ => return Err(missing()),
    };
    let file = pin_queue_file(&ops.fs, path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            missing()
        } else {
            command_error("Could not open the queued message")
        }
    })?;
    // Short Postfix IDs include the inode. Keeping the descriptor open
    // prevents reuse of that inode while the selected command runs.
    let failure = "Could not read the queued message envelope";
    let envelope = capture(
        ops,
        Command::new("/usr/bin/env", TIMEOUT)
            .args(["TZ=UTC", "/usr/sbin/postcat", "-e"])
            .with_input_file(file.try_clone().map_err(|_| command_error(failure))?)
            .stdout_limit(HEADER_BYTES)
            .stop_after_stdout_limit(),
        deadline,
        failure,
    )
    .await?;
    if !completed(&envelope, HEADER_BYTES) {
        return Err(command_error(failure));
    }
    if envelope_token(&envelope.stdout, id, selected).as_deref() != Some(token) {
        return Err(conflict(
            "The queue entry changed. Refresh the queue and select it again",
        ));
    }
    (&file)
        .seek(SeekFrom::Start(0))
        .map_err(|_| command_error(failure))?;
    // Confirm the selected path still names the pinned file.
    let current = pin_queue_file(&ops.fs, path)
        .and_then(|file| file.metadata())
        .map_err(|_| missing())?;
    let pinned = file.metadata().map_err(|_| missing())?;
    if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
        return Err(missing());
    }
    Ok((file, selected))
}

async fn headers(ops: &Operations, file: File, deadline: Instant) -> Result<Value, ResponseError> {
    let failure = "Could not read queued message headers";
    let output = capture(
        ops,
        Command::new("/usr/sbin/postcat", TIMEOUT)
            .args(["-h"])
            .with_input_file(file)
            .stdout_limit(HEADER_BYTES)
            .stop_after_stdout_limit(),
        deadline,
        failure,
    )
    .await?;
    let truncated = output.stdout.len() == HEADER_BYTES;
    if !completed(&output, HEADER_BYTES) {
        return Err(command_error(failure));
    }
    let headers: String = String::from_utf8_lossy(&output.stdout)
        .chars()
        .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
        .collect();
    Ok(json!({"headers": headers, "truncated": truncated}))
}

async fn change(
    ops: &Operations,
    id: &str,
    operation: QueueAction,
    queue: Queue,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let (command, confirmation) = match operation {
        QueueAction::Retry if queue == Queue::Deferred => (
            Command::new("/usr/sbin/postqueue", TIMEOUT).args(["-i", id]),
            None,
        ),
        QueueAction::Delete => (
            Command::new(POSTSUPER, TIMEOUT).args(["-d", id, queue.name()]),
            Some("Deleted: 1 message"),
        ),
        QueueAction::Hold if queue != Queue::Hold => (
            Command::new(POSTSUPER, TIMEOUT).args(["-h", id, queue.name()]),
            Some("Placed on hold: 1 message"),
        ),
        QueueAction::Release if queue == Queue::Hold => (
            Command::new(POSTSUPER, TIMEOUT).args(["-H", id, queue.name()]),
            Some("Released from hold: 1 message"),
        ),
        _ => {
            return Err(conflict(
                "This action is unavailable for the selected queue",
            ));
        }
    };
    let failure = "The Postfix queue action could not be completed";
    let output = capture(ops, command, deadline, failure).await?;
    if !output.status.success() {
        return Err(command_error(failure));
    }
    if let Some(expected) = confirmation {
        // Postfix strips the directory from argv[0] in its stderr summary.
        let expected = format!("postsuper: {expected}");
        if !String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| line == expected)
        {
            return Err(conflict(
                "Postfix did not confirm a change to the selected message",
            ));
        }
    }
    Ok(json!({}))
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    match validate::mail_queue_params(params)? {
        MailQueue::List { after } => {
            // showq order is unspecified. Keep only the smallest IDs above
            // the cursor, regardless of their position in the stream.
            let mut page = scan_queue(ops, deadline, BTreeMap::new(), move |page, message| {
                if after.as_ref().is_none_or(|after| &message.queue_id > after)
                    && (page.len() <= LIST_LIMIT
                        || page
                            .last_key_value()
                            .is_some_and(|(last, _)| &message.queue_id < last))
                    && let Some(view) = message.view()
                {
                    page.insert(message.queue_id, view);
                    if page.len() > LIST_LIMIT + 1 {
                        page.pop_last();
                    }
                }
            })
            .await?;
            let next_cursor = if page.len() > LIST_LIMIT {
                page.pop_last();
                page.last_key_value().map(|(id, _)| id.clone())
            } else {
                None
            };
            Ok(json!({
                "messages": page.into_values().collect::<Vec<_>>(),
                "truncated": false,
                "next_cursor": next_cursor
            }))
        }
        MailQueue::SubmissionPending { id } => {
            let location = capture(
                ops,
                Command::new("/usr/sbin/postcat", TIMEOUT)
                    .args(["-q", "-e", &id])
                    .stdout_limit(LOCATION_BYTES)
                    .stop_after_stdout_limit(),
                deadline,
                "Could not verify the submission queue file",
            )
            .await?;
            let absent = format!("postcat: fatal: open queue file {id}: No such file or directory");
            // postcat searches the incoming directory too, including unfinished
            // cleanup files that the showq service intentionally skips.
            let missing = location.stdout.is_empty()
                && String::from_utf8_lossy(&location.stderr)
                    .lines()
                    .any(|line| line == absent);
            Ok(json!({"missing": missing}))
        }
        MailQueue::Headers { id, token } => {
            let (file, _) = select_message(ops, &id, &token, deadline).await?;
            headers(ops, file, deadline).await
        }
        MailQueue::Change {
            id,
            token,
            operation,
        } => {
            let (file, queue) = select_message(ops, &id, &token, deadline).await?;
            let result = change(ops, &id, operation, queue, deadline).await;
            drop(file);
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, future::Future, io, net::Shutdown, os::unix::fs::symlink, pin::Pin, sync::Arc};

    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::{
        command::{CommandRunner, test_support::FakeRunner},
        config_txn::RecoveryHealth,
    };

    const ID: &str = "YcbwG5TPMz2HNK";
    const ENVELOPE: &str = "*** ENVELOPE RECORDS stdin ***
message_size:            1043             145               1               0            1043               0
message_arrival_time: Tue Nov 14 22:13:20 2023
sender: sender@example.org
recipient: hidden@example.org
";

    struct QueueRunner(FakeRunner);

    impl QueueRunner {
        fn calls(&self) -> Vec<Command> {
            self.0.calls()
        }
    }

    impl CommandRunner for QueueRunner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let mut output = self.0.run(command).await?;
                if let Some(file) = command.output_file() {
                    let stream = UnixStream::from(OwnedFd::from(file.try_clone()?));
                    stream.set_nonblocking(true)?;
                    let mut stream = tokio::net::UnixStream::from_std(stream)?;
                    let written = stream.write_all(&std::mem::take(&mut output.stdout)).await;
                    // FakeRunner retains the command for assertions, including its writer fd.
                    stream.into_std()?.shutdown(Shutdown::Write)?;
                    if let Err(error) = written
                        && error.kind() != io::ErrorKind::BrokenPipe
                    {
                        return Err(error);
                    }
                }
                Ok(output)
            })
        }
    }

    fn result(stdout: &str, stderr: &str) -> std::io::Result<Output> {
        Ok(Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        })
    }

    fn entry(queue: &str) -> String {
        format!(
            "{}\n",
            json!({
                "queue_id": ID, "queue_name": queue, "arrival_time": 1_700_000_000_u64,
                "message_size": 1043, "sender": "sender@example.org",
                "recipients": [{"address": "target@hosted.example", "delay_reason": "Mail server unavailable"}],
                "forced_expire": false,
            })
        )
    }

    fn request(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn prepare(queue: &str) -> (tempfile::TempDir, String, String) {
        let root = tempfile::tempdir().unwrap();
        let path = format!("{queue}/A/{ID}");
        let spool = root.path().join(SPOOL.trim_start_matches('/'));
        fs::create_dir_all(spool.join(queue).join("A")).unwrap();
        fs::write(spool.join(&path), b"queue file fixture").unwrap();
        let location = format!("*** ENVELOPE RECORDS {path} ***\nrecipient: hidden@example.org\n");
        (root, path, location)
    }

    fn setup(
        root: &tempfile::TempDir,
        results: impl IntoIterator<Item = std::io::Result<Output>>,
    ) -> (Operations, Arc<QueueRunner>) {
        let runner = Arc::new(QueueRunner(FakeRunner::new(results)));
        let ops = Operations::new(
            FsRoot::new(root.path()).unwrap(),
            runner.clone(),
            RecoveryHealth::default(),
        );
        (ops, runner)
    }

    #[tokio::test]
    async fn lists_json_lines_and_reads_only_headers_from_the_pinned_queue_file() {
        let (root, _, location) = prepare("deferred");
        let queue = entry("deferred");
        let (ops, runner) = setup(
            &root,
            [
                result(&queue, ""),
                result("/var/spool/postfix\n", ""),
                result(&location, ""),
                result(ENVELOPE, ""),
                result("Subject: <Hello>\n\tcontinued\n", ""),
            ],
        );
        let deadline = Instant::now() + TIMEOUT;
        let listing = dispatch(&ops, &request(json!({"action":"list"})), deadline)
            .await
            .unwrap();
        let message = &listing["messages"][0];
        assert_eq!(message["recipients"][0]["address"], "target@hosted.example");
        let headers = dispatch(
            &ops,
            &request(json!({"action":"headers","id":ID,"token":message["token"]})),
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(headers["headers"], "Subject: <Hello>\n\tcontinued\n");
        assert!(!headers.to_string().contains("hidden@example.org"));
        assert_eq!(runner.calls()[0].args, ["-j"]);
        let calls = runner.calls();
        assert_eq!(calls[3].args, ["TZ=UTC", "/usr/sbin/postcat", "-e"]);
        assert_eq!(calls[4].args, ["-h"]);
        assert_eq!(calls[4].input_file().unwrap().metadata().unwrap().len(), 18);
    }

    #[tokio::test]
    async fn paginates_and_selects_messages_beyond_the_old_scan_limit() {
        let (root, _, location) = prepare("deferred");
        let mut queue = String::new();
        for index in (0..200).rev() {
            queue.push_str(&format!("{}\n", json!({
                "queue_id": format!("F{index:05}"), "queue_name": "deferred",
                "arrival_time": 1_700_000_000_u64, "message_size": 1043,
                "sender": "sender@example.org",
                "recipients": [{"address": "target@hosted.example", "delay_reason": "x".repeat(24_000)}],
            })));
        }
        assert!(queue.len() > 4 * 1024 * 1024);
        let mut large: Value = serde_json::from_str(&entry("deferred")).unwrap();
        large["recipients"] = json!(vec![
            json!({
                "address": "target@hosted.example", "delay_reason": "x".repeat(24_000)
            });
            200
        ]);
        let large = large.to_string();
        assert!(large.len() > 4 * 1024 * 1024);
        queue.push_str(&large);
        queue.push('\n');
        let (ops, runner) = setup(
            &root,
            [
                result(&queue, ""),
                result(&queue, ""),
                result(&queue, ""),
                result("/var/spool/postfix\n", ""),
                result(&location, ""),
                result(ENVELOPE, ""),
                result("Subject: Found\n", ""),
                result("/var/spool/postfix\n", ""),
                result(&location, ""),
                result(ENVELOPE, ""),
                result("", "postsuper: Deleted: 1 message\n"),
            ],
        );
        let deadline = Instant::now() + SCAN_TIMEOUT;
        let mut cursor = Value::Null;
        for (first, last) in [("F00000", "F00099"), ("F00100", "F00199")] {
            let page = dispatch(
                &ops,
                &request(json!({"action":"list", "after":cursor})),
                deadline,
            )
            .await
            .unwrap();
            let messages = page["messages"].as_array().unwrap();
            assert_eq!(messages.len(), LIST_LIMIT);
            assert_eq!(messages[0]["id"], first);
            assert_eq!(messages[LIST_LIMIT - 1]["id"], last);
            assert_eq!(page["next_cursor"], last);
            cursor = page["next_cursor"].clone();
        }
        let page = dispatch(
            &ops,
            &request(json!({"action":"list", "after":cursor})),
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(page["next_cursor"], Value::Null);
        assert_eq!(page["truncated"], false);
        let message = &page["messages"][0];
        assert_eq!(message["id"], ID);
        assert_eq!(message["recipient_count"], 200);
        assert_eq!(
            message["recipients"].as_array().unwrap().len(),
            RECIPIENT_PREVIEW
        );
        let token = &message["token"];
        let reply = dispatch(
            &ops,
            &request(json!({"action":"headers", "id":ID, "token":token})),
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(reply["headers"], "Subject: Found\n");
        dispatch(
            &ops,
            &request(json!({"action":"change", "operation":"delete", "id":ID, "token":token})),
            deadline,
        )
        .await
        .unwrap();
        let calls = runner.calls();
        assert_eq!(calls.last().unwrap().args, ["-d", ID, "deferred"]);
        assert_eq!(
            calls
                .iter()
                .filter(|command| command.args == ["-j"])
                .count(),
            3
        );
    }

    #[tokio::test]
    async fn queue_mutations_are_single_message_and_require_postfix_confirmation() {
        for (operation, queue, program, expected_args, stderr) in [
            (
                "retry",
                "deferred",
                "/usr/sbin/postqueue",
                vec!["-i", ID],
                "",
            ),
            (
                "hold",
                "deferred",
                "/usr/sbin/postsuper",
                vec!["-h", ID, "deferred"],
                "postsuper: Placed on hold: 1 message\n",
            ),
            (
                "release",
                "hold",
                "/usr/sbin/postsuper",
                vec!["-H", ID, "hold"],
                "postsuper: Released from hold: 1 message\n",
            ),
            (
                "delete",
                "active",
                "/usr/sbin/postsuper",
                vec!["-d", ID, "active"],
                "postsuper: Deleted: 1 message\n",
            ),
            (
                "delete",
                "active",
                "/usr/sbin/postsuper",
                vec!["-d", ID, "active"],
                "postsuper: Deleted: 0 messages\n",
            ),
        ] {
            let (root, _, location) = prepare(queue);
            let line = entry(queue);
            let token = serde_json::from_str::<Message>(&line)
                .unwrap()
                .token()
                .unwrap();
            let (ops, runner) = setup(
                &root,
                [
                    result("/var/spool/postfix\n", ""),
                    result(&location, ""),
                    result(ENVELOPE, ""),
                    result("", stderr),
                ],
            );
            let reply = dispatch(
                &ops,
                &request(json!({"action": "change","operation":operation,"id":ID,"token":token})),
                Instant::now() + TIMEOUT,
            )
            .await;
            if stderr.contains("0 messages") {
                assert!(matches!(reply.unwrap_err().code, ErrorCode::Conflict));
            } else {
                assert_eq!(reply.unwrap(), json!({}));
            }
            let command = &runner.calls()[3];
            assert_eq!(command.program, program);
            assert_eq!(command.args, expected_args);
        }
    }

    #[tokio::test]
    async fn invalid_ids_stale_tokens_and_symlinked_queue_files_never_dispatch_a_mutation() {
        let (root, path, location) = prepare("deferred");
        let (ops, runner) = setup(&root, []);
        for id in ["ALL", "-", "../message", "--help"] {
            let error = dispatch(
                &ops,
                &request(
                    json!({"action":"change","operation":"delete","id":id,"token":"0".repeat(64)}),
                ),
                Instant::now() + TIMEOUT,
            )
            .await
            .unwrap_err();
            assert!(matches!(error.code, ErrorCode::Validation));
        }
        assert!(runner.calls().is_empty());
        let request =
            request(json!({"action":"change","operation":"delete","id":ID,"token":"0".repeat(64)}));
        let (ops, runner) = setup(
            &root,
            [
                result("/var/spool/postfix\n", ""),
                result(&location, ""),
                result(ENVELOPE, ""),
            ],
        );
        assert!(matches!(
            dispatch(&ops, &request, Instant::now() + TIMEOUT)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        ));
        assert_eq!(runner.calls().len(), 3);

        let path = root.path().join(SPOOL.trim_start_matches('/')).join(path);
        fs::remove_file(&path).unwrap();
        symlink("/etc/shadow", path).unwrap();
        let (ops, runner) = setup(
            &root,
            [result("/var/spool/postfix\n", ""), result(&location, "")],
        );
        assert!(matches!(
            dispatch(&ops, &request, Instant::now() + TIMEOUT)
                .await
                .unwrap_err()
                .code,
            ErrorCode::CommandFailed
        ));
        assert_eq!(runner.calls().len(), 2);
    }
}
