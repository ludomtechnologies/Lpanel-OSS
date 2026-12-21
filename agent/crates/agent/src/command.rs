use std::{
    ffi::OsString,
    fs::File,
    future::Future,
    io,
    os::unix::process::ExitStatusExt,
    path::PathBuf,
    pin::Pin,
    process::{ExitStatus, Output, Stdio},
    sync::Arc,
    time::Duration,
};

use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process,
    time::timeout,
};
use zeroize::Zeroizing;

pub(crate) const MAX_CAPTURE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Command {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub timeout: Duration,
    wait_for_exit_on_failure: bool,
    keep_timeout_output: bool,
    input: Option<CommandInput>,
    input_file: Option<CommandFile>,
    output_file: Option<CommandFile>,
    clear_environment: bool,
    stdout_limit: usize,
    capture_output_tail: bool,
    package_prompt: Option<String>,
    working_directory: Option<PathBuf>,
    stop_after_stdout_limit: bool,
    #[cfg(test)]
    allow_proc_fd_args: bool,
}

#[derive(Clone, Eq, PartialEq)]
struct CommandInput(Arc<Zeroizing<Vec<u8>>>);

#[derive(Clone, Debug)]
struct CommandFile(Arc<File>);

impl PartialEq for CommandFile {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for CommandFile {}

impl std::fmt::Debug for CommandInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[redacted]")
    }
}

impl Command {
    pub fn new(program: impl Into<OsString>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            timeout,
            wait_for_exit_on_failure: false,
            keep_timeout_output: false,
            input: None,
            input_file: None,
            output_file: None,
            clear_environment: false,
            stdout_limit: MAX_CAPTURE_BYTES,
            capture_output_tail: false,
            package_prompt: None,
            working_directory: None,
            stop_after_stdout_limit: false,
            #[cfg(test)]
            allow_proc_fd_args: false,
        }
    }

    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        #[cfg(test)]
        self.assert_child_paths();
        self
    }

    pub(crate) fn wrap(
        mut self,
        program: impl Into<OsString>,
        prefix: impl IntoIterator<Item = impl Into<OsString>>,
        timeout: Duration,
    ) -> Self {
        let original = std::mem::replace(&mut self.program, program.into());
        let args = std::mem::take(&mut self.args);
        self.args.extend(prefix.into_iter().map(Into::into));
        self.args.push(original);
        self.args.extend(args);
        self.timeout = timeout;
        #[cfg(test)]
        self.assert_child_paths();
        self
    }

    #[cfg(test)]
    fn assert_child_paths(&self) {
        assert!(
            self.allow_proc_fd_args
                || !self.args.iter().any(|arg| {
                    arg.as_encoded_bytes()
                        .windows(b"/proc/self/fd/".len())
                        .any(|part| part == b"/proc/self/fd/")
                }),
            "child command {:?} uses a process-local descriptor path in argv",
            self.program,
        );
    }

    #[cfg(test)]
    pub(crate) fn allow_proc_fd_args(mut self) -> Self {
        self.allow_proc_fd_args = true;
        self
    }

    pub(crate) fn wait_for_exit_on_failure(mut self) -> Self {
        self.wait_for_exit_on_failure = true;
        self
    }

    #[cfg(test)]
    pub(crate) fn test_stdout_limit(&self) -> usize {
        self.stdout_limit
    }

    pub(crate) fn keep_timeout_output(mut self) -> Self {
        self.keep_timeout_output = true;
        self
    }

    pub(crate) fn clear_environment(mut self) -> Self {
        self.clear_environment = true;
        self
    }

    pub(crate) fn stdout_limit(mut self, limit: usize) -> Self {
        self.stdout_limit = limit;
        self
    }

    pub(crate) fn capture_output_tail(mut self) -> Self {
        self.capture_output_tail = true;
        self
    }

    pub(crate) fn package_prompt(mut self, program: &str) -> Self {
        if let Some(index) = self.args.iter().position(|arg| arg == program) {
            let args = self
                .args
                .iter()
                .skip(index + 1)
                .map(|arg| arg.to_string_lossy());
            let mut prompt = PathBuf::from(program).file_name().map_or_else(
                || program.to_owned(),
                |name| name.to_string_lossy().into_owned(),
            );
            for arg in args {
                prompt.push(' ');
                if arg.contains(char::is_whitespace) {
                    prompt.push_str(&format!("{arg:?}"));
                } else {
                    prompt.push_str(&arg);
                }
            }
            self.package_prompt = Some(prompt);
        }
        self
    }

    pub(crate) fn working_directory(mut self, path: PathBuf) -> Self {
        // The child changes directory before exec closes inherited descriptors.
        self.working_directory = Some(path);
        self
    }

    pub(crate) fn stop_after_stdout_limit(mut self) -> Self {
        self.stop_after_stdout_limit = true;
        self
    }

    pub(crate) fn input(mut self, bytes: Zeroizing<Vec<u8>>) -> Self {
        self.input = Some(CommandInput(Arc::new(bytes)));
        self
    }

    pub(crate) fn with_output_file(mut self, file: File) -> Self {
        self.output_file = Some(CommandFile(Arc::new(file)));
        self
    }

    pub(crate) fn with_input_file(mut self, file: File) -> Self {
        self.input_file = Some(CommandFile(Arc::new(file)));
        self
    }

    #[cfg(test)]
    pub(crate) fn input_file(&self) -> Option<&File> {
        self.input_file.as_ref().map(|file| file.0.as_ref())
    }

    #[cfg(test)]
    pub(crate) fn output_file(&self) -> Option<&File> {
        self.output_file.as_ref().map(|file| file.0.as_ref())
    }

    #[cfg(test)]
    pub(crate) fn stdin_bytes(&self) -> Option<&[u8]> {
        self.input.as_ref().map(|input| input.0.as_slice())
    }
}

pub trait CommandRunner: Send + Sync {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>>;
}

/// Captures the first 64 KiB of each stream and drains any remaining output.
#[derive(Default)]
pub struct RealRunner;

impl CommandRunner for RealRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            let mut process = process::Command::new(&command.program);
            if command.clear_environment {
                process.env_clear();
            }
            if let Some(directory) = &command.working_directory {
                process.current_dir(directory);
            }
            let stdout = match &command.output_file {
                Some(file) => Stdio::from(file.0.try_clone()?),
                None => Stdio::piped(),
            };
            let stdin = match &command.input_file {
                Some(file) => Stdio::from(file.0.try_clone()?),
                None if command.input.is_some() => Stdio::piped(),
                None => Stdio::null(),
            };
            let log = command
                .package_prompt
                .as_deref()
                .and_then(crate::package_log::command);
            let stdout_log = log.clone().map(crate::package_log::OutputStream::new);
            let stderr_log = log.map(crate::package_log::OutputStream::new);
            let mut child = process
                .args(&command.args)
                .stdin(stdin)
                .stdout(stdout)
                .stderr(Stdio::piped())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()?;
            let mut group = ProcessGroup(child.id().map(|id| Pid::from_raw(id as i32)));
            let stdout = child.stdout.take();
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
            let stdin = child.stdin.take();
            let mut captured_stdout = Vec::new();
            let mut captured_stderr = Vec::new();
            let output = timeout(command.timeout, async {
                let write_input = async {
                    if let (Some(mut stdin), Some(input)) = (stdin, &command.input) {
                        stdin.write_all(&input.0).await?;
                    }
                    Ok(())
                };
                let read_output = async {
                    match stdout {
                        Some(mut stdout) if command.stop_after_stdout_limit => {
                            capture(
                                (&mut stdout).take(command.stdout_limit as u64),
                                &mut captured_stdout,
                                command.stdout_limit,
                                false,
                                stdout_log,
                            )
                            .await?;
                            if captured_stdout.len() == command.stdout_limit
                                && let Some(pid) = group.0
                            {
                                let _ = killpg(pid, Signal::SIGKILL);
                            }
                        }
                        Some(stdout) => {
                            capture(
                                stdout,
                                &mut captured_stdout,
                                command.stdout_limit,
                                command.capture_output_tail,
                                stdout_log,
                            )
                            .await?
                        }
                        None => (),
                    }
                    Ok(())
                };
                tokio::try_join!(
                    read_output,
                    capture(
                        stderr,
                        &mut captured_stderr,
                        MAX_CAPTURE_BYTES,
                        command.capture_output_tail,
                        stderr_log,
                    ),
                    write_input
                )?;
                // Reap only after the pipes close. A descendant may still
                // hold them open after the original process has exited.
                child.wait().await
            })
            .await
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out")));

            match output {
                Ok(status) => {
                    group.0 = None;
                    Ok(Output {
                        status,
                        stdout: captured_stdout,
                        stderr: captured_stderr,
                    })
                }
                Err(error) => {
                    drop(group);
                    // Also kill the direct child if it changed process groups.
                    let _ = child.start_kill();
                    if command.wait_for_exit_on_failure {
                        // Rollback of a Unix account update must wait for its
                        // writer to stop, even after the RPC deadline.
                        if let Err(wait_error) = child.wait().await {
                            tracing::warn!(%wait_error, "failed to reap command");
                        }
                    } else {
                        reap_in_background(async move { child.wait().await });
                    }
                    if command.keep_timeout_output && error.kind() == io::ErrorKind::TimedOut {
                        Ok(Output {
                            status: ExitStatus::from_raw(nix::libc::SIGKILL),
                            stdout: captured_stdout,
                            stderr: captured_stderr,
                        })
                    } else {
                        Err(error)
                    }
                }
            }
        })
    }
}

async fn capture(
    mut stream: impl AsyncRead + Unpin,
    captured: &mut Vec<u8>,
    limit: usize,
    tail: bool,
    mut log: Option<crate::package_log::OutputStream>,
) -> io::Result<()> {
    if tail {
        let mut recent = std::collections::VecDeque::new();
        let mut buffer = [0; 8192];
        loop {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                *captured = recent.into();
                return Ok(());
            }
            if let Some(log) = log.as_mut() {
                log.feed(&buffer[..read]);
            }
            let keep = read.min(limit);
            let excess = (recent.len() + keep).saturating_sub(limit);
            recent.drain(..excess);
            recent.extend(&buffer[read - keep..read]);
        }
    }
    let mut buffer = [0; 8192];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        if let Some(log) = log.as_mut() {
            log.feed(&buffer[..read]);
        }
        let keep = read.min(limit - captured.len());
        captured.extend_from_slice(&buffer[..keep]);
    }
}

#[cfg(test)]
#[tokio::test]
async fn captures_the_end_of_an_overlong_output_stream() {
    let mut input = vec![b'x'; MAX_CAPTURE_BYTES * 2];
    input.extend_from_slice(b"APT diagnostic");
    let mut captured = Vec::new();
    capture(
        input.as_slice(),
        &mut captured,
        MAX_CAPTURE_BYTES,
        true,
        None,
    )
    .await
    .unwrap();
    assert_eq!(captured.len(), MAX_CAPTURE_BYTES);
    assert!(captured.ends_with(b"APT diagnostic"));
}

fn reap_in_background(wait: impl Future<Output = io::Result<ExitStatus>> + Send + 'static) {
    // A killed child may still be blocked in the kernel. Let rollback proceed
    // while the runtime waits for its exit.
    tokio::spawn(async move {
        if let Err(error) = wait.await {
            tracing::warn!(%error, "failed to reap command");
        }
    });
}

struct ProcessGroup(Option<Pid>);

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = killpg(pid, Signal::SIGKILL);
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn retains_captured_output_when_requested_after_timeout() {
    let output = RealRunner
        .run(
            &Command::new("/usr/bin/yes", Duration::from_millis(200))
                .args(["already captured"])
                .keep_timeout_output(),
        )
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.starts_with(b"already captured\n"));
    assert!(output.stdout.len() <= MAX_CAPTURE_BYTES);
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::{
        collections::{HashSet, VecDeque},
        fs,
        os::unix::{
            fs::{PermissionsExt, symlink},
            process::ExitStatusExt,
        },
        path::{Path, PathBuf},
        sync::{Arc, Mutex},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
        task::JoinHandle,
    };

    use crate::{
        config_txn::{
            NGINX_PROBE_CONFIG, NGINX_PROBE_SOCKET, PHP_PROBE_DIR, PHP_PROBE_REQUEST,
            nginx_generation, nginx_probe_config,
        },
        fs_root::FsRoot,
    };

    pub(crate) const INITIAL_GENERATION: &str = "00000000000000000000000000000000";

    pub(crate) struct HostedServices {
        root: PathBuf,
        nginx: Arc<Mutex<Nginx>>,
        probe: tokio::task::JoinHandle<()>,
        php: Mutex<Option<PhpPool>>,
        php_probes: Mutex<std::collections::HashMap<String, JoinHandle<()>>>,
        php_socket_unchanged: Mutex<bool>,
        unresponsive_php: Mutex<HashSet<String>>,
    }

    struct PhpPool {
        version: String,
        _listener: UnixListener,
    }

    #[derive(Default)]
    struct Nginx {
        generation: String,
        rejected_reloads: usize,
        served: Vec<String>,
    }

    impl HostedServices {
        pub(crate) fn new(root: &Path) -> Self {
            use tokio::io::{AsyncBufReadExt, BufReader};

            let config = root.join(NGINX_PROBE_CONFIG.trim_start_matches('/'));
            if !config.exists() {
                fs::create_dir_all(config.parent().unwrap()).unwrap();
                fs::write(config, nginx_probe_config(INITIAL_GENERATION)).unwrap();
            }
            let nginx = Arc::new(Mutex::new(Nginx {
                generation: nginx_generation(&FsRoot::new(root).unwrap()).unwrap(),
                ..Nginx::default()
            }));
            let socket = root.join(NGINX_PROBE_SOCKET.trim_start_matches('/'));
            FsRoot::new(root)
                .unwrap()
                .private_directory(Path::new(NGINX_PROBE_SOCKET).parent().unwrap())
                .unwrap();
            let listener = UnixListener::bind(socket).unwrap();
            let proc = root.join("proc");
            let master = proc.join(std::process::id().to_string());
            fs::create_dir_all(&master).unwrap();
            symlink("/proc/self/fd", master.join("fd")).unwrap();
            let state = nginx.clone();
            let probe = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let mut stream = BufReader::new(stream);
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n")
                        && stream.read_until(b'\n', &mut request).await.unwrap_or(0) > 0
                    {
                    }
                    let generation = {
                        let mut state = state.lock().unwrap();
                        let generation = state.generation.clone();
                        state.served.push(generation.clone());
                        generation
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{generation}",
                        generation.len()
                    );
                    let _ = stream.get_mut().write_all(response.as_bytes()).await;
                }
            });
            Self {
                root: root.to_owned(),
                nginx,
                probe,
                php: Mutex::new(None),
                php_probes: Mutex::default(),
                php_socket_unchanged: Mutex::new(false),
                unresponsive_php: Mutex::default(),
            }
        }

        pub(crate) fn reject_nginx_reloads(&self, count: usize) {
            self.nginx.lock().unwrap().rejected_reloads = count;
        }

        pub(crate) fn served_generations(&self) -> Vec<String> {
            self.nginx.lock().unwrap().served.clone()
        }

        pub(crate) fn keep_php_socket_state(&self) {
            *self.php_socket_unchanged.lock().unwrap() = true;
        }

        pub(crate) fn leave_next_php_probe_unresponsive(&self, version: &str) {
            self.unresponsive_php
                .lock()
                .unwrap()
                .insert(version.to_owned());
        }

        pub(crate) fn php_version(&self) -> Option<String> {
            self.php
                .lock()
                .unwrap()
                .as_ref()
                .map(|pool| pool.version.clone())
        }

        pub(crate) fn applied(&self, command: &Command, output: &Output) -> io::Result<()> {
            if !output.status.success()
                || Path::new(&command.program)
                    .file_name()
                    .is_none_or(|name| name != "systemctl")
            {
                return Ok(());
            }
            let Some(("reload" | "start" | "try-restart" | "restart" | "stop", units)) = command
                .args
                .split_first()
                .and_then(|(operation, units)| Some((operation.to_str()?, units)))
            else {
                return Ok(());
            };
            let operation = &command.args[0];
            if units
                .iter()
                .any(|unit| unit == "nginx" || unit == "nginx.service")
                && operation != "stop"
            {
                let mut nginx = self.nginx.lock().unwrap();
                if operation == "reload" && nginx.rejected_reloads > 0 {
                    nginx.rejected_reloads -= 1;
                } else {
                    nginx.generation =
                        nginx_generation(&FsRoot::new(&self.root)?).map_err(io::Error::other)?;
                }
            }
            for unit in units {
                let Some(version) = unit
                    .to_str()
                    .and_then(|name| name.strip_prefix("php"))
                    .and_then(|unit| unit.strip_suffix("-fpm.service"))
                else {
                    continue;
                };
                if *self.php_socket_unchanged.lock().unwrap() {
                    continue;
                }
                if operation == "reload" {
                    let maps = self.root.join(format!("proc/{}/maps", std::process::id()));
                    if maps.exists() {
                        fs::write(&maps, [])?;
                        fs::remove_file(&maps)?;
                        fs::write(maps, b"new address space")?;
                    }
                }
                let mut listener = self.php.lock().unwrap();
                let socket = self.root.join("run/php/lp-alice.sock");
                let pool = self
                    .root
                    .join(format!("etc/php/{version}/fpm/pool.d/lp-alice.conf"));
                let probe = pool.with_file_name("lpanel-probe.conf");
                let probe_socket = self
                    .root
                    .join(PHP_PROBE_DIR.trim_start_matches('/'))
                    .join(format!("{version}.sock"));
                let mut probes = self.php_probes.lock().unwrap();
                if let Some(previous) = probes.remove(version) {
                    previous.abort();
                    fs::remove_file(&probe_socket)?;
                }
                if operation != "stop" && probe.exists() {
                    let socket = UnixListener::bind(&probe_socket)?;
                    fs::set_permissions(&probe_socket, fs::Permissions::from_mode(0o600))?;
                    let unresponsive = self.unresponsive_php.lock().unwrap().remove(version);
                    let worker = tokio::spawn(serve_php_probe(socket, unresponsive));
                    probes.insert(version.to_owned(), worker);
                }
                if operation != "stop" && pool.exists() {
                    if let Some(owner) = listener.as_ref() {
                        if owner.version != version {
                            return Err(io::Error::other(
                                "PHP-FPM socket still belongs to another version",
                            ));
                        }
                    } else {
                        fs::create_dir_all(socket.parent().unwrap())?;
                        *listener = Some(PhpPool {
                            version: version.to_owned(),
                            // Tenant workers are busy and never service probe requests.
                            _listener: UnixListener::bind(socket)?,
                        });
                    }
                } else if listener
                    .as_ref()
                    .is_some_and(|owner| owner.version == version)
                {
                    *listener = None;
                    fs::remove_file(socket)?;
                }
            }
            Ok(())
        }
    }

    async fn serve_php_probe(listener: UnixListener, unresponsive: bool) {
        while let Ok((mut stream, _)) = listener.accept().await {
            // Connection-only probes close without sending FastCGI data.
            let mut request = [0; PHP_PROBE_REQUEST.len()];
            if stream.read_exact(&mut request).await.is_err() {
                continue;
            }
            assert_eq!(request, PHP_PROBE_REQUEST);
            if unresponsive {
                // The socket accepts connections even when no worker replies.
                let _ = stream.read_u8().await;
                continue;
            }
            let response = b"Content-Type: text/plain; charset=UTF-8\r\n\r\nlpanel-ready";
            let mut record = vec![1, 6, 0, 1, 0, u8::try_from(response.len()).unwrap(), 0, 0];
            record.extend_from_slice(response);
            record.extend_from_slice(&[1, 3, 0, 1, 0, 8, 0, 0]);
            record.extend_from_slice(&[0; 8]);
            let _ = stream.write_all(&record).await;
        }
    }

    impl Drop for HostedServices {
        fn drop(&mut self) {
            self.probe.abort();
            for worker in self.php_probes.get_mut().unwrap().values() {
                worker.abort();
            }
        }
    }

    #[derive(Default)]
    pub(crate) struct FakeRunner {
        script: Mutex<Script>,
    }

    #[derive(Default)]
    struct Script {
        calls: Vec<Command>,
        results: VecDeque<io::Result<Output>>,
    }

    impl FakeRunner {
        pub(crate) fn new(results: impl IntoIterator<Item = io::Result<Output>>) -> Self {
            Self {
                script: Mutex::new(Script {
                    results: results.into_iter().collect(),
                    ..Script::default()
                }),
            }
        }

        pub(crate) fn calls(&self) -> Vec<Command> {
            self.script.lock().unwrap().calls.clone()
        }
    }

    impl CommandRunner for FakeRunner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                command.assert_child_paths();
                let mut script = self.script.lock().unwrap();
                script.calls.push(command.clone());
                script
                    .results
                    .pop_front()
                    .unwrap_or_else(|| panic!("unexpected command {command:?}"))
            })
        }
    }

    pub(crate) struct HostedRunner {
        actions: FakeRunner,
        pub(crate) services: HostedServices,
    }

    impl HostedRunner {
        pub(crate) fn new(root: &Path, outputs: impl IntoIterator<Item = Output>) -> Self {
            Self {
                actions: FakeRunner::new(outputs.into_iter().map(Ok)),
                services: HostedServices::new(root),
            }
        }

        pub(crate) fn calls(&self) -> Vec<Command> {
            self.actions.calls()
        }
    }

    impl CommandRunner for HostedRunner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                if command.program == "/usr/bin/pgrep" {
                    // The hosted service fixtures never spawn tenant processes.
                    return Ok(Output {
                        status: std::process::ExitStatus::from_raw(1 << 8),
                        stdout: vec![],
                        stderr: vec![],
                    });
                }
                if command.program == "/usr/bin/systemctl"
                    && command.args == ["start", "--", "lpanel-site-log-storage.service"]
                {
                    // Fixture files stand in for the host's capped mounts.
                    return Ok(Output {
                        status: std::process::ExitStatus::from_raw(0),
                        stdout: vec![],
                        stderr: vec![],
                    });
                }
                let output = self.actions.run(command).await?;
                self.services.applied(command, &output)?;
                Ok(output)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    #[should_panic(expected = "uses a process-local descriptor path in argv")]
    async fn fake_runner_rejects_descriptor_paths() {
        let mut command = Command::new("validator", Duration::from_secs(1));
        command
            .args
            .push("--config=/proc/self/fd/12/example".into());
        let _ = test_support::FakeRunner::default().run(&command).await;
    }

    #[tokio::test]
    async fn fake_runner_accepts_an_explicit_descriptor_path() {
        let command = Command::new("validator", Duration::from_secs(1))
            .allow_proc_fd_args()
            .args(["/proc/self/fd/12/example"]);
        let runner = test_support::FakeRunner::new([Ok(Output {
            status: ExitStatus::from_raw(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        })]);
        assert!(runner.run(&command).await.unwrap().status.success());
    }

    #[tokio::test]
    async fn runs_literal_arguments_and_captures_output_and_exit_status() {
        let limit = Duration::from_secs(5);
        let literal = "spaces ; $(printf injected)";
        let command = Command::new("/usr/bin/printf", limit).args(["%s", literal]);
        let output = RealRunner.run(&command).await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, literal.as_bytes());
        assert!(output.stderr.is_empty());

        let dir = tempfile::tempdir().unwrap();
        let command = Command::new("/usr/bin/cat", limit).args([dir.path().join("missing.txt")]);
        let output = RealRunner.run(&command).await.unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }

    #[tokio::test]
    async fn supplies_stdin_without_exposing_it_in_debug_output() {
        let password = b"an example private value";
        let command = Command::new("/usr/bin/cat", Duration::from_secs(5))
            .input(Zeroizing::new(password.to_vec()));
        assert!(!format!("{command:?}").contains("an example private value"));
        let output = RealRunner.run(&command).await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, password);
    }

    #[tokio::test]
    async fn caps_both_streams_and_drains_them_to_completion() {
        let command = Command::new("/usr/bin/awk", Duration::from_secs(5)).args([r#"
            BEGIN {
                for (i = 0; i < 32768; i++) {
                    printf "stdout\n"
                    printf "stderr\n" > "/dev/stderr"
                }
                exit 42
            }
        "#]);

        let output = RealRunner.run(&command).await.unwrap();
        assert_eq!(output.status.code(), Some(42));
        assert_eq!(output.stdout.len(), MAX_CAPTURE_BYTES);
        assert_eq!(output.stderr.len(), MAX_CAPTURE_BYTES);
        assert!(output.stdout.starts_with(b"stdout\n"));
        assert!(output.stderr.starts_with(b"stderr\n"));
    }

    #[tokio::test]
    async fn stops_a_bounded_stdout_producer_and_returns_the_prefix() {
        let command = Command::new("/usr/bin/yes", Duration::from_secs(5))
            .args(["record"])
            .stop_after_stdout_limit();
        let output = RealRunner.run(&command).await.unwrap();
        assert_eq!(output.status.signal(), Some(nix::libc::SIGKILL));
        assert_eq!(output.stdout.len(), MAX_CAPTURE_BYTES);
        assert!(output.stdout.starts_with(b"record\nrecord\n"));
    }

    #[tokio::test]
    async fn times_out_a_running_command() {
        let command = Command::new("/usr/bin/sleep", Duration::from_millis(20)).args(["30"]);
        let error = timeout(Duration::from_secs(5), RealRunner.run(&command))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn cleanup_returns_while_child_exit_is_pending() {
        let (allow_exit, wait_for_exit) = oneshot::channel();
        let (reaped, mut completed) = oneshot::channel();
        reap_in_background(async move {
            wait_for_exit.await.unwrap();
            reaped.send(()).unwrap();
            Ok(ExitStatus::from_raw(0))
        });

        assert_eq!(
            completed.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        allow_exit.send(()).unwrap();
        timeout(Duration::from_secs(5), completed)
            .await
            .unwrap()
            .unwrap();
    }
}
