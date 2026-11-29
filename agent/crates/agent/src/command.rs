use std::{
    ffi::OsString,
    future::Future,
    io,
    pin::Pin,
    process::{ExitStatus, Output, Stdio},
    time::Duration,
};

use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process,
    time::timeout,
};

const MAX_CAPTURE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Command {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub timeout: Duration,
    wait_for_exit_on_failure: bool,
}

impl Command {
    pub fn new(program: impl Into<OsString>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            timeout,
            wait_for_exit_on_failure: false,
        }
    }

    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub(crate) fn wait_for_exit_on_failure(mut self) -> Self {
        self.wait_for_exit_on_failure = true;
        self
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
            let mut child = process::Command::new(&command.program)
                .args(&command.args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()?;
            let mut group = ProcessGroup(child.id().map(|id| Pid::from_raw(id as i32)));
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("missing stdout pipe"))?;
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| io::Error::other("missing stderr pipe"))?;
            let output = timeout(command.timeout, async {
                let (stdout, stderr) = tokio::try_join!(capture(stdout), capture(stderr))?;
                // Reap only after the pipes close. A descendant may still
                // hold them open after the original process has exited.
                let status = child.wait().await?;
                Ok(Output {
                    status,
                    stdout,
                    stderr,
                })
            })
            .await
            .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out")));

            match output {
                Ok(output) => {
                    group.0 = None;
                    Ok(output)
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
                    Err(error)
                }
            }
        })
    }
}

async fn capture(mut stream: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut captured = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(captured);
        }
        let keep = read.min(MAX_CAPTURE_BYTES - captured.len());
        captured.extend_from_slice(&buffer[..keep]);
    }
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
pub(crate) mod test_support {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex};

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
                let mut script = self.script.lock().unwrap();
                script.calls.push(command.clone());
                script.results.pop_front().expect("unexpected command")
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
