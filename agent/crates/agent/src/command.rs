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

pub(crate) const MAX_CAPTURE_BYTES: usize = 64 * 1024;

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
    use std::{
        collections::VecDeque,
        fs,
        os::unix::net::UnixListener,
        path::{Path, PathBuf},
        sync::Mutex,
    };

    use crate::{
        config_txn::{
            NGINX_PROBE_CONFIG, NGINX_PROBE_SOCKET, nginx_generation, nginx_probe_config,
        },
        fs_root::FsRoot,
    };

    pub(crate) const INITIAL_GENERATION: &str = "00000000000000000000000000000000";

    pub(crate) struct HostedServices {
        root: PathBuf,
        nginx: std::sync::Arc<Mutex<Nginx>>,
        probe: tokio::task::JoinHandle<()>,
        php: Mutex<Option<UnixListener>>,
        php_socket_unchanged: Mutex<bool>,
    }

    #[derive(Default)]
    struct Nginx {
        generation: String,
        rejected_reloads: usize,
        served: Vec<String>,
    }

    impl HostedServices {
        pub(crate) fn new(root: &Path) -> Self {
            use tokio::{
                io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
                net::UnixListener,
            };

            let config = root.join(NGINX_PROBE_CONFIG.trim_start_matches('/'));
            if !config.exists() {
                fs::create_dir_all(config.parent().unwrap()).unwrap();
                fs::write(config, nginx_probe_config(INITIAL_GENERATION)).unwrap();
            }
            let nginx = std::sync::Arc::new(Mutex::new(Nginx {
                generation: nginx_generation(&FsRoot::new(root).unwrap()).unwrap(),
                ..Nginx::default()
            }));
            let socket = root.join(NGINX_PROBE_SOCKET.trim_start_matches('/'));
            FsRoot::new(root)
                .unwrap()
                .private_directory(Path::new(NGINX_PROBE_SOCKET).parent().unwrap())
                .unwrap();
            let listener = UnixListener::bind(socket).unwrap();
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
                php_socket_unchanged: Mutex::new(false),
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

        pub(crate) fn applied(&self, command: &Command, output: &Output) -> io::Result<()> {
            if !output.status.success()
                || Path::new(&command.program)
                    .file_name()
                    .is_none_or(|name| name != "systemctl")
            {
                return Ok(());
            }
            let Some(("reload" | "try-restart" | "restart" | "stop", units)) = command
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
                let mut listener = self.php.lock().unwrap();
                let socket = self.root.join("run/php/lp-alice.sock");
                let pool = self
                    .root
                    .join(format!("etc/php/{version}/fpm/pool.d/lp-alice.conf"));
                if operation != "stop" && pool.exists() {
                    if listener.is_none() {
                        fs::create_dir_all(socket.parent().unwrap())?;
                        *listener = Some(UnixListener::bind(socket)?);
                    }
                } else if listener.take().is_some() {
                    fs::remove_file(socket)?;
                }
            }
            Ok(())
        }
    }

    impl Drop for HostedServices {
        fn drop(&mut self) {
            self.probe.abort();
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
                let mut script = self.script.lock().unwrap();
                script.calls.push(command.clone());
                script.results.pop_front().expect("unexpected command")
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
