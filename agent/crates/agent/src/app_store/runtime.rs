use std::{
    ffi::OsString,
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::validate::app_store::{App, image, instance};
use tokio::{
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::{Instant, sleep},
};

use crate::command::{Command, CommandRunner, RealRunner};

use super::{Deployment, catalog, guest_ingress, home, ingress, socket, storage, user};

pub(super) const PODMAN: &str = "/usr/bin/podman";
const CONTAINER: &str = "lpanel-app";
const UNIT_TIMEOUT: Duration = Duration::from_secs(120);
const SERVICE_LIFETIME: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const CONTAINER_SOCKET_DIR: &str = "/run/lpanel-ingress";
const PUBLIC_CONNECTIONS: usize = 128;
const PROBE_CONNECTIONS: usize = 4;

fn slot(blue: bool) -> &'static str {
    if blue { "a" } else { "b" }
}

fn probe_socket_name(blue: bool) -> String {
    format!("{}-probe.sock", slot(blue))
}

pub(super) fn unit(app: App) -> String {
    format!("{}.service", user(app))
}

pub(super) fn description(app: App, deployment: &Deployment) -> String {
    format!(
        "Lpanel app store {} {} {} {}",
        app.name(),
        deployment.domain,
        deployment.image,
        slot(deployment.blue)
    )
}

fn transient(app: App, duration: Duration) -> Command {
    Command::new("/usr/bin/systemd-run", duration)
        .clear_environment()
        .args([
            "--quiet".to_owned(),
            "--collect".to_owned(),
            "--no-ask-password".to_owned(),
            format!("--uid={}", user(app)),
            format!("--setenv=HOME={}", home(app).display()),
            format!(
                "--setenv=XDG_RUNTIME_DIR=/run/lpanel-app-store/{}",
                app.name()
            ),
            "--setenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
            "--property=MemoryMax=1536M".to_owned(),
            "--property=CPUQuota=100%".to_owned(),
            "--property=TasksMax=384".to_owned(),
            "--property=UMask=0077".to_owned(),
            "--property=PrivateTmp=yes".to_owned(),
        ])
}

#[derive(Clone, Copy)]
pub(super) enum Tool {
    General,
    Export,
    Import,
}

impl Tool {
    pub(super) const ALL: [Self; 3] = [Self::General, Self::Export, Self::Import];

    pub(super) fn unit(self, app: App) -> String {
        let name = match self {
            Self::General => "tool",
            Self::Export => "export",
            Self::Import => "import",
        };
        format!("{}-{name}.service", user(app))
    }
}

pub(super) fn tool(
    app: App,
    kind: Tool,
    gate: &Path,
    command: Command,
    file_limit: Option<u64>,
) -> Command {
    let file_limit = file_limit.map_or_else(|| "infinity".to_owned(), |limit| limit.to_string());
    let wrapper = transient(app, command.timeout + Duration::from_secs(15)).args([
        format!("--unit={}", kind.unit(app)),
        "--slice=system.slice".to_owned(),
        "--wait".to_owned(),
        "--pipe".to_owned(),
        format!("--property=AssertPathExists={}", gate.display()),
        format!("--property=RuntimeMaxSec={}", command.timeout.as_secs()),
        "--property=Type=exec".to_owned(),
        "--property=TimeoutStopSec=5s".to_owned(),
        "--property=KillMode=control-group".to_owned(),
        format!("--property=LimitFSIZE={file_limit}"),
        "--".to_owned(),
    ]);
    command
        .wrap(wrapper.program, wrapper.args, wrapper.timeout)
        .clear_environment()
        .wait_for_exit_on_failure()
}

pub(super) fn remove_container() -> Command {
    podman(["rm", "--ignore", CONTAINER], Duration::from_secs(20))
}

pub(super) fn start(app: App, deployment: &Deployment) -> Command {
    transient(app, UNIT_TIMEOUT + Duration::from_secs(15))
        .args([
            format!("--unit={}", unit(app)),
            format!("--description={}", description(app, deployment)),
            "--property=Type=notify".into(),
            "--property=NotifyAccess=all".into(),
            "--property=KillMode=mixed".into(),
            "--property=TimeoutStartSec=120s".into(),
            "--property=TimeoutStopSec=35s".into(),
            "--property=Restart=on-failure".into(),
            "--property=RestartSec=5s".into(),
            "--property=StartLimitBurst=3".into(),
            "--property=StartLimitIntervalSec=300s".into(),
            "--".into(),
        ])
        .args([
            "/opt/lpanel/current/bin/lpanel-agent",
            "app-store-run",
            app.name(),
            &deployment.domain,
            &deployment.image,
            slot(deployment.blue),
            &deployment.volume_mib.to_string(),
        ])
        .wait_for_exit_on_failure()
}

pub(super) fn podman(
    args: impl IntoIterator<Item = impl Into<OsString>>,
    timeout: Duration,
) -> Command {
    Command::new(PODMAN, timeout)
        .args(["--cgroup-manager=cgroupfs", "--storage-driver=vfs"])
        .args(args)
}

pub(super) fn probe(app: App, deployment: &Deployment, setup_path: Option<&str>) -> Command {
    // The app UID owns the socket path. It must also be the UID connecting to it.
    let mut command = Command::new("/usr/sbin/runuser", Duration::from_secs(3))
        .clear_environment()
        .args(["-u", &user(app), "--", "/usr/bin/curl"])
        .args([
            "--disable",
            "--silent",
            "--noproxy",
            "*",
            "--max-time",
            "2",
            "--unix-socket",
        ])
        .args([ingress(app).join(probe_socket_name(deployment.blue))])
        .args([
            "--header",
            &format!("Host: {}", deployment.domain),
            "--header",
            "X-Forwarded-Proto: https",
        ]);
    if setup_path.is_some() {
        command = command
            .args(["--fail", "--write-out", "\n%{http_code}"])
            .stdout_limit(16 * 1024)
            .stop_after_stdout_limit();
    } else {
        command = command.args(["--head", "--output", "/dev/null"]);
    }
    command.args([format!("http://localhost{}", setup_path.unwrap_or("/"))])
}

pub(super) fn kuma_setup_probe() -> Command {
    podman(
        [
            "exec",
            CONTAINER,
            "node",
            "-e",
            include_str!("kuma-setup.cjs"),
            &catalog::entry(App::UptimeKuma).port.to_string(),
        ],
        Duration::from_secs(5),
    )
}

fn run_container(app: App, deployment: &Deployment) -> Command {
    let entry = catalog::entry(app);
    let file_limit = storage::file_limit(deployment.volume_mib);
    podman(
        [
            "run".to_owned(),
            "--detach".to_owned(),
            "--replace".to_owned(),
            "--rm".to_owned(),
            "--name".to_owned(),
            CONTAINER.to_owned(),
            "--pull=never".to_owned(),
            "--runtime=/usr/bin/crun".to_owned(),
            "--cgroups=disabled".to_owned(),
            "--network=slirp4netns:allow_host_loopback=false".to_owned(),
            "--security-opt=no-new-privileges".to_owned(),
            "--sdnotify=ignore".to_owned(),
            "--no-healthcheck".to_owned(),
            format!("--ulimit=fsize={file_limit}:{file_limit}"),
            "--log-driver=journald".to_owned(),
            "--log-opt=tag=lpanel-app-store".to_owned(),
            "--volume".to_owned(),
            format!(
                "{}:{}:nodev,nosuid",
                storage::volume(app, deployment.blue).display(),
                entry.volume
            ),
            "--volume".to_owned(),
            format!("{}:{CONTAINER_SOCKET_DIR}", guest_ingress(app).display()),
        ],
        Duration::from_secs(40),
    )
    .args(
        catalog::environment(app, &deployment.domain)
            .into_iter()
            .flat_map(|variable| ["--env".to_owned(), variable]),
    )
    .args([&deployment.image])
}

async fn checked(command: Command) -> io::Result<()> {
    if RealRunner.run(&command).await?.status.success() {
        Ok(())
    } else {
        Err(io::Error::other("app store service command failed"))
    }
}

async fn supervise(app: App, deployment: &Deployment) -> io::Result<()> {
    let guest_dir = guest_ingress(app);
    fs::create_dir_all(&guest_dir)?;
    checked(run_container(app, deployment)).await?;
    let socket_name = format!("{}.sock", slot(deployment.blue));
    let guest_socket = guest_dir.join(&socket_name);
    let container_socket = format!("{CONTAINER_SOCKET_DIR}/{socket_name}");
    let probe_name = probe_socket_name(deployment.blue);
    let guest_probe = guest_dir.join(&probe_name);
    let container_probe = format!("{CONTAINER_SOCKET_DIR}/{probe_name}");
    let relay_process = podman(
        [
            "exec",
            "--user",
            "0:0",
            CONTAINER,
            "node",
            "-e",
            include_str!("ingress.cjs"),
            &container_socket,
            &container_probe,
            &catalog::entry(app).port.to_string(),
        ],
        SERVICE_LIFETIME,
    );
    let relay_exit = RealRunner.run(&relay_process);
    tokio::pin!(relay_exit);
    let ready = Command::new("/usr/bin/curl", Duration::from_secs(3)).args([
        "--disable",
        "--silent",
        "--fail",
        "--noproxy",
        "*",
        "--max-time",
        "2",
        "--output",
        "/dev/null",
        "--unix-socket",
        guest_probe
            .to_str()
            .ok_or_else(|| io::Error::other("invalid socket path"))?,
        "--header",
        &format!("Host: {}", deployment.domain),
        "--header",
        "X-Forwarded-Proto: https",
        "http://localhost/",
    ]);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let healthy = tokio::select! {
            result = &mut relay_exit => {
                result?;
                return Err(io::Error::other("app ingress relay exited during startup"));
            }
            result = checked(ready.clone()) => result.is_ok(),
        };
        if healthy {
            break;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(
                "app did not respond on its private listener",
            ));
        }
        sleep(Duration::from_secs(1)).await;
    }
    // Only the launcher can reach the nginx socket directory from the host.
    // The container can write its guest socket inside a separate private mount.
    let listener = bind_proxy(&socket(app, deployment.blue), 0o660)?;
    let probe = bind_proxy(&ingress(app).join(probe_name), 0o600)?;
    checked(Command::new("/usr/bin/systemd-notify", Duration::from_secs(5)).args(["--ready"]))
        .await?;
    let wait = podman(["wait", CONTAINER], SERVICE_LIFETIME);
    tokio::select! {
        result = relay_exit => {
            result?;
            Err(io::Error::other("app ingress relay exited"))
        }
        result = RealRunner.run(&wait) => {
            result?;
            Err(io::Error::other("app container exited"))
        }
        result = relay_ingress(listener, guest_socket, probe, guest_probe) => result,
    }
}

async fn relay_ingress(
    public: UnixListener,
    guest_public: PathBuf,
    probe: UnixListener,
    guest_probe: PathBuf,
) -> io::Result<()> {
    tokio::select! {
        result = relay(public, guest_public, PUBLIC_CONNECTIONS) => result,
        result = relay(probe, guest_probe, PROBE_CONNECTIONS) => result,
    }
}

fn bind_proxy(path: &Path, mode: u32) -> io::Result<UnixListener> {
    match fs::remove_file(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

async fn relay(listener: UnixListener, guest_socket: PathBuf, limit: usize) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => (),
            incoming = listener.accept(), if connections.len() < limit => {
                let (mut incoming, _) = incoming?;
                let guest_socket = guest_socket.clone();
                connections.spawn(async move {
                    if let Ok(mut guest) = UnixStream::connect(guest_socket).await {
                        let _ = tokio::io::copy_bidirectional(&mut incoming, &mut guest).await;
                    }
                });
            }
        }
    }
}

// Entered by systemd with the app account already selected. Podman and all
// its children remain in the unit's resource-limited cgroup.
pub(crate) async fn run(args: impl Iterator<Item = String>) -> io::Result<()> {
    let args: Vec<_> = args.collect();
    let [app, domain, reference, slot, volume_mib] = args.as_slice() else {
        return Err(io::Error::other("invalid app store service arguments"));
    };
    let (app, domain, blue) =
        instance(app, domain, slot).map_err(|error| io::Error::other(error.message))?;
    image(reference, catalog::entry(app).repository)
        .map_err(|error| io::Error::other(error.message))?;
    let volume_mib = volume_mib.parse::<u32>().map_err(io::Error::other)?;
    lpanel_proto::validate::app_store::volume_limit(volume_mib)
        .map_err(|error| io::Error::other(error.message))?;
    let login = nix::unistd::User::from_name(&user(app))?
        .ok_or_else(|| io::Error::other("app service user is missing"))?;
    let uid = nix::unistd::geteuid();
    if uid.is_root() || uid != login.uid {
        return Err(io::Error::other(
            "app store service must run as its dedicated user",
        ));
    }
    let deployment = Deployment {
        domain,
        image: reference.clone(),
        blue,
        running: true,
        expires_at: 0,
        volume_mib,
        setup_password: None,
    };
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = tokio::select! {
        result = supervise(app, &deployment) => result,
        _ = terminate.recv() => Ok(()),
    };
    let stop = checked(podman(
        ["stop", "--ignore", "--time", "20", CONTAINER],
        Duration::from_secs(25),
    ))
    .await;
    result.and(stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn proxies_over_a_separate_socket_without_mounting_the_nginx_directory() {
        let app = App::Ghost;
        let deployment = Deployment {
            domain: "blog.example.test".into(),
            image: catalog::entry(app).image(),
            blue: true,
            running: true,
            expires_at: 0,
            volume_mib: lpanel_proto::validate::app_store::DEFAULT_VOLUME_MIB,
            setup_password: None,
        };
        let command = run_container(app, &deployment);
        assert!(command.args.iter().any(|arg| arg == "--sdnotify=ignore"));
        assert!(command.args.iter().any(|arg| {
            arg == format!("{}:{CONTAINER_SOCKET_DIR}", guest_ingress(app).display()).as_str()
        }));
        assert!(
            !command
                .args
                .iter()
                .any(|arg| arg.to_string_lossy().contains("ghost-ingress"))
        );

        let directory = tempfile::tempdir().unwrap();
        let front = directory.path().join("front.sock");
        let back = directory.path().join("back.sock");
        let guest = UnixListener::bind(&back).unwrap();
        let host = bind_proxy(&front, 0o660).unwrap();
        assert_eq!(
            fs::metadata(&front).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let proxy = tokio::spawn(relay(host, back, PUBLIC_CONNECTIONS));
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut client = UnixStream::connect(front).await.unwrap();
            client.write_all(b"request").await.unwrap();
            let (mut server, _) = guest.accept().await.unwrap();
            let mut request = [0; 7];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"request");
            server.write_all(b"response").await.unwrap();
            let mut response = [0; 8];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"response");
        })
        .await
        .unwrap();
        proxy.abort();
    }

    #[tokio::test]
    async fn health_relay_responds_with_every_public_connection_in_use() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("public.sock");
        let public_guest = directory.path().join("public-guest.sock");
        let probe = directory.path().join("probe.sock");
        let probe_guest = directory.path().join("probe-guest.sock");
        let public_back = UnixListener::bind(&public_guest).unwrap();
        let probe_back = UnixListener::bind(&probe_guest).unwrap();
        let public_front = bind_proxy(&public, 0o660).unwrap();
        let probe_front = bind_proxy(&probe, 0o600).unwrap();
        let relays = tokio::spawn(relay_ingress(
            public_front,
            public_guest,
            probe_front,
            probe_guest,
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut occupied = Vec::new();
            for _ in 0..PUBLIC_CONNECTIONS {
                occupied.push((
                    UnixStream::connect(&public).await.unwrap(),
                    public_back.accept().await.unwrap().0,
                ));
            }
            let _waiting = UnixStream::connect(&public).await.unwrap();
            let mut client = UnixStream::connect(&probe).await.unwrap();
            let (mut server, _) = probe_back.accept().await.unwrap();
            server.write_all(b"ok").await.unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
            assert_eq!(occupied.len(), PUBLIC_CONNECTIONS);
            assert_eq!(
                fs::metadata(&probe).unwrap().permissions().mode() & 0o777,
                0o600
            );
        })
        .await
        .unwrap();
        relays.abort();
    }
}
