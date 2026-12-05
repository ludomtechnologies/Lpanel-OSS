use std::{
    future::Future,
    os::unix::{fs::symlink, process::ExitStatusExt},
    pin::Pin,
    process::{ExitStatus, Output},
    sync::{Arc, Mutex},
};

use super::*;

const PREVIOUS: &[u8] = b"previous generation";
const NEXT: &[u8] = b"candidate generation";
const PUBLIC_LIMIT: usize = 24;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    None,
    InvalidConfig,
    Pam,
    Helper,
    Launcher,
    Timeout,
    WrongNonce,
    CommitSync,
    RollbackLogin,
}

struct Service {
    public: Listener,
    private: bool,
    public_connections: usize,
    validated: Vec<String>,
    probes: Vec<Vec<u8>>,
}

struct Runner {
    fs: FsRoot,
    failure: Failure,
    service: Mutex<Service>,
}

impl Runner {
    fn new(fs: &FsRoot, failure: Failure, public: Listener) -> Self {
        Self {
            fs: fs.clone(),
            failure,
            service: Mutex::new(Service {
                public,
                private: false,
                public_connections: if public.active { PUBLIC_LIMIT } else { 0 },
                validated: Vec::new(),
                probes: Vec::new(),
            }),
        }
    }
}

impl CommandRunner for Runner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            let args: Vec<_> = command
                .args
                .iter()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            let mut service = self.service.lock().unwrap();
            let mut stdout = Vec::new();
            let mut status = 0;
            match command.program.to_str().unwrap() {
                SYSTEMCTL => match args.as_slice() {
                    ["daemon-reload"] => (),
                    ["show", "--property=ActiveState,UnitFileState", SOCKET] => {
                        assert!(self.fs.path_exists(&unit_path(SOCKET)).unwrap());
                        if self.failure == Failure::CommitSync && service.probes.len() == 1 {
                            self.fs.fail_next_atomic_replacement(
                                crate::fs_root::AtomicWriteStep::SyncDirectory,
                            );
                        }
                        let active = if service.public.active {
                            "active"
                        } else {
                            "inactive"
                        };
                        let boot = match service.public.boot {
                            Enablement::Enabled => "enabled",
                            Enablement::Runtime => "enabled-runtime",
                            Enablement::Disabled => "disabled",
                        };
                        stdout =
                            format!("ActiveState={active}\nUnitFileState={boot}\n").into_bytes();
                    }
                    ["start", SOCKET] => {
                        service.public.active = true;
                        service.public_connections = PUBLIC_LIMIT;
                    }
                    ["stop", SOCKET] => {
                        service.public.active = false;
                        service.public_connections = 0;
                    }
                    ["enable", SOCKET] => service.public.boot = Enablement::Enabled,
                    ["enable", "--runtime", SOCKET] => service.public.boot = Enablement::Runtime,
                    ["disable", SOCKET] | ["disable", "--runtime", SOCKET] => {
                        service.public.boot = Enablement::Disabled
                    }
                    ["start", verification::SOCKET] => {
                        assert!(!service.private);
                        service.private = true;
                    }
                    ["stop", verification::SOCKET] => service.private = false,
                    _ => panic!("unexpected systemctl fixture {args:?}"),
                },
                "/usr/bin/ssh-keygen" if args[0] == "-q" => {
                    assert_eq!(&args[..6], ["-q", "-t", "ed25519", "-N", "", "-f"]);
                    write(&self.fs, args[6], b"private fixture", 0o600).unwrap();
                }
                "/usr/bin/ssh-keygen" => {
                    assert_eq!(args, ["-y", "-f", HOST_KEY]);
                    stdout = b"ssh-ed25519 fixture\n".to_vec();
                }
                "/usr/bin/systemd-run" if args.contains(&"-t") => {
                    let config = *args.last().unwrap();
                    assert!(matches!(config, CANDIDATE | CONFIG));
                    assert!(exists(&self.fs, JOURNAL, 0o077).unwrap());
                    assert_eq!(&args[args.len() - 4..], [SSHD, "-t", "-f", config]);
                    service.validated.push(config.to_owned());
                    if config == CANDIDATE && self.failure == Failure::InvalidConfig {
                        status = 1;
                    }
                }
                "/usr/bin/systemd-run" => {
                    assert_eq!(&args[args.len() - 2..], [BINARY, "ssh-probe"]);
                    assert!(args.contains(&"--property=PrivateNetwork=yes"));
                    assert!(service.private);
                    assert_eq!(
                        service.public_connections,
                        if service.public.active {
                            PUBLIC_LIMIT
                        } else {
                            0
                        }
                    );
                    let binary = read(&self.fs, Path::new(BINARY), 0o022).unwrap();
                    let candidate = binary == NEXT;
                    service.probes.push(binary);
                    let proof = read(&self.fs, Path::new(verification::PROOF), 0o077).unwrap();
                    match (candidate, self.failure) {
                        (_, Failure::RollbackLogin) | (true, Failure::Pam) => status = 255,
                        (true, Failure::Helper) => status = 254,
                        (true, Failure::Launcher) => status = 126,
                        (true, Failure::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
                        (true, Failure::WrongNonce) => stdout = b"incorrect proof\n".to_vec(),
                        _ => stdout = proof,
                    }
                }
                _ => panic!("unexpected fixture program {command:?}"),
            }
            Ok(Output {
                status: ExitStatus::from_raw(status << 8),
                stdout,
                stderr: Vec::new(),
            })
        })
    }
}

fn host() -> (tempfile::TempDir, FsRoot) {
    let temp = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(temp.path()).unwrap();
    for dir in [
        "/etc/ssh",
        PUBLIC_UNIT_DIR,
        "/usr/bin",
        "/usr/sbin",
        "/opt/lpanel/releases/candidate",
    ] {
        std::fs::create_dir_all(temp.path().join(dir.trim_start_matches('/'))).unwrap();
    }
    fs.durable_private_directory(Path::new(STATE)).unwrap();
    for path in [SSHD, "/usr/bin/ssh", "/usr/bin/ssh-keygen"] {
        write(&fs, path, b"fixture", 0o755).unwrap();
    }
    write(&fs, HOST_KEY, b"fixture", 0o600).unwrap();
    write(
        &fs,
        "/etc/passwd",
        b"root:x:0:0::/root:/bin/sh\nsshd:x:105:65534::/run/sshd:/bin/false\n",
        0o644,
    )
    .unwrap();
    let target = "/opt/lpanel/releases/candidate";
    symlink(target, fs.system_path(CURRENT)).unwrap();
    for (name, bytes) in [
        ("bin/lpanel-agent", NEXT),
        ("packaging/ssh/sshd_config", NEXT),
        ("packaging/ssh/pam.conf", NEXT),
        ("packaging/systemd/panel/lpanel-ssh.socket", NEXT),
        ("packaging/systemd/panel/lpanel-ssh.slice", NEXT),
        ("packaging/systemd/panel/lpanel-ssh-verify.socket", NEXT),
        (
            "packaging/systemd/panel/lpanel-ssh@.service",
            include_bytes!("../../../../../../packaging/systemd/panel/lpanel-ssh@.service")
                .as_slice(),
        ),
    ] {
        let path = Path::new(target).join(name);
        std::fs::create_dir_all(
            temp.path()
                .join(path.parent().unwrap().strip_prefix("/").unwrap()),
        )
        .unwrap();
        fs.write_atomic(path, bytes, 0o644, agent_owner()).unwrap();
    }
    (temp, fs)
}

#[tokio::test]
async fn status_requires_installed_and_enabled_component() {
    let (_temp, fs) = host();
    fs.write_atomic(unit_path(SOCKET), b"unit", 0o644, agent_owner())
        .unwrap();
    write(&fs, CONFIG, b"config", 0o600).unwrap();
    write(&fs, BUSYBOX, b"tool", 0o755).unwrap();
    let runner = Arc::new(Runner::new(&fs, Failure::None, ACTIVE));
    let ops = Operations::new(fs.clone(), runner.clone(), Default::default());
    let deadline = Instant::now() + TIMEOUT;

    assert_eq!(
        status(&ops, &Map::new(), deadline).await.unwrap()["enabled"],
        true
    );
    runner.service.lock().unwrap().public.boot = Enablement::Disabled;
    assert_eq!(
        status(&ops, &Map::new(), deadline).await.unwrap()["enabled"],
        false
    );
    runner.service.lock().unwrap().public = ACTIVE;
    std::fs::remove_file(fs.system_path(CONFIG)).unwrap();
    assert_eq!(
        status(&ops, &Map::new(), deadline).await.unwrap()["enabled"],
        false
    );
}

fn install_previous(fs: &FsRoot) {
    for path in paths() {
        fs.write_atomic(path, PREVIOUS, 0o600, agent_owner())
            .unwrap();
    }
}

const ACTIVE: Listener = Listener {
    active: true,
    boot: Enablement::Enabled,
};

#[tokio::test]
async fn every_candidate_failure_reverifies_the_previous_generation_through_the_private_path() {
    for failure in [
        Failure::InvalidConfig,
        Failure::Pam,
        Failure::Helper,
        Failure::Launcher,
        Failure::Timeout,
        Failure::WrongNonce,
        Failure::CommitSync,
    ] {
        let (_temp, fs) = host();
        install_previous(&fs);
        let runner = Runner::new(&fs, failure, ACTIVE);
        let result = transact(&fs, &runner, Apply::Release, None, Instant::now() + TIMEOUT).await;
        assert!(report(&fs, result).is_err(), "{failure:?}");
        let service = runner.service.lock().unwrap();
        assert_eq!(service.public, ACTIVE, "{failure:?}");
        assert!(!service.private);
        assert_eq!(service.validated, [CANDIDATE, CONFIG]);
        let expected = if failure == Failure::InvalidConfig {
            vec![PREVIOUS]
        } else {
            vec![NEXT, PREVIOUS]
        };
        assert_eq!(service.probes, expected, "{failure:?}");
        for path in paths() {
            assert_eq!(read(&fs, &path, 0o022).unwrap(), PREVIOUS);
        }
        assert!(!exists(&fs, JOURNAL, 0o077).unwrap());
        assert!(health(&fs).is_some());
    }
}

#[tokio::test]
async fn successful_release_keeps_activity_and_boot_enablement_independent_at_capacity() {
    for public in [
        ACTIVE,
        Listener {
            active: false,
            boot: Enablement::Enabled,
        },
        Listener {
            active: true,
            boot: Enablement::Disabled,
        },
        Listener {
            active: false,
            boot: Enablement::Runtime,
        },
    ] {
        let (_temp, fs) = host();
        install_previous(&fs);
        let runner = Runner::new(&fs, Failure::None, public);
        transact(&fs, &runner, Apply::Release, None, Instant::now() + TIMEOUT)
            .await
            .unwrap();
        let service = runner.service.lock().unwrap();
        assert_eq!(service.public, public);
        assert_eq!(service.validated, [CANDIDATE]);
        assert_eq!(service.probes, [NEXT]);
        assert!(!service.private);
        assert!(!exists(&fs, JOURNAL, 0o077).unwrap());
        assert!(!exists(&fs, verification::PROOF, 0o077).unwrap());
    }
}

#[tokio::test]
async fn enabling_an_unconfigured_component_installs_only_after_validation_and_is_reversible() {
    for failure in [Failure::None, Failure::Pam] {
        let (_temp, fs) = host();
        let runner = Runner::new(&fs, failure, Listener::default());
        let result = transact(
            &fs,
            &runner,
            Apply::Enable,
            Some(b"busybox"),
            Instant::now() + TIMEOUT,
        )
        .await;
        let success = failure == Failure::None;
        assert_eq!(result.is_ok(), success);
        let service = runner.service.lock().unwrap();
        assert_eq!(
            service.public,
            if success { ACTIVE } else { Listener::default() }
        );
        assert_eq!(service.probes, [NEXT]);
        for path in paths() {
            assert_eq!(fs.path_exists(&path).unwrap(), success);
        }
        assert!(!exists(&fs, JOURNAL, 0o077).unwrap());
    }
}

#[tokio::test]
async fn startup_replays_each_unsettled_phase_and_preserves_durable_commit() {
    for (applying, settled) in [(false, false), (true, false), (true, true)] {
        let (_temp, fs) = host();
        install_previous(&fs);
        let snapshot = Snapshot {
            listener: Some(ACTIVE),
            wanted: ACTIVE,
            files: paths()
                .iter()
                .map(|path| fs.plan_backup(path).unwrap())
                .collect(),
        };
        write(&fs, JOURNAL, &serde_json::to_vec(&snapshot).unwrap(), 0o600).unwrap();
        if applying {
            for backup in &snapshot.files {
                fs.copy_backup(backup).unwrap();
            }
            write(&fs, APPLYING, b"", 0o600).unwrap();
            Candidate::render(&fs)
                .unwrap()
                .publish(&fs, Instant::now() + TIMEOUT)
                .unwrap();
        }
        if settled {
            write(&fs, DECISION, SETTLED, 0o600).unwrap();
        }
        let runner = Runner::new(&fs, Failure::None, ACTIVE);
        recover_locked(&fs, &runner).await.unwrap();
        let service = runner.service.lock().unwrap();
        let binary = read(&fs, Path::new(BINARY), 0o022).unwrap();
        assert_eq!(binary, if settled { NEXT } else { PREVIOUS });
        assert_eq!(
            service.probes,
            if settled { vec![] } else { vec![PREVIOUS] }
        );
        assert!(!exists(&fs, JOURNAL, 0o077).unwrap());
    }
}

#[tokio::test]
async fn unsuccessful_rollback_keeps_the_journal_for_startup_retry() {
    let (_temp, fs) = host();
    install_previous(&fs);
    let runner = Runner::new(&fs, Failure::RollbackLogin, ACTIVE);
    let error = transact(&fs, &runner, Apply::Release, None, Instant::now() + TIMEOUT)
        .await
        .unwrap_err();
    assert!(error.message.contains("Jailed SSH recovery also failed"));
    assert!(recovery_pending(&fs).unwrap());
    assert!(health(&fs).is_some());

    let next = Runner::new(&fs, Failure::None, ACTIVE);
    recover_locked(&fs, &next).await.unwrap();
    assert_eq!(next.service.lock().unwrap().probes, [PREVIOUS]);
    assert!(!exists(&fs, JOURNAL, 0o077).unwrap());
}
