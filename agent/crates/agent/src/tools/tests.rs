use std::{
    future::Future,
    os::unix::{fs::symlink, process::ExitStatusExt},
    pin::Pin,
    process::{ExitStatus, Output},
    sync::{Arc, Mutex},
};

use data_encoding::HEXLOWER;

use super::*;
use crate::{
    command::{Command, CommandRunner},
    config_txn::RecoveryHealth,
    dispatch_with_context,
    fs_root::{COMMIT_GUARD_EXTENSION, TransactionWrite},
};

#[derive(Clone, Copy, PartialEq)]
enum Failure {
    None,
    WpChecksum,
    ComposerChecksum,
    ComposerInstaller,
    ComposerTimeout,
    ComposerStopUnconfirmed,
    ComposerOutputLink,
    WpFeed,
    WpFeedAndVerifyComposer,
    ComposerFeed,
    VerifyComposer,
}

struct Vendor {
    release: Mutex<(&'static str, Failure)>,
    calls: Mutex<Vec<Command>>,
    transient: Mutex<Option<(OsString, PathBuf)>>,
}

impl CommandRunner for Vendor {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(command.clone());
            let (version, failure) = *self.release.lock().unwrap();
            let args = &command.args;
            let wp = format!("{WP_RELEASES}/v{version}/wp-cli-{version}.phar");
            let wp_phar = format!("WP-CLI {version}");
            let setup = b"verified Composer installer fixture";
            let mut status = 0;
            let body = match command.program.to_str().unwrap() {
                "/usr/bin/prlimit" => {
                    assert!(args[0].to_str().unwrap().starts_with("--fsize="));
                    assert_eq!(args[1..4], ["--", "/usr/bin/curl", "--disable"]);
                    assert!(
                        args.windows(2)
                            .any(|pair| pair == ["--proto-redir", "=https"])
                    );
                    let output = args.iter().position(|arg| arg == "--output").unwrap() + 1;
                    let url = args.last().unwrap().to_str().unwrap();
                    match url {
                        WP_LATEST
                            if matches!(
                                failure,
                                Failure::WpFeed | Failure::WpFeedAndVerifyComposer
                            ) =>
                        {
                            status = 22;
                            Vec::new()
                        }
                        WP_LATEST => {
                            serde_json::to_vec(&json!({"tag_name": format!("v{version}")})).unwrap()
                        }
                        COMPOSER_VERSIONS if failure == Failure::ComposerFeed => {
                            b"invalid JSON".to_vec()
                        }
                        COMPOSER_VERSIONS => {
                            serde_json::to_vec(&json!({"stable": [{"version": version}]})).unwrap()
                        }
                        COMPOSER_CHECKSUM => {
                            hash(&SHA384, setup, failure == Failure::ComposerChecksum)
                        }
                        COMPOSER_INSTALLER => {
                            fs::write(&args[output], setup)?;
                            Vec::new()
                        }
                        url if url == format!("{wp}.sha512") => {
                            hash(&SHA512, wp_phar.as_bytes(), failure == Failure::WpChecksum)
                        }
                        url if url == wp => {
                            fs::write(&args[output], wp_phar)?;
                            Vec::new()
                        }
                        _ => panic!("unexpected download {url}"),
                    }
                }
                "/usr/bin/systemd-run" => {
                    assert!(args.iter().any(|arg| arg == "--property=DynamicUser=yes"));
                    assert!(args.iter().any(|arg| arg == "--wait"));
                    assert!(
                        args.iter()
                            .any(|arg| arg == format!("--version={version}").as_str())
                    );
                    assert!(!args.iter().any(|arg| arg == "--disable-tls"));
                    let workspace = Path::new(
                        args.iter()
                            .find_map(|arg| {
                                arg.to_str()?
                                    .strip_prefix("--property=BindPaths=\"")?
                                    .strip_suffix("\":/mnt")
                            })
                            .unwrap(),
                    );
                    assert_eq!(fs::read(workspace.join("installer.php"))?, setup);
                    assert_eq!(
                        fs::metadata(workspace.parent().unwrap())?.mode() & 0o777,
                        0o700
                    );
                    let phar = workspace.join("output/composer.phar");
                    match failure {
                        Failure::ComposerTimeout | Failure::ComposerStopUnconfirmed => {
                            let unit = args[0].to_str().unwrap().strip_prefix("--unit=").unwrap();
                            *self.transient.lock().unwrap() =
                                Some((unit.into(), workspace.to_owned()));
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                        Failure::ComposerInstaller => status = 1,
                        Failure::ComposerOutputLink => {
                            symlink(workspace.join("installer.php"), phar)?
                        }
                        _ => fs::write(phar, format!("Composer {version}"))?,
                    }
                    Vec::new()
                }
                "/usr/sbin/runuser" => {
                    assert_eq!(args[..4], ["-u", "nobody", "--", "/usr/bin/env"]);
                    assert_eq!(args[args.len() - 3], "/usr/bin/php");
                    assert_eq!(args.last().unwrap(), "--version");
                    let executable = Path::new(&args[args.len() - 2]);
                    let installed = fs::read(executable)?;
                    if matches!(
                        failure,
                        Failure::VerifyComposer | Failure::WpFeedAndVerifyComposer
                    ) && executable.ends_with("bin/composer")
                    {
                        status = 1;
                    }
                    installed
                }
                "/usr/bin/systemctl" => {
                    let transient = self.transient.lock().unwrap();
                    let (unit, workspace) = transient.as_ref().unwrap();
                    assert_eq!(args.last().unwrap(), unit);
                    assert!(
                        workspace.join("installer.php").is_file(),
                        "stage cleaned before unit stopped"
                    );
                    match args[0].to_str().unwrap() {
                        "stop" => Vec::new(),
                        "show" if failure == Failure::ComposerStopUnconfirmed => {
                            b"Job=14\nActiveState=deactivating\nLoadState=loaded\n".to_vec()
                        }
                        "show" => {
                            status = 1;
                            b"Job=\nActiveState=inactive\nLoadState=not-found\n".to_vec()
                        }
                        action => panic!("unexpected systemctl action {action}"),
                    }
                }
                program => panic!("unexpected command {program}"),
            };
            Ok(Output {
                status: ExitStatus::from_raw(status << 8),
                stdout: body,
                stderr: Vec::new(),
            })
        })
    }
}

fn hash(algorithm: &'static Algorithm, bytes: &[u8], corrupt: bool) -> Vec<u8> {
    let body = if corrupt {
        b"wrong vendor digest"
    } else {
        bytes
    };
    format!("{}\n", HEXLOWER.encode(digest(algorithm, body).as_ref())).into_bytes()
}

fn assert_current(root: &Path, version: &str) {
    for (tool, bin, label) in [
        ("wp-cli", "wp", "WP-CLI"),
        ("composer", "composer", "Composer"),
    ] {
        assert_eq!(
            fs::read_link(root.join(tool).join("current")).unwrap(),
            Path::new(version)
        );
        let command = root.join("bin").join(bin);
        assert_eq!(
            fs::read_to_string(&command).unwrap(),
            format!("{label} {version}")
        );
        let metadata = fs::metadata(command).unwrap();
        assert_eq!(metadata.uid(), geteuid().as_raw());
        assert_eq!(metadata.mode() & 0o7777, 0o755);
    }
}

fn assert_no_live_links(tools: &Path) {
    for link in [
        "wp-cli/current",
        "composer/current",
        "bin/wp",
        "bin/composer",
    ] {
        assert_eq!(
            fs::symlink_metadata(tools.join(link)).unwrap_err().kind(),
            io::ErrorKind::NotFound,
        );
    }
}

struct Fixture {
    _root: tempfile::TempDir,
    tools: PathBuf,
    ops: Operations,
    vendor: Arc<Vendor>,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("tool : test ")
            .tempdir()
            .unwrap();
        fs::create_dir_all(root.path().join("opt/lpanel")).unwrap();
        let vendor = Arc::new(Vendor {
            release: Mutex::new(("2.1.0", Failure::None)),
            calls: Mutex::default(),
            transient: Mutex::default(),
        });
        let ops = Operations::new(
            FsRoot::new(root.path()).unwrap(),
            vendor.clone(),
            RecoveryHealth::default(),
        );
        Self {
            tools: root.path().join("opt/lpanel/tools"),
            _root: root,
            ops,
            vendor,
        }
    }

    async fn ensure(
        &self,
        version: &'static str,
        failure: Failure,
    ) -> Result<Value, ResponseError> {
        *self.vendor.release.lock().unwrap() = (version, failure);
        self.vendor.calls.lock().unwrap().clear();
        ensure_tools(&self.ops, Instant::now() + Duration::from_secs(10)).await
    }
}

#[tokio::test]
async fn link_write_sync_and_commit_record_failures_restore_both_before_return() {
    for (failure, commit) in [
        (TransactionWrite::Write, false),
        (TransactionWrite::SyncLink, false),
        (TransactionWrite::Write, true),
    ] {
        let fixture = Fixture::new();
        fixture.ensure("2.1.0", Failure::None).await.unwrap();
        let root = fixture.tools.clone();
        let fs = fixture.ops.fs.clone();
        fixture.ops.fs.on_transaction_write(move |path, write| {
            if write != failure
                || if commit {
                    path.extension()
                        .is_none_or(|ext| ext != COMMIT_GUARD_EXTENSION)
                } else {
                    path != Tool::Composer.current()
                }
            {
                return Ok(());
            }
            assert_eq!(
                fs.lock_configuration().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(fs.journals()?.len(), 1);
            assert_eq!(
                fs::read_link(root.join("wp-cli/current"))?,
                Path::new("2.2.0")
            );
            let composer = if commit || write == TransactionWrite::SyncLink {
                "2.2.0"
            } else {
                "2.1.0"
            };
            assert_eq!(
                fs::read_link(root.join("composer/current"))?,
                Path::new(composer)
            );
            for phar in ["wp-cli/2.2.0/wp.phar", "composer/2.2.0/composer.phar"] {
                assert!(root.join(phar).is_file(), "both releases must be staged");
            }
            Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected tool publication failure",
            ))
        });
        let error = fixture.ensure("2.2.0", Failure::None).await.unwrap_err();
        assert!(
            error.message.contains("injected tool publication failure"),
            "{error:?}"
        );
        assert!(!error.message.contains("rollback failed"), "{error:?}");
        assert_current(&fixture.tools, "2.1.0");
        assert!(fixture.ops.fs.journals().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_failed_version_check_rolls_back_first_install_and_updates() {
    let fixture = Fixture::new();
    let error = fixture
        .ensure("2.1.0", Failure::VerifyComposer)
        .await
        .unwrap_err();
    assert!(
        matches!(error.code, ErrorCode::ConfigTestFailed),
        "{error:?}"
    );
    assert_no_live_links(&fixture.tools);
    assert!(fixture.ops.fs.journals().unwrap().is_empty());

    fixture.ensure("2.1.0", Failure::None).await.unwrap();
    fixture
        .ensure("2.2.0", Failure::VerifyComposer)
        .await
        .unwrap_err();
    assert_current(&fixture.tools, "2.1.0");
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn staging_refuses_to_write_directly_to_a_selected_release() {
    let fixture = Fixture::new();
    fixture.ensure("2.1.0", Failure::None).await.unwrap();
    let selected = fixture.tools.join("wp-cli/2.1.0/wp.phar");
    fs::remove_file(&selected).unwrap();
    assert!(fixture.ensure("2.1.0", Failure::None).await.is_err());
    assert!(!selected.exists());
    assert!(fixture.ops.fs.journals().unwrap().is_empty());
}

#[tokio::test]
async fn composer_timeout_stops_and_checks_the_unit_before_stage_cleanup() {
    for failure in [Failure::ComposerTimeout, Failure::ComposerStopUnconfirmed] {
        let fixture = Fixture::new();
        let error = fixture.ensure("2.1.0", failure).await.unwrap_err();
        assert!(error.message.contains("timed out"));
        let calls = fixture.vendor.calls.lock().unwrap();
        let (unit, workspace) = fixture.vendor.transient.lock().unwrap().clone().unwrap();
        let stop = &calls[calls.len() - 2];
        let verify = &calls[calls.len() - 1];
        assert_eq!(stop.program, "/usr/bin/systemctl");
        assert_eq!(stop.args[..2], ["stop", "--"]);
        assert_eq!(stop.args.last().unwrap(), &unit);
        assert_eq!(verify.program, "/usr/bin/systemctl");
        assert_eq!(verify.args[0], "show");
        assert_eq!(verify.args.last().unwrap(), &unit);
        assert_eq!(
            workspace.exists(),
            failure == Failure::ComposerStopUnconfirmed
        );
        assert_no_live_links(&fixture.tools);
    }
}

#[tokio::test]
async fn later_install_reclaims_the_composer_stage_after_verifying_shutdown() {
    let fixture = Fixture::new();
    fixture
        .ensure("2.1.0", Failure::ComposerStopUnconfirmed)
        .await
        .unwrap_err();
    let (_, workspace) = fixture.vendor.transient.lock().unwrap().clone().unwrap();
    assert!(workspace.exists());
    let unrelated = fixture.tools.join(".stage-stray");
    fs::write(&unrelated, b"keep").unwrap();

    fixture.ensure("2.1.0", Failure::None).await.unwrap();
    assert!(!workspace.exists());
    assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
}

#[tokio::test]
async fn feed_failures_use_installed_tools_only_when_both_verify() {
    let fixture = Fixture::new();
    assert!(fixture.ensure("2.1.0", Failure::WpFeed).await.is_err());
    fixture.ensure("2.1.0", Failure::None).await.unwrap();
    for (failure, name) in [
        (Failure::WpFeed, "wp-cli"),
        (Failure::ComposerFeed, "composer"),
    ] {
        let result = fixture.ensure("2.2.0", failure).await.unwrap();
        assert_eq!(result["wp_cli"], "2.1.0");
        assert_eq!(result["composer"], "2.1.0");
        let warnings = result["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0]
                .as_str()
                .unwrap()
                .starts_with(&format!("{name} version feed:"))
        );
        let calls = fixture.vendor.calls.lock().unwrap();
        assert_eq!(calls.len(), 4);
        assert!(
            calls[2..]
                .iter()
                .all(|call| call.program == "/usr/sbin/runuser")
        );
        assert_current(&fixture.tools, "2.1.0");
    }
    assert!(
        fixture
            .ensure("2.2.0", Failure::WpFeedAndVerifyComposer)
            .await
            .is_err()
    );
    fs::remove_file(fixture.tools.join("composer/2.1.0/composer.phar")).unwrap();
    assert!(fixture.ensure("2.2.0", Failure::WpFeed).await.is_err());
}

#[tokio::test]
async fn wire_install_updates_only_verified_tools_and_reuses_existing_versions() {
    let fixture = Fixture::new();
    let Fixture {
        ops, tools, vendor, ..
    } = &fixture;
    let deadline = || Instant::now() + Duration::from_secs(5);
    let request = br#"{"id":"tools","op":"tools.ensure","params":{}}"#;
    let invalid = br#"{"id":"tools","op":"tools.ensure","params":{"url":"https://example.com"}}"#;
    let response = dispatch_with_context(invalid, deadline(), ops).await;
    assert!(matches!(
        response.error.unwrap().code,
        ErrorCode::Validation
    ));
    assert!(vendor.calls.lock().unwrap().is_empty());

    let response = dispatch_with_context(request, deadline(), ops).await;
    assert_eq!(
        response.result,
        Some(json!({"wp_cli": "2.1.0", "composer": "2.1.0"}))
    );
    assert_current(tools, "2.1.0");

    vendor.calls.lock().unwrap().clear();
    let response = dispatch_with_context(request, deadline(), ops).await;
    assert!(response.ok);
    assert_eq!(
        vendor
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.program == "/usr/bin/prlimit")
            .count(),
        2,
        "only release feeds are fetched again"
    );

    for (failure, launches_installer, code) in [
        (Failure::WpChecksum, false, ErrorCode::CommandFailed),
        (Failure::ComposerChecksum, false, ErrorCode::CommandFailed),
        (Failure::ComposerInstaller, true, ErrorCode::CommandFailed),
        (Failure::ComposerOutputLink, true, ErrorCode::Internal),
    ] {
        *vendor.release.lock().unwrap() = ("2.2.0", failure);
        vendor.calls.lock().unwrap().clear();
        let response = dispatch_with_context(request, deadline(), ops).await;
        assert_eq!(
            std::mem::discriminant(&response.error.unwrap().code),
            std::mem::discriminant(&code)
        );
        assert_eq!(
            vendor
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|call| call.program == "/usr/bin/systemd-run"
                    && call.args.iter().any(|arg| arg == "--slice=system.slice")),
            launches_installer,
        );
        assert_current(tools, "2.1.0");
        assert!(!tools.join("wp-cli/2.2.0").exists());
        assert!(!tools.join("composer/2.2.0").exists());
    }

    *vendor.release.lock().unwrap() = ("2.2.0", Failure::None);
    let activation = ops.fs.lock_configuration().unwrap();
    let response = dispatch_with_context(request, deadline(), ops).await;
    let error = response.error.unwrap();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert_eq!(
        error.message,
        "panel activation holds the configuration lock"
    );
    assert_current(tools, "2.1.0");
    assert!(tools.join("wp-cli/2.2.0/wp.phar").is_file());
    assert!(tools.join("composer/2.2.0/composer.phar").is_file());
    drop(activation);

    let response = dispatch_with_context(request, deadline(), ops).await;
    assert!(response.ok);
    assert_current(tools, "2.2.0");
    assert!(tools.join("wp-cli/2.1.0/wp.phar").is_file());
    assert!(tools.join("composer/2.1.0/composer.phar").is_file());
}
