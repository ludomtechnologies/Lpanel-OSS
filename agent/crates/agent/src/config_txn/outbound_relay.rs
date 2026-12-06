//! Publish Postfix's outbound relay and its private SASL database together.
use super::*;
use crate::mail::{
    POSTFIX, SERVICE_TIMEOUT,
    relay::{self, BEGIN, HASH, LMDB, MAP},
};
use lpanel_proto::{ErrorCode, ResponseError};
use serde::Serialize;
use std::os::unix::fs::MetadataExt;
use zeroize::Zeroizing;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/outbound-relay.json";
const TARGETS: [&str; 4] = [POSTFIX, MAP, HASH, LMDB];
const STAGE: &str = "relay-next";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Staging,
    Applying,
    Committed,
    Restored,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RelayJournal {
    phase: Phase,
    previous_relayhost: String,
    backups: Vec<Backup>,
}

impl RelayJournal {
    fn store(&self, fs: &FsRoot) -> io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        fs.store_journal(Path::new(JOURNAL), &bytes)
    }

    fn load(fs: &FsRoot) -> io::Result<Self> {
        let journal: Self = serde_json::from_slice(&fs.read_journal(Path::new(JOURNAL))?)
            .map_err(io::Error::other)?;
        if !journal
            .backups
            .iter()
            .map(Backup::path)
            .eq(TARGETS.map(Path::new))
            || journal
                .backups
                .iter()
                .any(|backup| backup.symlink().is_some())
        {
            return Err(io::Error::other("invalid outbound relay journal"));
        }
        for backup in &journal.backups {
            fs.validate_backup(backup)?;
        }
        Ok(journal)
    }

    fn cleanup(&self, fs: &FsRoot) -> io::Result<()> {
        fs.sync_journals()?;
        for backup in &self.backups {
            if backup.path() != Path::new(POSTFIX) {
                fs.remove_file(&mail::staged(backup.path(), STAGE))?;
            }
            fs.discard_backup(backup)?;
        }
        remove_journal(fs, Path::new(JOURNAL)).map_err(io::Error::other)
    }
}

fn file_error(_: io::Error) -> ResponseError {
    ResponseError::new(
        ErrorCode::Internal,
        "Could not read or write outbound SMTP relay files.",
    )
}

fn command_error(message: &'static str) -> ResponseError {
    ResponseError::new(ErrorCode::ConfigTestFailed, message)
}

async fn run_private(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    message: &'static str,
    deadline: Instant,
) -> Result<std::process::Output, ResponseError> {
    let command = Command::new(program, SERVICE_TIMEOUT)
        .args(args.iter().copied())
        .clear_environment();
    // In particular, do not include output from commands that can read maps.
    timeout_at(deadline, runner.run(&command))
        .await
        .ok()
        .and_then(Result::ok)
        .filter(|result| result.status.success())
        .ok_or_else(|| command_error(message))
}

async fn postconf(
    runner: &dyn CommandRunner,
    setting: &str,
    deadline: Instant,
) -> Result<String, ResponseError> {
    let output = run_private(
        runner,
        "/usr/sbin/postconf",
        &["-h", setting],
        "Postfix did not report its outbound relay configuration.",
        deadline,
    )
    .await?;
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_owned())
        .map_err(|_| command_error("Invalid Postfix configuration response."))
}

async fn reload(
    runner: &dyn CommandRunner,
    expected: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    run_private(
        runner,
        "/usr/sbin/postfix",
        &["check"],
        "Postfix rejected the outbound relay configuration.",
        deadline,
    )
    .await?;
    run_private(
        runner,
        "/usr/sbin/postfix",
        &["reload"],
        "Postfix did not reload the outbound relay configuration.",
        deadline,
    )
    .await?;
    if postconf(runner, "relayhost", deadline).await? != expected {
        return Err(command_error(
            "Postfix did not confirm the expected outbound relay.",
        ));
    }
    Ok(())
}

async fn restore(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    journal: &mut RelayJournal,
) -> Result<(), ResponseError> {
    let mut failed = false;
    for backup in journal.backups.iter().rev() {
        failed |= fs.restore_backup(backup).is_err();
    }
    if failed {
        return Err(file_error(io::Error::other("outbound relay restore")));
    }
    reload(
        runner,
        &journal.previous_relayhost,
        Instant::now() + crate::REQUEST_TIMEOUT,
    )
    .await?;
    journal.phase = Phase::Restored;
    journal.store(fs).map_err(file_error)
}

pub(crate) async fn recover_locked(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> Result<(), ResponseError> {
    let mut journal = RelayJournal::load(fs).map_err(file_error)?;
    if matches!(journal.phase, Phase::Applying) {
        restore(fs, runner, &mut journal).await?;
    }
    journal.cleanup(fs).map_err(file_error)
}

struct RelayCredentials {
    backend: &'static str,
    value: Zeroizing<String>,
    padded: bool,
}

struct RelayChange {
    config: String,
    expected: String,
    database: Option<RelayCredentials>,
}

async fn transaction(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    change: RelayChange,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let file = fs
        .open_trusted_file(Path::new(POSTFIX), 0o022)
        .map_err(file_error)?;
    let attributes = file.metadata().map_err(file_error)?;
    let mode = attributes.mode() & 0o7777;
    let owner = Owner {
        uid: attributes.uid(),
        gid: attributes.gid(),
    };
    let mut journal = RelayJournal {
        phase: Phase::Staging,
        previous_relayhost: postconf(runner, "relayhost", deadline).await?,
        backups: TARGETS
            .iter()
            .map(|path| fs.plan_backup(Path::new(path)))
            .collect::<io::Result<_>>()
            .map_err(file_error)?,
    };
    journal.store(fs).map_err(file_error)?;
    let publication = async {
        for backup in &journal.backups {
            fs.copy_backup(backup).map_err(file_error)?;
        }
        journal.phase = Phase::Applying;
        journal.store(fs).map_err(file_error)?;

        let [main, source, hash, lmdb] = journal.backups.as_slice() else {
            return Err(command_error("Invalid outbound relay backup."));
        };
        if let Some(credential) = &change.database {
            let mut input =
                Zeroizing::new(format!("{} {}", change.expected, credential.value.as_str()));
            if credential.padded {
                input.push(relay::MAP_SENTINEL);
            }
            input.push('\n');
            let candidate = mail::staged(Path::new(MAP), STAGE);
            let backend = credential.backend;
            fs.write_atomic(&candidate, input.as_bytes(), 0o600, relay::owner())
                .map_err(file_error)?;
            let table = format!("{backend}:{}", candidate.display());
            run_private(
                runner,
                "/usr/sbin/postmap",
                &[&table],
                "Could not build the Postfix SASL map.",
                deadline,
            )
            .await?;
            let (database, unused) = if backend == "lmdb" {
                (lmdb, hash)
            } else {
                (hash, lmdb)
            };
            let generated = mail::staged(database.path(), STAGE);
            let file = fs
                .open_trusted_file(&generated, 0o077)
                .map_err(file_error)?;
            if !relay::private_map(&file.metadata().map_err(file_error)?) {
                return Err(command_error(
                    "The generated Postfix SASL map has unsafe permissions.",
                ));
            }
            file.sync_all().map_err(file_error)?;
            let lookup = relay::map_spec(backend, &candidate, credential.padded, false);
            let mut output = run_private(
                runner,
                "/usr/sbin/postmap",
                &["-q", &change.expected, &lookup],
                "Could not verify the Postfix SASL map.",
                deadline,
            )
            .await?;
            let actual = Zeroizing::new(std::mem::take(&mut output.stdout));
            if actual.strip_suffix(b"\n") != Some(credential.value.as_bytes()) {
                return Err(command_error(
                    "Postfix could not store the relay credential exactly.",
                ));
            }
            fs.publish_staged(&generated, database)
                .map_err(file_error)?;
            fs.publish_staged(&candidate, source).map_err(file_error)?;
            fs.remove_backed_up(unused).map_err(file_error)?;
        }
        fs.write_backed_up(main, change.config.as_bytes(), mode, owner)
            .map_err(file_error)?;
        if change.database.is_none() {
            for backup in [source, hash, lmdb] {
                fs.remove_backed_up(backup).map_err(file_error)?;
            }
        }
        reload(runner, &change.expected, deadline).await?;
        Ok(())
    }
    .await;

    if let Err(error) = publication {
        if matches!(journal.phase, Phase::Applying)
            && restore(fs, runner, &mut journal).await.is_err()
        {
            return Err(ResponseError::new(
                ErrorCode::Internal,
                "Could not restore the previous outbound relay. Recovery is pending.",
            ));
        }
        journal.cleanup(fs).map_err(file_error)?;
        return Err(error);
    }
    journal.phase = Phase::Committed;
    if journal.store(fs).is_err() {
        match RelayJournal::load(fs).map(|saved| saved.phase) {
            Ok(Phase::Committed) if fs.sync_journals().is_ok() => (),
            Ok(Phase::Applying) if restore(fs, runner, &mut journal).await.is_ok() => {
                journal.cleanup(fs).map_err(file_error)?;
                return Err(command_error(
                    "Could not commit the outbound relay configuration.",
                ));
            }
            _ => {
                return Err(command_error(
                    "Outbound relay commit could not be confirmed. Recovery is pending.",
                ));
            }
        }
    }
    if journal.cleanup(fs).is_err() {
        tracing::warn!("outbound relay snapshot cleanup is pending");
    }
    Ok(())
}

pub(crate) async fn set(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    input: relay::RelayInput,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let relay::RelayInput {
        host,
        port,
        username,
        password,
        adopt_existing,
    } = input;
    let existing = relay::config(fs)?;
    let view = relay::parse_config(&existing, adopt_existing)?;
    if view.unmanaged && !adopt_existing {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Postfix has unmanaged outbound relay settings. Confirm adoption to replace them.",
        ));
    }
    let target = format!("[{host}]:{port}");
    let previous = view
        .relayhost
        .as_deref()
        .map(|previous| relay::credential(fs, previous, view.padded))
        .transpose()?
        .flatten();
    let password = password
        .or_else(|| {
            previous
                .as_ref()
                .and_then(|old| old.split_once(':'))
                .map(|(_, password)| Zeroizing::new(password.to_owned()))
        })
        .ok_or_else(|| {
            ResponseError::new(ErrorCode::Validation, "Supply the SMTP relay password.")
        })?;
    let padded = password
        .as_bytes()
        .last()
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c'));
    let credential = Zeroizing::new(format!("{username}:{}", password.as_str()));
    let backend = match postconf(runner, "default_database_type", deadline)
        .await?
        .as_str()
    {
        "hash" => "hash",
        "lmdb" => "lmdb",
        _ => {
            return Err(command_error(
                "Postfix must use a hash or lmdb default indexed map.",
            ));
        }
    };
    let wrapper = if port == 465 { "yes" } else { "no" };
    let map = relay::map_spec(backend, Path::new(MAP), padded, true);
    let block = format!(
        "{BEGIN}\nrelayhost = {target}\nsmtp_sasl_auth_enable = yes\n\
        smtp_sasl_password_maps = {map}\nsmtp_sasl_security_options = noanonymous\n\
        smtp_sasl_tls_security_options = noanonymous\nsmtp_tls_security_level = encrypt\n\
        smtp_tls_wrappermode = {wrapper}\n# END LPANEL OUTBOUND RELAY\n"
    );
    if !view.unmanaged
        && previous.as_deref() == Some(&*credential)
        && existing.contains(&block)
        && view.map_type == Some(backend)
        && relay::map_permissions(fs, Path::new(relay::map_path(backend))).map_err(file_error)?
    {
        return Ok(());
    }
    let mut config = view.without_relay;
    if !config.is_empty() && !config.ends_with('\n') {
        config.push('\n');
    }
    config.push_str(&block);
    transaction(
        fs,
        runner,
        RelayChange {
            config,
            expected: target,
            database: Some(RelayCredentials {
                backend,
                value: credential,
                padded,
            }),
        },
        deadline,
    )
    .await
}

pub(crate) async fn disable(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let existing = relay::config(fs)?;
    let view = relay::parse_config(&existing, false)?;
    if view.relayhost.is_none()
        && [MAP, HASH, LMDB]
            .iter()
            .try_fold(true, |absent, path| {
                fs.path_exists(Path::new(path))
                    .map(|exists| absent && !exists)
            })
            .map_err(file_error)?
    {
        return Ok(());
    }
    let expected = crate::mail::spam::postfix_value(&view.without_relay, "relayhost", "");
    transaction(
        fs,
        runner,
        RelayChange {
            config: view.without_relay,
            expected,
            database: None,
        },
        deadline,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;
    use std::{
        fs,
        future::Future,
        os::unix::fs::PermissionsExt,
        pin::Pin,
        process::{ExitStatus, Output},
        sync::atomic::{AtomicBool, AtomicUsize},
    };

    use super::*;

    struct Postfix {
        root: PathBuf,
        reloads: AtomicUsize,
        wrong_confirmation: AtomicBool,
        backend: &'static str,
    }

    impl CommandRunner for Postfix {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                use std::sync::atomic::Ordering::Relaxed;
                let args: Vec<_> = command
                    .args
                    .iter()
                    .map(|arg| arg.to_str().unwrap())
                    .collect();
                let stdout = match (command.program.to_str().unwrap(), args.as_slice()) {
                    ("/usr/sbin/postconf", ["-h", "default_database_type"]) => {
                        format!("{}\n", self.backend)
                    }
                    ("/usr/sbin/postconf", ["-h", "relayhost"]) => {
                        if self.reloads.load(Relaxed) == 3
                            && self.wrong_confirmation.swap(false, Relaxed)
                        {
                            "incorrect.example.test\n".into()
                        } else {
                            let config = fs::read_to_string(self.root.join("etc/postfix/main.cf"))?;
                            format!(
                                "{}\n",
                                crate::mail::spam::postfix_value(&config, "relayhost", "")
                            )
                        }
                    }
                    ("/usr/sbin/postmap", [table]) => {
                        let (backend, path) = table.split_once(':').unwrap();
                        assert_eq!(backend, self.backend);
                        let path = self.root.join(path.trim_start_matches('/'));
                        let suffix = if backend == "lmdb" { "lmdb" } else { "db" };
                        let database = path.with_extension(suffix);
                        fs::copy(&path, &database)?;
                        fs::set_permissions(&database, fs::Permissions::from_mode(0o600))?;
                        String::new()
                    }
                    ("/usr/sbin/postmap", ["-q", target, table]) => {
                        let padded = table.starts_with("pipemap:{");
                        let index = if padded {
                            let (index, decode) = table
                                .strip_prefix("pipemap:{")
                                .unwrap()
                                .split_once(',')
                                .unwrap();
                            assert_eq!(decode, "regexp:{{/^(.*)X$/ $1}}}");
                            index
                        } else {
                            table
                        };
                        let path = index.split_once(':').unwrap().1;
                        let bytes =
                            fs::read_to_string(self.root.join(path.trim_start_matches('/')))?;
                        let mapped = bytes
                            .strip_prefix(&format!("{target} "))
                            .unwrap()
                            .trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
                        let value = if padded {
                            mapped.strip_suffix(relay::MAP_SENTINEL).unwrap()
                        } else {
                            mapped
                        };
                        format!("{value}\n")
                    }
                    ("/usr/sbin/postfix", ["check"]) => String::new(),
                    ("/usr/sbin/postfix", ["reload"]) => {
                        self.reloads.fetch_add(1, Relaxed);
                        String::new()
                    }
                    _ => panic!("unexpected fake Postfix command: {command:?}"),
                };
                Ok(Output {
                    status: ExitStatus::from_raw(0),
                    stdout: stdout.into_bytes(),
                    stderr: vec![],
                })
            })
        }
    }

    fn input(password: Option<&str>, adopt_existing: bool) -> relay::RelayInput {
        relay::RelayInput {
            host: "relay.example.test".into(),
            port: 465,
            username: "user".into(),
            password: password.map(|value| Zeroizing::new(value.to_owned())),
            adopt_existing,
        }
    }

    #[tokio::test]
    async fn adoption_rotation_noop_rollback_and_disable() {
        use std::sync::atomic::Ordering::Relaxed;
        for backend in ["hash", "lmdb"] {
            let root = tempfile::tempdir().unwrap();
            let fs = FsRoot::new(root.path()).unwrap();
            fs::create_dir_all(root.path().join("etc/postfix")).unwrap();
            let runner = Postfix {
                root: root.path().to_owned(),
                backend,
                reloads: AtomicUsize::new(0),
                wrong_confirmation: AtomicBool::new(false),
            };
            let original = b"# before\nrelayhost = [old.example.test]:587\nsmtp_sasl_password_maps = hash:/other\n # retained comment\n   hash:/other2\n# after\n";
            let main = root.path().join("etc/postfix/main.cf");
            fs::write(&main, original).unwrap();
            let finish_by = || Instant::now() + SERVICE_TIMEOUT;
            assert!(matches!(
                set(&fs, &runner, input(Some("first"), false), finish_by())
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::Conflict
            ));
            assert_eq!(fs::read(&main).unwrap(), original);

            set(&fs, &runner, input(Some("first"), true), finish_by())
                .await
                .unwrap();
            let managed = fs::read_to_string(&main).unwrap();
            assert!(managed.contains("smtp_tls_wrappermode = yes"));
            assert!(managed.contains("# retained comment"));
            assert!(!managed.contains("/other"));
            let map = root.path().join(MAP.trim_start_matches('/'));
            let database = root
                .path()
                .join(relay::map_path(backend).trim_start_matches('/'));
            for path in [&map, &database] {
                assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
            }

            set(&fs, &runner, input(None, false), finish_by())
                .await
                .unwrap();
            assert_eq!(runner.reloads.load(Relaxed), 1);
            set(&fs, &runner, input(Some("rotated"), false), finish_by())
                .await
                .unwrap();
            let rotated = fs::read(&map).unwrap();
            assert!(rotated.ends_with(b":rotated\n"));
            let compiled = fs::read(&database).unwrap();

            runner.wrong_confirmation.store(true, Relaxed);
            let mut changed = input(Some("other"), false);
            changed.port = 587;
            assert!(set(&fs, &runner, changed, finish_by()).await.is_err());
            assert_eq!(runner.reloads.load(Relaxed), 4);
            assert_eq!(fs::read_to_string(&main).unwrap(), managed);
            assert_eq!(fs::read(&map).unwrap(), rotated);
            assert_eq!(fs::read(&database).unwrap(), compiled);
            assert!(!fs.path_exists(Path::new(JOURNAL)).unwrap());

            disable(&fs, &runner, finish_by()).await.unwrap();
            disable(&fs, &runner, finish_by()).await.unwrap();
            assert_eq!(runner.reloads.load(Relaxed), 5);
            assert!(!map.exists() && !database.exists());
            set(
                &fs,
                &runner,
                input(Some("leading and trailing \t"), false),
                finish_by(),
            )
            .await
            .unwrap();
            let padded = fs::read_to_string(&main).unwrap();
            assert!(padded.contains("regexp:{{/^(.*)X$$/ $$1}}}"));
            assert_eq!(
                relay::credential(&fs, "[relay.example.test]:465", true)
                    .unwrap()
                    .unwrap()
                    .as_str(),
                "user:leading and trailing \t"
            );
            set(&fs, &runner, input(None, false), finish_by())
                .await
                .unwrap();
            assert_eq!(runner.reloads.load(Relaxed), 6);
            disable(&fs, &runner, finish_by()).await.unwrap();
            assert_eq!(
                fs::read_to_string(&main).unwrap(),
                "# before\n # retained comment\n# after\n"
            );
        }
    }
}
