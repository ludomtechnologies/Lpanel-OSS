mod access;
mod archive;
mod dump;
mod files;
pub(crate) mod services;
pub(crate) use services::mail::stage_name as mail_stage_name;
pub(super) use services::mail::{
    cleanup as clean_mail_worker, copy as copy_mail_worker, publish as publish_mail_worker,
};

use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate::cpanel as validate};
use ring::digest::{Context, SHA256};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat, openat2};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, timeout_at};

use super::{
    as_account, blocking, home, homes, run, storage_error, time_left, timed_out, verify_uid,
};
use crate::{
    account,
    command::Command,
    fs_root::{FsRoot, Owner},
    operations::Operations,
};

const INTAKE: &str = "/var/lib/lpanel/cpanel-imports";
const STATE: &str = "/var/lib/lpanel-agent/cpanel-import";
pub(crate) const TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[derive(Clone)]
pub(crate) struct RestoreReceipt {
    name: String,
    identity: String,
}

impl RestoreReceipt {
    fn new(input: &validate::Database) -> Self {
        Self {
            name: format!("restore-{}-{}", input.account_uid, input.database.id),
            identity: format!(
                "{} {} {} {} {}",
                input.archive,
                input.digest,
                input.source,
                input.database.name,
                input.database.db_user
            ),
        }
    }

    fn for_files(input: &validate::Files) -> Option<Self> {
        let id = input.import_id?;
        Some(Self {
            name: format!("files-{id}-{}", input.digest),
            identity: format!(
                "{} {} {} {}",
                input.archive, input.user, input.account_uid, input.digest
            ),
        })
    }

    fn completed(&self, fs: &FsRoot) -> Result<bool, ResponseError> {
        let directory = fs
            .durable_private_directory(Path::new(STATE))
            .map_err(storage_error)?;
        let mut file = match openat(
            &directory,
            self.name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(false),
            Err(error) => return Err(storage_error(error.into())),
        };
        let expected = format!("complete {}", self.identity);
        let mut stored = Vec::new();
        (&mut file)
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut stored)
            .map_err(storage_error)?;
        if stored == expected.as_bytes() {
            directory.sync_all().map_err(storage_error)?;
            return Ok(true);
        }
        Err(ResponseError::new(
            ErrorCode::Conflict,
            "cPanel publication needs administrator reconciliation before it can be retried",
        ))
    }

    pub(crate) fn store(&self, fs: &FsRoot, complete: bool) -> Result<(), ResponseError> {
        let owner = Owner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let state = if complete { "complete" } else { "publishing" };
        fs.write_atomic(
            PathBuf::from(STATE).join(&self.name),
            format!("{state} {}", self.identity).as_bytes(),
            0o600,
            owner,
        )
        .map_err(storage_error)
    }
}

fn open_archive(fs: &FsRoot, id: &str) -> io::Result<File> {
    // The panel data directory belongs to the API user and is inaccessible to tenants.
    let reader = super::reader()?;
    let parent = fs.service_directory(Path::new(INTAKE), reader.uid)?;
    let entry = File::from(openat2(
        &parent,
        format!("{id}.tar.gz"),
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?);
    let meta = entry.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.nlink() != 1 || meta.uid() != reader.uid
    {
        return Err(archive::invalid("invalid cPanel intake file"));
    }
    if meta.len() == 0 || meta.len() > archive::MAX_COMPRESSED {
        return Err(archive::invalid(
            "cPanel archive exceeds its compressed size limit",
        ));
    }
    File::open(crate::fs_root::directory_path(&entry))
}

fn digest(file: &File, deadline: Instant) -> io::Result<String> {
    let mut file = file;
    file.rewind()?;
    let mut context = Context::new(&SHA256);
    let mut buffer = [0; 64 * 1024];
    let mut length = 0;
    loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        length += count as u64;
        if length > archive::MAX_COMPRESSED {
            return Err(archive::invalid(
                "cPanel archive exceeds its compressed size limit",
            ));
        }
        context.update(&buffer[..count]);
    }
    file.rewind()?;
    Ok(data_encoding::HEXLOWER.encode(context.finish().as_ref()))
}

fn verify(fs: &FsRoot, id: &str, expected: &str, deadline: Instant) -> Result<File, ResponseError> {
    let file = open_archive(fs, id).map_err(import_error)?;
    if digest(&file, deadline).map_err(import_error)? != expected {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "cPanel archive changed after preview",
        ));
    }
    Ok(file)
}

fn import_error(error: io::Error) -> ResponseError {
    match error.kind() {
        io::ErrorKind::InvalidData => ResponseError::new(ErrorCode::Validation, error.to_string()),
        io::ErrorKind::NotFound => {
            ResponseError::new(ErrorCode::NotFound, "cPanel archive is unavailable")
        }
        io::ErrorKind::TimedOut => timed_out(),
        _ => {
            tracing::warn!(kind = ?error.kind(), "cPanel archive operation failed");
            ResponseError::new(
                ErrorCode::Conflict,
                "could not read or stage the cPanel archive",
            )
        }
    }
}

pub(crate) async fn inspect(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input = validate::inspect(params)?;
    let fs = ops.fs.clone();
    blocking(move || {
        let file = open_archive(&fs, &input.archive).map_err(import_error)?;
        let digest = digest(&file, deadline).map_err(import_error)?;
        let inventory = archive::inspect_with_services(
            &file,
            deadline.into_std(),
            true,
            Some(&services::tls::system_roots(&fs)),
        )
        .map_err(import_error)?;
        Ok(json!({"digest": digest, "inventory": inventory}))
    })
    .await
}

pub(crate) async fn site_access(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input = validate::access(params, &ops.fs.system_path("/etc/passwd"))?;
    let fs = ops.fs.clone();
    blocking(move || {
        let (owner, _) = account::ready_account(&fs, &input.user)?;
        verify_uid(owner, input.account_uid)?;
        let source = verify(&fs, &input.archive, &input.digest, deadline)?;
        let inventory = archive::inspect_with_services(
            &source,
            deadline.into_std(),
            false,
            Some(&rustls::RootCertStore::empty()),
        )
        .map_err(import_error)?;
        let rules: Map<String, Value> = inventory
            .access_rules
            .into_iter()
            .filter(|(_, access)| access.rules.has_rules())
            .map(|(domain, access)| {
                (
                    domain,
                    json!({"manual_review": access.manual_review, "rules": access.rules}),
                )
            })
            .collect();
        Ok(Value::Object(rules))
    })
    .await
}

pub(crate) async fn import_certificate(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    use zeroize::Zeroizing;

    let input = validate::service(params, &ops.fs.system_path("/etc/passwd"))?;
    let fs = ops.fs.clone();
    let paths = services::tls::paths(&input.domain);
    let archive = input.archive.clone();
    let domain = input.domain.clone();
    let expected = input.digest.clone();
    let bundle = blocking(move || {
        let source = verify(&fs, &archive, &expected, deadline)?;
        let mut files = std::collections::BTreeMap::new();
        archive::walk(
            &source,
            deadline.into_std(),
            |path, kind, size, _, _, data| {
                if paths.iter().any(|selected| selected == path) {
                    if !kind.is_file() || size > 256 * 1024 || files.contains_key(path) {
                        return Err(archive::invalid("invalid cPanel certificate entry"));
                    }
                    let mut contents = Zeroizing::new(String::new());
                    data.read_to_string(&mut contents)?;
                    if contents.len() as u64 != size {
                        return Err(archive::invalid("truncated cPanel certificate entry"));
                    }
                    files.insert(path.to_owned(), contents);
                }
                Ok(())
            },
        )
        .map_err(import_error)?;
        services::tls::bundle(&files, &domain).ok_or_else(|| {
            ResponseError::new(ErrorCode::NotFound, "cPanel certificate bundle is missing")
        })
    })
    .await?;
    let ops = ops.clone();
    tokio::spawn(async move {
        crate::site::ssl::install_cpanel(&ops, &input, bundle, deadline, |key| std::env::var(key))
            .await
    })
    .await
    .map_err(|error| storage_error(error.into()))?
}

pub(crate) struct MailSource {
    pub file: File,
    pub digest: String,
}

pub(crate) async fn mail_source(
    fs: &FsRoot,
    input: validate::Service,
    catch_all: Option<String>,
    deadline: Instant,
) -> Result<MailSource, ResponseError> {
    let fs = fs.clone();
    blocking(move || {
        let (owner, suspended) = account::ready_account(&fs, &input.user)?;
        verify_uid(owner, input.account_uid)?;
        if suspended {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "hosting account is suspended",
            ));
        }
        let file = verify(&fs, &input.archive, &input.digest, deadline)?;
        if let Some(catch_all) = catch_all {
            let inventory = archive::inspect_with_services(
                &file,
                deadline.into_std(),
                false,
                Some(&rustls::RootCertStore::empty()),
            )
            .map_err(import_error)?;
            let matches = inventory
                .services
                .catch_all(&input.domain)
                .is_some_and(|source| {
                    source == catch_all
                        || source.ends_with(&format!("@{}", input.domain))
                            && source.eq_ignore_ascii_case(&catch_all)
                });
            if !matches {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "review the source recipient rules before applying a catch-all",
                ));
            }
        }
        Ok(MailSource {
            file,
            digest: input.digest,
        })
    })
    .await
}

pub(crate) async fn mail_hashes(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    use lpanel_proto::validate::{argon2id_hash, local_part};

    let input = validate::service(params, &ops.fs.system_path("/etc/passwd"))?;
    crate::site::require_site_owner(&ops.fs, &input.user, &input.domain, deadline)?;
    let member = Path::new("homedir/etc").join(&input.domain).join("shadow");
    let source = mail_source(&ops.fs, input, None, deadline).await?;
    blocking(move || {
        let mut hashes = Map::new();
        let mut seen = false;
        archive::walk(
            &source.file,
            deadline.into_std(),
            |path, kind, size, _, _, data| {
                if path == member && kind.is_file() && size <= 256 * 1024 {
                    if seen {
                        return Err(archive::invalid("duplicate cPanel mailbox credentials"));
                    }
                    seen = true;
                    let mut contents = zeroize::Zeroizing::new(String::new());
                    data.read_to_string(&mut contents)?;
                    for line in contents.lines() {
                        if let Some((local, fields)) = line.split_once(':') {
                            let hash = fields.split(':').next().unwrap_or_default();
                            let hash = hash.strip_prefix("{ARGON2ID}").unwrap_or(hash);
                            if local_part(local, false).is_ok() && argon2id_hash(hash) {
                                hashes.insert(local.to_owned(), json!(hash));
                            }
                        }
                    }
                }
                Ok(())
            },
        )
        .map_err(import_error)?;
        Ok(Value::Object(hashes))
    })
    .await
}

pub(crate) async fn stage_mail(
    ops: &Operations,
    owner: Owner,
    directory: File,
    settings: &lpanel_proto::validate::MailDomain,
    source: MailSource,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let targets: Vec<_> = settings
        .mailboxes
        .iter()
        .map(|mailbox| services::mail::Target {
            local: mailbox.local.clone(),
            id: mailbox.id.clone(),
            quota_mb: mailbox.quota_mb,
        })
        .collect();
    let targets = serde_json::to_string(&targets).map_err(|error| storage_error(error.into()))?;
    let command = mail_worker("copy-cpanel-mail", owner, deadline)?
        .args([
            &settings.domain,
            &source.digest,
            &targets,
            &time_left(deadline)?.as_secs().max(1).to_string(),
        ])
        .with_input_file(source.file)
        .with_output_file(directory);
    run(
        ops,
        &command,
        deadline,
        "could not copy cPanel messages within the mailbox quotas",
    )
    .await
}

fn mail_worker(action: &str, owner: Owner, deadline: Instant) -> Result<Command, ResponseError> {
    Ok(Command::new(
        std::env::current_exe().map_err(storage_error)?,
        time_left(deadline)?,
    )
    .args(["backup-worker", action])
    .args([owner.uid.to_string(), owner.gid.to_string()]))
}

pub(crate) enum MailStageAction<'a> {
    Publish(&'a str),
    Cleanup,
}

pub(crate) async fn apply_mail_stage(
    ops: &Operations,
    owner: Owner,
    directory: File,
    ids: &[String],
    action: MailStageAction<'_>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let ids = serde_json::to_string(ids).map_err(|error| storage_error(error.into()))?;
    let command = match action {
        MailStageAction::Publish(digest) => {
            mail_worker("publish-cpanel-mail", owner, deadline)?.args([&ids, digest])
        }
        MailStageAction::Cleanup => mail_worker("clean-cpanel-mail", owner, deadline)?
            .args([&ids, &time_left(deadline)?.as_secs().max(1).to_string()]),
    };
    run(
        ops,
        &command.with_output_file(directory),
        deadline,
        "could not update cPanel Maildir staging",
    )
    .await
}

pub(crate) async fn import_files(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input = validate::files(params, &ops.fs.system_path("/etc/passwd"))?;
    let ops = ops.clone();
    // Finish publication and its receipt even if the requesting connection closes.
    tokio::spawn(async move { publish_files(&ops, input, deadline).await })
        .await
        .map_err(|error| storage_error(error.into()))?
}

async fn publish_files(
    ops: &Operations,
    input: validate::Files,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let _lock = ops.lock_account_database(&input.user, deadline).await?;
    let (owner, suspended) = account::ready_account(&ops.fs, &input.user)?;
    verify_uid(owner, input.account_uid)?;
    if suspended {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "hosting account is suspended",
        ));
    }
    let home = home(ops, &input.user, owner)?;
    let _storage = timeout_at(deadline, ops.backup_storage.lock())
        .await
        .map_err(|_| timed_out())?;
    let receipt = RestoreReceipt::for_files(&input);
    if let Some(receipt) = &receipt
        && receipt.completed(&ops.fs)?
    {
        return Ok(json!({}));
    }
    let fs = ops.fs.clone();
    let user = input.user;
    let (source, workspace) = blocking(move || {
        let source = verify(&fs, &input.archive, &input.digest, deadline)?;
        let inventory =
            archive::inspect(&source, deadline.into_std(), false).map_err(import_error)?;
        let workspace = homes::Workspace::new(&fs, &user, owner, inventory.file_bytes)
            .map_err(storage_error)?;
        Ok((source, workspace))
    })
    .await?;
    let result = async {
        let command = as_account(owner, deadline)?
            .args([std::env::current_exe().map_err(storage_error)?])
            .args(["backup-worker"]);
        let timeout = time_left(deadline)?.as_secs().max(1).to_string();
        let prepare = command
            .clone()
            .args([
                "prepare-cpanel",
                &workspace.entry_limit.to_string(),
                &timeout,
            ])
            .with_input_file(source)
            .with_output_file(workspace.staged.try_clone().map_err(storage_error)?);
        run(
            ops,
            &prepare,
            deadline,
            "could not stage cPanel files within the account's limits",
        )
        .await?;
        let publish = command
            .args([
                if input.check_only {
                    "check-cpanel"
                } else {
                    "publish-cpanel"
                },
                &time_left(deadline)?.as_secs().max(1).to_string(),
            ])
            .with_input_file(home)
            .with_output_file(workspace.staged.try_clone().map_err(storage_error)?);
        run(
            ops,
            &publish,
            deadline,
            "cPanel file destinations conflict or could not be published",
        )
        .await
    }
    .await;
    let result = result.and_then(|()| {
        if let Some(receipt) = receipt {
            receipt.store(&ops.fs, true)?;
        }
        Ok(())
    });
    blocking(move || {
        if let Err(error) = workspace.cleanup() {
            tracing::warn!(%error, "could not clean cPanel file staging");
        }
        result.map(|()| json!({}))
    })
    .await
}

pub(crate) async fn import_database(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input = validate::database(params, &ops.fs.system_path("/etc/passwd"))?;
    let receipt = RestoreReceipt::new(&input);
    let password = zeroize::Zeroizing::new(input.password);
    let _lock = ops.lock_account_database(&input.user, deadline).await?;
    let (owner, suspended) = account::ready_account(&ops.fs, &input.user)?;
    verify_uid(owner, input.account_uid)?;
    if suspended {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "hosting account is suspended",
        ));
    }
    let _storage = timeout_at(deadline, ops.backup_storage.lock())
        .await
        .map_err(|_| timed_out())?;
    let fs = ops.fs.clone();
    let saved = receipt.clone();
    let sql = blocking(move || {
        if saved.completed(&fs)? {
            return Ok(None);
        }
        let file = verify(&fs, &input.archive, &input.digest, deadline)?;
        let store = fs
            .durable_private_directory(Path::new(STATE))
            .map_err(storage_error)?;
        let stats = rustix::fs::fstatvfs(&store).map_err(|error| storage_error(error.into()))?;
        let available = super::available_scratch(&stats);
        let mut sql = None;
        let member = Path::new("mysql").join(format!("{}.sql", input.source));
        archive::walk(
            &file,
            deadline.into_std(),
            |path, kind, size, _, _, data| {
                if path == member {
                    if !kind.is_file()
                        || sql.is_some()
                        || size == 0
                        || size > archive::MAX_SQL.min(available)
                    {
                        return Err(archive::invalid("invalid or oversized cPanel SQL dump"));
                    }
                    let output = tempfile::tempfile_in(crate::fs_root::directory_path(&store))?;
                    {
                        let mut writer = BufWriter::new(super::LimitedWriter {
                            inner: &output,
                            quota: archive::MAX_SQL,
                            scratch: available,
                        });
                        let mut contents = data.take(size);
                        dump::sanitize(BufReader::new(&mut contents), &mut writer)?;
                        if contents.limit() != 0 {
                            return Err(archive::invalid("truncated cPanel SQL dump"));
                        }
                        writer.flush()?;
                    }
                    sql = Some(output);
                }
                Ok(())
            },
        )
        .map_err(import_error)?;
        sql.map(Some)
            .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "cPanel SQL dump not found"))
    })
    .await?;
    let Some(sql) = sql else {
        return Ok(json!({}));
    };
    super::restore_mysql(
        ops,
        &input.database,
        &password,
        owner.uid,
        super::reader().map_err(storage_error)?,
        (sql, deadline),
        Some(receipt),
    )
    .await?;
    Ok(json!({}))
}

pub(super) fn prepare_worker(
    stage: &File,
    archive: &File,
    limit: usize,
    timeout: Duration,
) -> io::Result<()> {
    files::prepare(stage, archive, limit, timeout)
}

pub(super) fn publish_worker(
    home: &File,
    stage: &File,
    check_only: bool,
    timeout: Duration,
) -> io::Result<()> {
    files::publish(home, stage, check_only, timeout)
}

#[cfg(test)]
#[test]
fn restore_receipt_distinguishes_an_interrupted_publication_from_a_lost_reply() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let receipt = RestoreReceipt {
        name: "restore-1001-45".into(),
        identity: "archive digest source destination login".into(),
    };
    assert!(!receipt.completed(&fs).unwrap());

    // If the process dies during publication, the database may already be
    // live. The next attempt cannot publish again without reconciliation.
    receipt.store(&fs, false).unwrap();
    let reopened = FsRoot::new(root.path()).unwrap();
    let error = receipt.completed(&reopened).unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains("administrator reconciliation"));

    // A successful publication followed by a lost RPC reply is replayable
    // as a receipt, even after restarting the agent.
    receipt.store(&fs, true).unwrap();
    assert!(receipt.completed(&reopened).unwrap());
    assert_eq!(
        std::fs::metadata(reopened.system_path(STATE).join(&receipt.name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let other = RestoreReceipt {
        identity: "different archive or database".into(),
        ..receipt
    };
    assert!(other.completed(&reopened).is_err());
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};

    use super::*;
    use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth};

    #[tokio::test]
    async fn lost_publication_reply_is_recovered_without_reopening_files() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let agent = Owner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let owner = if agent.uid == 0 {
            Owner {
                uid: 23001,
                gid: 23001,
            }
        } else if agent.uid >= 1000 && agent.gid >= 1000 {
            agent
        } else {
            return;
        };
        fs::create_dir_all(root.path().join("home")).unwrap();
        fs::create_dir_all(root.path().join("etc")).unwrap();
        fs::write(
            root.path().join("etc/passwd"),
            format!(
                "alice:x:{}:{}:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n",
                owner.uid, owner.gid
            ),
        )
        .unwrap();
        fs::write(
            root.path().join("etc/group"),
            format!("alice:x:{}:\n", owner.gid),
        )
        .unwrap();
        fs.write_atomic("/etc/shadow", b"alice:!:20000:0:99999:7:::\n", 0o600, agent)
            .unwrap();
        fs.durable_private_directory(Path::new("/var/lib/lpanel-agent/accounts"))
            .unwrap();
        fs.write_atomic(
            "/var/lib/lpanel-agent/accounts/alice.json",
            &serde_json::to_vec(&json!({
                "disk_mb": null,
                "state": {"phase": "ready", "owner": owner, "suspended": false, "quota_enforced": false}
            })).unwrap(),
            0o600,
            agent,
        ).unwrap();
        fs.create_account_home("alice", owner, owner.gid).unwrap();
        let published = root.path().join("home/alice/owner-unreadable");
        fs::write(&published, b"already published").unwrap();
        if agent.uid == 0 {
            nix::unistd::chown(
                &published,
                Some(nix::unistd::Uid::from_raw(owner.uid)),
                Some(nix::unistd::Gid::from_raw(owner.gid)),
            )
            .unwrap();
        }
        fs::set_permissions(&published, fs::Permissions::from_mode(0o000)).unwrap();

        let input = validate::Files {
            archive: "a".repeat(32),
            digest: "b".repeat(64),
            user: "alice".into(),
            account_uid: owner.uid,
            check_only: false,
            import_id: Some(42),
        };
        let receipt = RestoreReceipt::for_files(&input).unwrap();
        assert!(!receipt.completed(&fs).unwrap());
        receipt.store(&fs, true).unwrap();
        let runner = Arc::new(FakeRunner::default());
        let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
        // Neither an archive nor a staging tree is needed after the receipt commits.
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            publish_files(&ops, input, deadline).await.unwrap(),
            json!({})
        );
        assert!(runner.calls().is_empty());
        assert_eq!(published.metadata().unwrap().mode() & 0o777, 0);
    }
}
