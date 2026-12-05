use std::{
    collections::BTreeSet,
    fs::{self, File, Permissions},
    io::{self, BufReader, Read, Seek, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Output,
    time::Duration,
};

use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, BackupCreate, BackupDatabase, BackupKey, BackupRestore, DatabaseEngine},
};
use nix::unistd::{Gid, User, fchown, geteuid};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, openat, unlinkat};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    account,
    command::Command,
    database::{self, SOCKET},
    fs_root::{FsRoot, Owner, directory_path},
    operations::{Operations, timed_out},
    postgresql,
};

mod files;
mod homes;
#[cfg(test)]
pub(crate) mod tests;
mod worker;
pub(crate) use worker::verify_database_dump;

const STORE: &str = "/var/lib/lpanel-backups";
const FILES: &str = "files.tar";
const MANIFEST: &str = "manifest.json";
const MAX_PAYLOAD: u64 = 8 * 1024 * 1024 * 1024;
const MAX_MANIFEST: u64 = 2 * 1024 * 1024;
const MAX_ARCHIVE_STREAM: u64 = MAX_PAYLOAD + 4 * 1024 * 1024;
const MAX_COMPRESSED_ARCHIVE: u64 = 10 * 1024 * 1024 * 1024;
const FREE_SPACE_RESERVE: u64 = 256 * 1024 * 1024;
const STORE_SHARE_DIVISOR: u64 = 10;
const STAGING_PREFIX: &str = ".backup-";
const FAILED_DUMP_REASON: &str = "the database dump failed when this archive was created";
pub(crate) const TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Identity,
    Create,
    Restore,
    Delete,
    DatabaseRestoreStatus,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    owner: Owner,
    suspended: bool,
    account: BackupCreate,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    failed_databases: BTreeSet<i64>,
}

struct Store(File);

impl Store {
    fn open(fs: &FsRoot, group: u32) -> io::Result<Self> {
        fs.ensure_public_directory(Path::new(STORE))?;
        let dir = fs.trusted_directory(Path::new(STORE))?;
        fchown(&dir, None, Some(Gid::from_raw(group)))?;
        dir.set_permissions(Permissions::from_mode(0o750))?;
        dir.sync_all()?;
        Ok(Self(dir))
    }

    fn path(&self) -> PathBuf {
        directory_path(&self.0)
    }

    fn filename(account_id: i64, id: &str) -> String {
        format!("{account_id}-{id}.tar.gz")
    }

    fn open_archive(&self, account_id: i64, id: &str) -> io::Result<File> {
        let file = File::from(openat(
            &self.0,
            Self::filename(account_id, id),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o137 != 0
            || meta.nlink() != 1
        {
            return Err(io::Error::other("untrusted backup archive"));
        }
        Ok(file)
    }

    fn available_scratch(&self) -> io::Result<u64> {
        let stats = rustix::fs::fstatvfs(&self.0)?;
        Ok(available_scratch(&stats))
    }

    fn archive_limit(&self, disk_mb: u32) -> io::Result<u64> {
        let stats = rustix::fs::fstatvfs(&self.0)?;
        Ok((u64::from(disk_mb) * 1024 * 1024).min(space_share(&stats)))
    }

    fn replacement_allowance(
        &self,
        account_id: i64,
        disk_mb: u32,
        deadline: Instant,
    ) -> io::Result<u64> {
        let limit = self.archive_limit(disk_mb)?;
        let mut retained = 0u64;
        let mut count = 0;
        let prefix = format!("{account_id}-");
        for entry in fs::read_dir(self.path())? {
            check_deadline(deadline)?;
            let entry = entry?;
            let name = entry.file_name();
            let Some(archive) = name
                .to_str()
                .and_then(|name| name.strip_prefix(&prefix)?.strip_suffix(".tar.gz"))
            else {
                continue;
            };
            if validate::backup_key(account_id, archive).is_ok() {
                match self.open_archive(account_id, archive) {
                    Ok(archive) => {
                        retained = retained.saturating_add(archive_usage(&archive.metadata()?));
                        count += 1;
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => return Err(error),
                }
            }
        }
        // Only one replacement may overlap the retained byte budget.
        // Even after a plan downgrade, keep the sole usable archive until
        // its replacement has been verified.
        Ok(if count <= 1 || retained <= limit {
            limit
        } else {
            0
        })
    }

    fn delete(&self, key: &BackupKey) -> io::Result<()> {
        let file = match self.open_archive(key.account_id, &key.archive) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        // An unlinked archive held open by a download still occupies space.
        // Keep it visible to the quota calculation until its readers finish.
        flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        match unlinkat(
            &self.0,
            Self::filename(key.account_id, &key.archive),
            rustix::fs::AtFlags::empty(),
        ) {
            Ok(()) => self.0.sync_all(),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

fn archive_usage(meta: &fs::Metadata) -> u64 {
    meta.len().max(meta.blocks().saturating_mul(512))
}

fn space_share(stats: &rustix::fs::StatVfs) -> u64 {
    stats.f_blocks.saturating_mul(stats.f_frsize) / STORE_SHARE_DIVISOR
}

fn available_scratch(stats: &rustix::fs::StatVfs) -> u64 {
    stats
        .f_bavail
        .saturating_mul(stats.f_frsize)
        .saturating_sub(FREE_SPACE_RESERVE)
        .min(space_share(stats))
}

pub fn cleanup_staging(fs: &FsRoot) -> io::Result<()> {
    homes::cleanup_staging(fs)?;
    let dir = match fs.trusted_directory(Path::new(STORE)) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in fs::read_dir(directory_path(&dir))? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(STAGING_PREFIX.as_bytes())
        {
            fs::remove_file(entry.path())?;
        }
    }
    dir.sync_all()
}

pub fn run_worker(action: &str, args: &[String]) -> io::Result<()> {
    worker::run(action, args)
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let passwd = ops.fs.system_path("/etc/passwd");
    let reader = || {
        let user = std::env::var("LPANEL_ALLOWED_USER").unwrap_or_else(|_| "lpanel".into());
        User::from_name(&user)
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("backup reader group does not exist"))
    };
    let result = match action {
        Action::Identity => {
            let user = validate::db_list_params(params, &passwd)?;
            let _lock = ops.lock_account_database(user, deadline).await?;
            let (owner, _) = account::ready_account(&ops.fs, user)?;
            Ok(json!({"uid": owner.uid}))
        }
        Action::Create => {
            let input = validate::backup_create(params, &passwd)?;
            let mut result = create(
                ops,
                input,
                reader().map_err(storage_error)?.gid.as_raw(),
                deadline,
                archive_result,
            )
            .await;
            if let Ok(archive) = &mut result
                && let Some(databases) = archive["databases"].as_array_mut()
                && databases.iter().any(|db| db["engine"] == "mariadb")
            {
                let warning = match database::backup_restore_storage_status(&ops.fs, deadline).await
                {
                    Ok(status) => status.reason,
                    Err(_) => Some("the database restore storage could not be checked".into()),
                };
                for db in databases.iter_mut().filter(|db| db["engine"] == "mariadb") {
                    db["restore_storage_warning"] = json!(warning);
                }
            }
            result
        }
        Action::Restore => {
            let input = validate::backup_restore(params, &passwd)?;
            restore(ops, input, reader().map_err(storage_error)?, deadline).await
        }
        Action::Delete => {
            let key = validate::backup_delete(params)?;
            let fs = ops.fs.clone();
            blocking(move || {
                time_left(deadline)?;
                let store = Store::open(&fs, reader().map_err(storage_error)?.gid.as_raw())
                    .map_err(storage_error)?;
                time_left(deadline)?;
                store.delete(&key).map_err(storage_error)?;
                Ok(json!({}))
            })
            .await
        }
        Action::DatabaseRestoreStatus => {
            validate::backup_database_restore_status(params)?;
            let status = database::backup_restore_storage_status(&ops.fs, deadline).await?;
            Ok(json!(status))
        }
    };
    result.map_err(|error| {
        if matches!(action, Action::Create | Action::Restore)
            && error.message == timed_out().message
        {
            ResponseError::new(
                ErrorCode::Internal,
                format!(
                    "Backup or restore exceeded the {}-minute time limit.",
                    TIMEOUT.as_secs() / 60
                ),
            )
        } else {
            error
        }
    })
}

pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ResponseError> + Send + 'static,
) -> Result<T, ResponseError> {
    spawn_blocking(work)
        .await
        .map_err(|error| storage_error(io::Error::other(error)))?
}

enum Preparation {
    Existing(Value),
    New {
        store: Store,
        files: File,
        remaining: u64,
        limit: u64,
    },
}

fn prepare_create(
    fs: &FsRoot,
    input: &BackupCreate,
    group: u32,
    deadline: Instant,
    verify: impl FnOnce(&File, u64, Instant) -> Result<Value, ResponseError>,
) -> Result<Preparation, ResponseError> {
    time_left(deadline)?;
    let store = Store::open(fs, group).map_err(storage_error)?;
    let limit = store.archive_limit(input.disk_mb).map_err(storage_error)?;
    match store.open_archive(input.account_id, &input.archive) {
        Ok(file) => {
            flock(&file, FlockOperation::NonBlockingLockShared)
                .map_err(io::Error::from)
                .map_err(storage_error)?;
            if file.metadata().map_err(storage_error)?.nlink() != 1 {
                return Err(storage_error(io::ErrorKind::NotFound.into()));
            }
            return verify(&file, limit, deadline).map(Preparation::Existing);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(storage_error(error)),
    }
    if store
        .replacement_allowance(input.account_id, input.disk_mb, deadline)
        .map_err(storage_error)?
        == 0
    {
        return Err(storage_error(io::ErrorKind::QuotaExceeded.into()));
    }
    // Bound the total scratch space, including the archive written at publish.
    let remaining = (store.available_scratch().map_err(storage_error)? / 2).min(MAX_PAYLOAD);
    if remaining == 0 {
        return Err(storage_error(io::ErrorKind::StorageFull.into()));
    }
    let files = tempfile::tempfile_in(store.path()).map_err(storage_error)?;
    Ok(Preparation::New {
        store,
        files,
        remaining,
        limit,
    })
}

async fn create(
    ops: &Operations,
    input: BackupCreate,
    group: u32,
    deadline: Instant,
    verify: impl Fn(&File, u64, Instant) -> Result<Value, ResponseError> + Clone + Send + 'static,
) -> Result<Value, ResponseError> {
    let _lock = ops.lock_account_database(&input.user, deadline).await?;
    let (owner, suspended) = account::ready_account(&ops.fs, &input.user)?;
    verify_uid(owner, input.account_uid)?;
    let _storage = timeout_at(deadline, ops.backup_storage.lock())
        .await
        .map_err(|_| timed_out())?;
    let fs = ops.fs.clone();
    let verify_existing = verify.clone();
    let (input, preparation) = blocking(move || {
        let preparation = prepare_create(&fs, &input, group, deadline, verify_existing)?;
        Ok((input, preparation))
    })
    .await?;
    let (store, mut files, mut remaining, limit) = match preparation {
        Preparation::Existing(result) => return Ok(result),
        Preparation::New {
            store,
            files,
            remaining,
            limit,
        } => (store, files, remaining, limit),
    };
    let home = home(ops, &input.user, owner)?;
    let save = as_account(owner, deadline)?
        .args([std::env::current_exe().map_err(storage_error)?])
        .args(["backup-worker", "save-files"])
        .with_input_file(home)
        .with_output_file(files.try_clone().map_err(storage_error)?);
    let save = size_limit(save, remaining, deadline)?;
    run(ops, &save, deadline, "could not back up account files").await?;
    consume(&mut remaining, &mut files).map_err(storage_error)?;
    let mut dumps = Vec::new();
    let mut failed_databases = BTreeSet::new();
    for db in &input.databases {
        // Keep time to publish the files and successful dumps if a DB stalls.
        let budget = (time_left(deadline)? / 2).min(Duration::from_secs(60));
        let result = dump_database(
            ops,
            &input.user,
            db,
            &store,
            remaining,
            Instant::now() + budget,
        )
        .await;
        match result {
            Ok(mut dump) => {
                consume(&mut remaining, &mut dump).map_err(storage_error)?;
                dumps.push(dump);
            }
            Err(error) => {
                tracing::warn!(database = %db.name, reason = %error.message, "database backup failed");
                failed_databases.insert(db.id);
            }
        }
    }
    let manifest = Manifest {
        version: 1,
        owner,
        suspended,
        account: input,
        failed_databases,
    };
    blocking(move || {
        publish(store, manifest, files, dumps, group, deadline, |file| {
            verify(file, limit, deadline)
        })
    })
    .await
}

async fn dump_database(
    ops: &Operations,
    user: &str,
    db: &BackupDatabase,
    store: &Store,
    remaining: u64,
    deadline: Instant,
) -> Result<File, ResponseError> {
    let mut dump = tempfile::tempfile_in(store.path()).map_err(storage_error)?;
    let output = dump.try_clone().map_err(storage_error)?;
    match db.engine {
        DatabaseEngine::Postgresql => {
            postgresql::dump(ops, user, db, output, remaining, deadline).await?;
            postgresql::check_dump(&mut dump).map_err(storage_error)?;
        }
        DatabaseEngine::Mariadb => {
            let _service = timeout_at(deadline, ops.database_service.read())
                .await
                .map_err(|_| timed_out())?;
            timeout_at(
                deadline,
                database::verify_backup_database(ops, db, deadline),
            )
            .await
            .map_err(|_| timed_out())??;
            let command =
                mysql_dump_command(ops.mysql_provider, &ops.fs, &db.name, time_left(deadline)?)?
                    .with_output_file(output);
            let command = size_limit(command, remaining, deadline)?;
            run(
                ops,
                &command,
                deadline,
                "could not dump the account database",
            )
            .await?;
        }
    }
    let size = dump.metadata().map_err(storage_error)?.len();
    if size == 0 || size > remaining {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "database dump has invalid size",
        ));
    }
    Ok(dump)
}

fn mysql_dump_command(
    provider: database::Provider,
    fs: &FsRoot,
    name: &str,
    timeout: Duration,
) -> Result<Command, ResponseError> {
    let (tool, options) = provider.dump_client();
    Ok(Command::new(tool, timeout)
        .clear_environment()
        .args(["--no-defaults"])
        .args(options.iter().copied())
        .args((provider == database::Provider::Percona).then_some("--no-tablespaces"))
        .args([
            "--protocol=SOCKET",
            "--user=root",
            "--single-transaction",
            "--quick",
            "--hex-blob",
            "--default-character-set=utf8mb4",
            "--routines",
            "--events",
            "--skip-add-locks",
        ])
        .args([socket_arg(fs)?, "--".into(), name.into()]))
}

fn publish(
    store: Store,
    manifest: Manifest,
    files: File,
    dumps: Vec<File>,
    group: u32,
    deadline: Instant,
    verify: impl FnOnce(&File) -> Result<Value, ResponseError>,
) -> Result<Value, ResponseError> {
    let stage =
        stage_archive(&store, &manifest, files, dumps, group, deadline).map_err(storage_error)?;
    let result = verify(stage.as_file())?;
    let name = Store::filename(manifest.account.account_id, &manifest.account.archive);
    time_left(deadline)?;
    stage
        .persist_noclobber(store.path().join(name))
        .map_err(|error| storage_error(error.error))?;
    store.0.sync_all().map_err(storage_error)?;
    Ok(result)
}

fn stage_archive(
    store: &Store,
    manifest: &Manifest,
    files: File,
    dumps: Vec<File>,
    group: u32,
    deadline: Instant,
) -> io::Result<tempfile::NamedTempFile> {
    check_deadline(deadline)?;
    let mut stage = tempfile::Builder::new()
        .prefix(STAGING_PREFIX)
        .tempfile_in(store.path())?;
    let allowance = store.replacement_allowance(
        manifest.account.account_id,
        manifest.account.disk_mb,
        deadline,
    )?;
    let writer = LimitedWriter {
        inner: &mut stage,
        quota: allowance,
        scratch: store.available_scratch()?,
    };
    let mut archive = tar::Builder::new(GzEncoder::new(writer, Compression::fast()));
    let metadata = serde_json::to_vec(manifest)?;
    if metadata.len() as u64 > MAX_MANIFEST {
        return Err(io::Error::other("backup manifest exceeds its size limit"));
    }
    let mut header = tar::Header::new_gnu();
    header.set_size(metadata.len() as u64);
    header.set_mode(0o600);
    archive.append_data(&mut header, MANIFEST, &metadata[..])?;
    append(&mut archive, FILES, files, deadline)?;
    for (db, dump) in manifest
        .account
        .databases
        .iter()
        .filter(|db| !manifest.failed_databases.contains(&db.id))
        .zip(dumps)
    {
        append(&mut archive, &db_entry(db), dump, deadline)?;
    }
    archive.into_inner()?.finish()?;
    fchown(stage.as_file(), None, Some(Gid::from_raw(group)))?;
    stage
        .as_file()
        .set_permissions(Permissions::from_mode(0o640))?;
    stage.as_file().sync_all()?;
    if archive_usage(&stage.as_file().metadata()?) > allowance {
        return Err(io::ErrorKind::QuotaExceeded.into());
    }
    Ok(stage)
}

fn append(
    archive: &mut tar::Builder<impl Write>,
    name: &str,
    file: File,
    deadline: Instant,
) -> io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(file.metadata()?.len());
    header.set_mode(0o600);
    archive.append_data(&mut header, name, DeadlineReader(file, deadline))
}

async fn restore(
    ops: &Operations,
    input: BackupRestore<'_>,
    reader: User,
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
    let selected = input.database.clone();
    let account_id = input.account_id;
    let archive = input.archive.clone();
    let user = input.user.clone();
    let fs = ops.fs.clone();
    let group = reader.gid.as_raw();
    let source = blocking(move || {
        time_left(deadline)?;
        if selected.is_none() {
            crate::appinstall::check_backup_home_exchange(&fs, &user)?;
        }
        let store = Store::open(&fs, group).map_err(storage_error)?;
        let file = store
            .open_archive(account_id, &archive)
            .map_err(storage_error)?;
        flock(&file, FlockOperation::NonBlockingLockShared)
            .map_err(io::Error::from)
            .map_err(storage_error)?;
        if file.metadata().map_err(storage_error)?.nlink() != 1 {
            return Err(storage_error(io::ErrorKind::NotFound.into()));
        }
        extract(
            &store,
            file,
            (owner, account_id, &archive, &user),
            selected.as_ref(),
            deadline,
        )
        .map_err(storage_error)
    })
    .await?;
    if let (Some(db), Some(password)) = (&input.database, input.password) {
        if db.engine == DatabaseEngine::Postgresql {
            // Pass only a read-only descriptor to the unprivileged restore client.
            let source = File::open(directory_path(&source)).map_err(storage_error)?;
            return postgresql::restore(ops, &input.user, db, password, owner, source, deadline)
                .await
                .map(|()| json!({}));
        }
        let _service = timeout_at(deadline, ops.database_service.read())
            .await
            .map_err(|_| timed_out())?;
        let sql_bytes = source.metadata().map_err(storage_error)?.len();
        let source = blocking(move || {
            let file = File::open(directory_path(&source)).map_err(storage_error)?;
            worker::verify_database_dump(BufReader::new(DeadlineReader(file, deadline))).map_err(
                |error| {
                    if error.kind() == io::ErrorKind::InvalidData {
                        ResponseError::new(
                            ErrorCode::Conflict,
                            format!("Restore not supported for this database because {error}."),
                        )
                    } else {
                        storage_error(error)
                    }
                },
            )?;
            File::open(directory_path(&source)).map_err(storage_error)
        })
        .await?;
        // The staging login can allocate schema storage. Keep its client
        // separate from tenant processes so they cannot take its credential.
        let command = as_account(
            Owner {
                uid: reader.uid.as_raw(),
                gid: reader.gid.as_raw(),
            },
            deadline,
        )?
        .args([std::env::current_exe().map_err(storage_error)?])
        .args(["backup-worker", "stage-database"])
        .args([ops.mysql_provider.name()])
        .args([client_socket(&ops.fs)?])
        // FD 1 carries a read-only copy of the selected SQL to the worker.
        .with_output_file(source);
        database::restore_backup_database(
            ops,
            db,
            password,
            owner.uid,
            (sql_bytes, deadline),
            |schema, password| {
                let command = command
                    .args([schema])
                    .input(Zeroizing::new(password.as_bytes().to_vec()));
                async move {
                    run(
                        ops,
                        &command,
                        deadline,
                        "could not import the backup into the staging database",
                    )
                    .await
                }
            },
        )
        .await?;
    } else {
        let web_gid = account::web_group(&ops.fs)?;
        let source_size = source.metadata().map_err(storage_error)?.len();
        let fs = ops.fs.clone();
        let user = input.user.clone();
        let workspace = blocking(move || {
            time_left(deadline)?;
            homes::Workspace::new(&fs, &user, owner, source_size).map_err(storage_error)
        })
        .await?;
        let result = async {
            let command = as_account(owner, deadline)?
                .args([std::env::current_exe().map_err(storage_error)?])
                .args(["backup-worker"]);
            let prepare = command
                .clone()
                .args(["prepare-files", &workspace.entry_limit.to_string()])
                .with_output_file(workspace.staged.try_clone().map_err(storage_error)?)
                .with_input_file(source);
            run(
                ops,
                &prepare,
                deadline,
                "could not stage account files for restore",
            )
            .await?;
            Ok(command)
        }
        .await;
        let (workspace, result) = blocking(move || {
            let result = result.and_then(|command| {
                time_left(deadline)?;
                workspace
                    .prepare_web(owner, web_gid)
                    .map_err(storage_error)?;
                Ok(command)
            });
            Ok((workspace, result))
        })
        .await?;
        let result = async {
            let publish = result?
                .args(["publish-files"])
                .with_input_file(home)
                .with_output_file(workspace.staged.try_clone().map_err(storage_error)?);
            run(
                ops,
                &publish,
                deadline,
                "could not finish publishing archived files",
            )
            .await
        }
        .await;
        blocking(move || {
            if let Err(error) = workspace.cleanup() {
                tracing::warn!(%error, "could not remove backup restore workspace");
            }
            result
        })
        .await?;
    }
    Ok(json!({}))
}

fn extract(
    store: &Store,
    file: File,
    identity: (Owner, i64, &str, &str),
    database: Option<&BackupDatabase>,
    deadline: Instant,
) -> io::Result<File> {
    let mut archive = open_tar(file, deadline)?;
    let mut entries = archive.entries()?.raw(true);
    let manifest = read_manifest(&mut entries)?;
    let (owner, account, id, user) = identity;
    if manifest.version != 1
        || manifest.owner != owner
        || manifest.account.account_id != account
        || manifest.account.archive != id
        || manifest.account.user != user
    {
        return Err(io::Error::other(
            "backup does not match the current account",
        ));
    }
    let target = if let Some(db) = database {
        if !manifest.account.databases.iter().any(|saved| {
            saved.id == db.id
                && saved.name == db.name
                && saved.db_user == db.db_user
                && saved.engine == db.engine
        }) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "database is absent from the backup",
            ));
        }
        if manifest.failed_databases.contains(&db.id) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "database dump failed in this backup",
            ));
        }
        db_entry(db)
    } else {
        FILES.into()
    };
    // Stage the selected member and verify the complete gzip stream before
    // making any changes to the live account.
    let mut source = None;
    for entry in entries {
        let mut entry = entry?;
        if entry.path_bytes() == target.as_bytes() {
            if source.is_some()
                || !entry.header().entry_type().is_file()
                || entry.size() > MAX_PAYLOAD
            {
                return Err(io::Error::other("invalid backup member"));
            }
            if entry.size() > store.available_scratch()? {
                return Err(io::ErrorKind::StorageFull.into());
            }
            let mut file = tempfile::tempfile_in(store.path())?;
            if io::copy(&mut entry, &mut file)? != entry.size() {
                return Err(io::Error::other("incomplete backup member"));
            }
            file.rewind()?;
            source = Some(file);
        }
    }
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    source.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "backup contents not found"))
}

fn read_manifest<R: Read>(entries: &mut tar::Entries<'_, R>) -> io::Result<Manifest> {
    let manifest = entries
        .next()
        .transpose()?
        .ok_or_else(|| io::Error::other("missing backup manifest"))?;
    if manifest.path_bytes() != MANIFEST.as_bytes()
        || !manifest.header().entry_type().is_file()
        || manifest.size() > MAX_MANIFEST
    {
        return Err(io::Error::other("invalid backup manifest"));
    }
    let manifest: Manifest = serde_json::from_reader(manifest)?;
    if manifest
        .failed_databases
        .iter()
        .any(|id| !manifest.account.databases.iter().any(|db| db.id == *id))
    {
        return Err(io::Error::other(
            "invalid failed database in backup manifest",
        ));
    }
    Ok(manifest)
}

fn db_entry(db: &BackupDatabase) -> String {
    let suffix = match db.engine {
        DatabaseEngine::Mariadb => "sql",
        DatabaseEngine::Postgresql => "pgdump",
    };
    format!("databases/{}-{}.{suffix}", db.id, db.name)
}

fn verify_uid(owner: Owner, expected: u32) -> Result<(), ResponseError> {
    if owner.uid != expected {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "hosting account identity changed",
        ));
    }
    Ok(())
}

fn home(ops: &Operations, user: &str, owner: Owner) -> Result<File, ResponseError> {
    if owner.uid < 1000 || owner.gid == 0 {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "invalid hosting account identity",
        ));
    }
    ops.fs
        .open_account_home(user, owner, false)
        .map_err(storage_error)?
        .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "account home not found"))
}

fn as_account(owner: Owner, deadline: Instant) -> Result<Command, ResponseError> {
    Ok(Command::new("/usr/bin/setpriv", time_left(deadline)?)
        .args([
            format!("--reuid={}", owner.uid),
            format!("--regid={}", owner.gid),
        ])
        .args(["--clear-groups", "--no-new-privs", "--"]))
}

fn size_limit(command: Command, bytes: u64, deadline: Instant) -> Result<Command, ResponseError> {
    Ok(command.wrap(
        "/usr/bin/prlimit",
        [format!("--fsize={bytes}:{bytes}"), "--".into()],
        time_left(deadline)?,
    ))
}

fn client_socket(fs: &FsRoot) -> Result<PathBuf, ResponseError> {
    // system_path uses an agent-local descriptor, which closes on exec.
    fs::canonicalize(fs.system_path(SOCKET)).map_err(storage_error)
}

fn socket_arg(fs: &FsRoot) -> Result<std::ffi::OsString, ResponseError> {
    let mut arg = std::ffi::OsString::from("--socket=");
    arg.push(client_socket(fs)?);
    Ok(arg)
}

async fn run(
    ops: &Operations,
    command: &Command,
    deadline: Instant,
    message: &str,
) -> Result<(), ResponseError> {
    let mut command = command
        .clone()
        .clear_environment()
        .wait_for_exit_on_failure();
    command.timeout = time_left(deadline)?;
    match ops.runner.run(&command).await {
        Ok(Output { status, .. }) if status.success() => Ok(()),
        Ok(_) => Err(ResponseError::new(ErrorCode::CommandFailed, message)),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(timed_out()),
        Err(error) => Err(storage_error(error)),
    }
}

fn consume(remaining: &mut u64, file: &mut File) -> io::Result<()> {
    *remaining = remaining
        .checked_sub(file.metadata()?.len())
        .ok_or_else(|| io::Error::other("backup exceeds the storage limit"))?;
    file.rewind()
}

fn archive_result(file: &File, limit: u64, deadline: Instant) -> Result<Value, ResponseError> {
    verify_archive(file, limit, deadline).map_err(storage_error)
}

fn verify_archive(file: &File, limit: u64, deadline: Instant) -> io::Result<Value> {
    let meta = file.metadata()?;
    let mut reader = file.try_clone()?;
    reader.rewind()?;
    let mut archive = open_tar(reader, deadline)?;
    let mut entries = archive.entries()?.raw(true);
    let manifest = read_manifest(&mut entries)?;
    let databases = manifest.account.databases;
    let mut reported = Vec::with_capacity(databases.len());
    let mut remaining = MAX_PAYLOAD;
    for (name, db) in std::iter::once((FILES.to_owned(), None))
        .chain(databases.iter().map(|db| (db_entry(db), Some(db))))
    {
        if let Some(db) = db
            && manifest.failed_databases.contains(&db.id)
        {
            reported.push(json!({
                "id": db.id, "name": db.name, "db_user": db.db_user, "engine": db.engine,
                "restore_unsupported_reason": FAILED_DUMP_REASON,
            }));
            continue;
        }
        let entry = entries
            .next()
            .transpose()?
            .ok_or_else(|| io::Error::other("missing backup member"))?;
        if entry.path_bytes() != name.as_bytes() || !entry.header().entry_type().is_file() {
            return Err(io::Error::other("invalid backup member"));
        }
        remaining = remaining
            .checked_sub(entry.size())
            .ok_or_else(|| io::Error::other("backup exceeds the payload limit"))?;
        let size = entry.size();
        let mut contents = entry.take(size);
        if let Some(db) = db {
            let reason = match db.engine {
                DatabaseEngine::Mariadb => {
                    worker::database_restore_reason(BufReader::new(&mut contents))?
                }
                DatabaseEngine::Postgresql => {
                    let mut magic = [0; 5];
                    contents.read_exact(&mut magic)?;
                    if &magic != b"PGDMP" {
                        return Err(io::Error::other("invalid PostgreSQL backup member"));
                    }
                    None
                }
            };
            reported.push(json!({
                "id": db.id,
                "name": db.name,
                "db_user": db.db_user,
                "engine": db.engine,
                "restore_unsupported_reason": reason,
            }));
        }
        io::copy(&mut contents, &mut io::sink())?;
        if contents.limit() != 0 {
            return Err(io::Error::other("incomplete backup member"));
        }
    }
    if entries.next().transpose()?.is_some() {
        return Err(io::Error::other("unexpected backup member"));
    }
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    Ok(json!({
        "size_bytes": meta.len(),
        "storage_bytes": archive_usage(&meta),
        "storage_limit": limit,
        "databases": reported
    }))
}

type ArchiveReader = DeadlineReader<GzDecoder<DeadlineReader<File>>>;

fn open_tar(
    file: File,
    deadline: Instant,
) -> io::Result<tar::Archive<BoundedReader<ArchiveReader>>> {
    check_deadline(deadline)?;
    if file.metadata()?.len() > MAX_COMPRESSED_ARCHIVE {
        return Err(io::Error::other("backup exceeds the compressed size limit"));
    }
    let decoder = GzDecoder::new(DeadlineReader(file, deadline));
    Ok(tar::Archive::new(BoundedReader(
        DeadlineReader(decoder, deadline),
        MAX_ARCHIVE_STREAM,
    )))
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn storage_error(error: io::Error) -> ResponseError {
    if error.kind() == io::ErrorKind::NotFound {
        return ResponseError::new(ErrorCode::NotFound, "backup contents or storage not found");
    }
    if error.kind() == io::ErrorKind::TimedOut {
        return timed_out();
    }
    if error.kind() == io::ErrorKind::StorageFull {
        return ResponseError::new(ErrorCode::Conflict, "not enough space in the backup store");
    }
    if error.kind() == io::ErrorKind::QuotaExceeded {
        return ResponseError::new(
            ErrorCode::Conflict,
            "account backup storage allowance exceeded",
        );
    }
    tracing::warn!(kind = ?error.kind(), "backup storage operation failed");
    ResponseError::new(ErrorCode::Internal, "backup storage operation failed")
}

fn time_left(deadline: Instant) -> Result<Duration, ResponseError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(timed_out)
}

pub(crate) struct DeadlineReader<R>(pub(crate) R, pub(crate) Instant);

struct LimitedWriter<W> {
    inner: W,
    quota: u64,
    scratch: u64,
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.quota {
            return Err(io::ErrorKind::QuotaExceeded.into());
        }
        if buf.len() as u64 > self.scratch {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let wrote = self.inner.write(buf)?;
        self.quota -= wrote as u64;
        self.scratch -= wrote as u64;
        Ok(wrote)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<R: Read> Read for DeadlineReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        check_deadline(self.1)?;
        self.0.read(buf)
    }
}

struct BoundedReader<R>(R, u64);

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1 == 0 && !buf.is_empty() {
            return if self.0.read(&mut [0])? == 0 {
                Ok(0)
            } else {
                Err(io::Error::other(
                    "backup exceeds the decompressed size limit",
                ))
            };
        }
        let len = (buf.len() as u64).min(self.1) as usize;
        let read = self.0.read(&mut buf[..len])?;
        self.1 -= read as u64;
        Ok(read)
    }
}
