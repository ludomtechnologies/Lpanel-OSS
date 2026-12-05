use std::{
    io::{Read, Seek, Write},
    os::unix::fs::PermissionsExt,
};

use lpanel_proto::validate::BackupDatabase;
use nix::unistd::{Gid, Uid, fchown};

use super::*;

fn verify_receipt(fs: &FsRoot, user: &str, db: &BackupDatabase) -> Result<(), ResponseError> {
    if receipt(fs, user, &db.name)?
        .is_some_and(|saved| saved.db_user == db.db_user && saved.phase == Phase::Ready)
    {
        Ok(())
    } else {
        Err(conflict(
            "PostgreSQL backup database does not match the hosting account",
        ))
    }
}

pub(crate) async fn dump(
    ops: &Operations,
    user: &str,
    db: &BackupDatabase,
    output: File,
    bytes: u64,
    deadline: Instant,
) -> Result<(), ResponseError> {
    verify_receipt(&ops.fs, user, db)?;
    let cluster = Cluster::new(ops, user, deadline)?;
    dump_database(cluster, &db.name, output, bytes).await
}

pub(super) async fn dump_database(
    cluster: Cluster<'_>,
    name: &str,
    output: File,
    bytes: u64,
) -> Result<(), ResponseError> {
    let deadline = cluster.deadline;
    let login = backup_role(name);
    let mut entropy = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(&mut *entropy)
        .map_err(|_| internal("Random generation unavailable"))?;
    let password = Zeroizing::new(HEXLOWER.encode(&*entropy));
    let owner = cluster.owner;
    let pass = Passfile::new(cluster.fs, name, &login, &password, owner)?;
    let command = pass
        .command(
            cluster
                .client("pg_dump", name, &login)?
                .args([
                    "--format=custom",
                    "--compress=0",
                    "--no-privileges",
                    "--lock-wait-timeout=5000",
                ])
                .with_output_file(output),
            owner,
            deadline,
        )?
        .wrap(
            "/usr/bin/prlimit",
            [format!("--fsize={bytes}:{bytes}"), "--".into()],
            remaining(deadline)?,
        );
    let result = async {
        // Keep the RLS bypass on the dedicated read-only login throughout
        // pg_dump's read-only transaction.
        let verifier = scram(&password)?;
        let sql = Zeroizing::new(format!(
            "ALTER ROLE \"{login}\" INHERIT BYPASSRLS LOGIN PASSWORD '{verifier}';",
            verifier = verifier.as_str()
        ));
        cluster.sql(ADMIN_DB, &sql).await?;
        run(
            cluster.runner,
            &command,
            "Could not dump the PostgreSQL database",
        )
        .await?;
        Ok(())
    }
    .await;
    // The backup login has a fresh random verifier even if cleanup must wait for a retry.
    let cleanup = Cluster {
        deadline: Instant::now() + Duration::from_secs(10),
        ..cluster
    };
    cleanup
        .sql(
            ADMIN_DB,
            &format!("ALTER ROLE \"{login}\" NOLOGIN NOBYPASSRLS PASSWORD NULL;"),
        )
        .await?;
    result
}

const RESTORE_EXPANSION: u64 = 4;
const WAL_MARGIN: u64 = 512 * 1024 * 1024;
pub(crate) const TEMP_STORAGE_PATH: &str = "/var/lib/lpanel-postgresql/base/pgsql_tmp";
pub(crate) const STORAGE_PATHS: [&str; 3] = [
    component::DATA,
    "/var/lib/lpanel-postgresql/base",
    "/var/lib/lpanel-postgresql/pg_wal",
];

pub(crate) fn check_dump(file: &mut File) -> io::Result<()> {
    let mut magic = [0; 5];
    file.rewind()?;
    file.read_exact(&mut magic)?;
    if &magic != b"PGDMP" {
        return Err(io::Error::other("invalid PostgreSQL backup member"));
    }
    file.rewind()
}

fn require_headroom(fs: &FsRoot, bytes: u64) -> Result<(), ResponseError> {
    let available = STORAGE_PATHS.iter().try_fold(u64::MAX, |free, path| {
        fs.mount_usage(path).map(|usage| free.min(usage[1]))
    });
    let available = available.and_then(|free| match fs.mount_usage(TEMP_STORAGE_PATH) {
        Ok(usage) => Ok(free.min(usage[1])),
        // PostgreSQL creates this lazily on the already measured base volume.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(free),
        Err(error) => Err(error),
    });
    require_available(available, bytes)
}

fn require_available(available: io::Result<u64>, bytes: u64) -> Result<(), ResponseError> {
    let available = available.map_err(|_| conflict(
        "PostgreSQL restore requires a free-space reading for the data, temporary and WAL volumes"
    ))?;
    let required = bytes
        .saturating_mul(RESTORE_EXPANSION)
        .saturating_add(WAL_MARGIN);
    if available < required {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            format!(
                "Insufficient PostgreSQL restore headroom: {required} bytes required, {available} available"
            ),
        ));
    }
    Ok(())
}

pub(crate) async fn restore(
    ops: &Operations,
    user: &str,
    db: &BackupDatabase,
    password: &str,
    owner: Owner,
    mut source: File,
    deadline: Instant,
) -> Result<(), ResponseError> {
    verify_receipt(&ops.fs, user, db)?;
    check_dump(&mut source).map_err(|_| conflict("Invalid PostgreSQL restore archive"))?;
    let bytes = source.metadata().map_err(fs_error)?.len();
    let cluster = Cluster::new(ops, user, deadline)?;
    require_headroom(&ops.fs, bytes)?;
    let pass = Passfile::new(cluster.fs, &db.name, &db.db_user, password, owner)?;
    let command = pass.command(
        cluster
            .client("pg_restore", &db.name, &db.db_user)?
            .args([
                "--format=custom",
                "--single-transaction",
                "--clean",
                "--if-exists",
                "--no-owner",
                "--no-privileges",
                "--no-tablespaces",
            ])
            .with_input_file(source),
        owner,
        deadline,
    )?;
    run(
        cluster.runner,
        &command,
        "Could not restore the PostgreSQL database",
    )
    .await?;
    Ok(())
}

struct Passfile(tempfile::TempDir);

impl Passfile {
    fn new(
        fs: &FsRoot,
        database: &str,
        login: &str,
        password: &str,
        owner: Owner,
    ) -> Result<Self, ResponseError> {
        // Keep the pathname in volatile storage. The file is readable only by the
        // client UID, which already owns this credential or is the postgres UID.
        let run = fs.trusted_directory(Path::new("/run")).map_err(fs_error)?;
        let base = std::fs::read_link(crate::fs_root::directory_path(&run)).map_err(fs_error)?;
        let directory = tempfile::Builder::new()
            .prefix(".lpanel-pg-")
            .tempdir_in(base)
            .map_err(fs_error)?;
        let path = directory.path().join("pgpass");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(fs_error)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(fs_error)?;
        let record = Zeroizing::new(format!(
            "*:{PORT}:{database}:{login}:{}\n",
            password.replace(':', "\\:")
        ));
        file.write_all(record.as_bytes()).map_err(fs_error)?;
        fchown(
            &file,
            Some(Uid::from_raw(owner.uid)),
            Some(Gid::from_raw(owner.gid)),
        )
        .map_err(|error| fs_error(error.into()))?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o711))
            .map_err(fs_error)?;
        Ok(Self(directory))
    }

    fn command(
        &self,
        command: Command,
        owner: Owner,
        deadline: Instant,
    ) -> Result<Command, ResponseError> {
        let mut setting = std::ffi::OsString::from("PGPASSFILE=");
        setting.push(self.0.path().join("pgpass"));
        let time = remaining(deadline)?;
        Ok(command
            .wrap(
                "/usr/bin/env",
                [
                    setting,
                    "PGOPTIONS=-c client_connection_check_interval=100ms".into(),
                ],
                time,
            )
            .wrap(
                "/usr/bin/setpriv",
                [
                    format!("--reuid={}", owner.uid),
                    format!("--regid={}", owner.gid),
                    "--clear-groups".into(),
                    "--no-new-privs".into(),
                    "--".into(),
                ],
                time,
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_space_accounts_for_expansion_and_wal_and_fails_closed() {
        let bytes = 200 * 1024 * 1024;
        let required = bytes * RESTORE_EXPANSION + WAL_MARGIN;
        assert!(require_available(Ok(required), bytes).is_ok());
        let low = require_available(Ok(required - 1), bytes).unwrap_err();
        assert!(
            low.message
                .contains("Insufficient PostgreSQL restore headroom")
        );
        let missing = require_available(Err(io::ErrorKind::NotFound.into()), bytes).unwrap_err();
        assert!(missing.message.contains("requires a free-space reading"));
    }
}
