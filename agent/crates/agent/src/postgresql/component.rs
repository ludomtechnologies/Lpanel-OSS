use std::{io::Read, path::Path, time::Duration};

use crate::{
    account::config_error,
    config_txn::ConfigGuard,
    fs_root::Backup,
    php_versions::{DistributionInstall, PhpHost, postgresql_distribution_version},
};

use super::*;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/postgresql-enable.json";
const ENABLED: &str = "/var/lib/lpanel-agent/postgresql/enabled";
const CREATE_DEFAULTS: &str = "/etc/postgresql-common/createcluster.conf";
const CLUSTER_DEFAULTS: &str = "/etc/postgresql-common/lpanel-create.conf";
const HBA: &str = "/etc/postgresql-common/lpanel-hba.conf";
const APT_POLICY: &str = "/etc/apt/apt.conf.d/02autoremove-postgresql";
const LOG_DIR: &str = "/var/log/postgresql";
const PROBE_PERMIT: &str = "/run/lpanel-postgresql-enabling";
pub(super) const DATA: &str = "/var/lib/lpanel-postgresql";
const HBA_CONTENT: &[u8] = b"local all postgres peer\nlocal all all scram-sha-256\n";
const RECOVERY_TIME: Duration = Duration::from_secs(120);
const DEBIAN_CONFIG_FILES: &[&str] = &[
    "postgresql.conf",
    "pg_hba.conf",
    "pg_ident.conf",
    "pg_ctl.conf",
    "start.conf",
    "environment",
];

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Packages,
    Creating,
    Probing,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    major: String,
    common: Option<DistributionInstall>,
    server: Option<DistributionInstall>,
    defaults: Option<Backup>,
    // Cluster-specific paths, including the entire log prefix, were absent.
    // Occupied paths are refused before the snapshot or any changes.
    apt_policy: Backup,
    absent_parents: [bool; 6],
    phase: Phase,
}

impl Journal {
    fn persist(&self, fs: &FsRoot) -> Result<(), ResponseError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| internal("Could not encode PostgreSQL journal"))?;
        fs.store_journal(Path::new(JOURNAL), &bytes)
            .map_err(fs_error)
    }
}

pub(super) fn installed(fs: &FsRoot) -> Result<Option<String>, ResponseError> {
    let major = read_enabled(fs)?;
    if major.is_some() && present(fs, JOURNAL)? {
        return Ok(None);
    }
    Ok(major)
}

fn read_enabled(fs: &FsRoot) -> Result<Option<String>, ResponseError> {
    read_private(fs, Path::new(ENABLED), 8)?
        .map(|bytes| {
            let major =
                String::from_utf8(bytes).map_err(|_| internal("Invalid PostgreSQL version"))?;
            if !validate::postgresql_major(&major) {
                return Err(internal("Invalid PostgreSQL version"));
            }
            Ok(major)
        })
        .transpose()
}

pub(crate) fn status(
    ops: &Operations,
    params: &Map<String, Value>,
) -> Result<Value, ResponseError> {
    validate::postgresql_component(params)?;
    Ok(status_json(installed(&ops.fs)?.is_some()))
}

fn status_json(enabled: bool) -> Value {
    json!({"enabled": enabled, "socket": SOCKET, "port": 55432})
}

pub(crate) async fn enable(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::postgresql_component(params)?;
    let ops = ops.clone();
    tokio::spawn(async move {
        let host = PhpHost::from(&ops);
        let _guard = ConfigGuard::acquire(host.fs, host.runner, deadline, &ops.recovery)
            .await.map_err(config_error)?;
        if let Some(major) = installed(host.fs)? {
            verify(&Cluster { fs: host.fs, runner: host.runner, major, account: None, owner: system_owner(host.fs)?, deadline }).await?;
            return Ok(status_json(true));
        }
        let owner = account::postgresql_system_owner(host.fs)?.unwrap_or_else(agent_owner);
        let major = postgresql_distribution_version(&host, deadline).await?;
        let mut journal = snapshot(&host, major, owner, deadline).await?;
        journal.persist(host.fs)?;
        match install(&host, &mut journal, deadline).await {
            Ok(()) => Ok(status_json(true)),
            Err(error) => {
                if let Err(recovery) = recover(host.fs, host.runner).await {
                    tracing::error!(reason = %recovery.message, "PostgreSQL enablement rollback is pending");
                    return Err(internal("PostgreSQL enablement rollback is pending"));
                }
                if installed(host.fs)?.is_some() {
                    Ok(status_json(true))
                } else {
                    Err(error)
                }
            }
        }
    }).await.map_err(|_| internal("PostgreSQL enablement worker failed"))?
}

async fn snapshot(
    host: &PhpHost<'_>,
    major: String,
    owner: Owner,
    deadline: Instant,
) -> Result<Journal, ResponseError> {
    check_paths(host.fs, &major, owner)?;
    let mut absent_parents = [false; 6];
    for (missing, path) in absent_parents.iter_mut().zip(snapshot_parents(&major)) {
        *missing = !service_present(host.fs, &path, owner.uid)?;
    }
    Ok(Journal {
        common: DistributionInstall::prepare(host, "postgresql-common", deadline).await?,
        major,
        server: None,
        defaults: None,
        apt_policy: host.fs.backup(APT_POLICY).map_err(fs_error)?,
        absent_parents,
        phase: Phase::Packages,
    })
}

async fn install(
    host: &PhpHost<'_>,
    journal: &mut Journal,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = host.fs;
    if let Some(common) = &journal.common {
        common.apply(host, deadline).await?;
    }
    let owner = system_owner(fs)?;
    let package = format!("postgresql-{}", journal.major);
    journal.server = DistributionInstall::prepare(host, &package, deadline).await?;
    if journal.server.is_some() {
        // Suppress the package's ordinary main cluster while installing its binaries.
        let path = Path::new(CREATE_DEFAULTS);
        let mut config = Vec::new();
        fs.open_trusted_file(path, 0o022)
            .map_err(fs_error)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut config)
            .map_err(fs_error)?;
        if config.len() > 1024 * 1024 {
            return Err(conflict(
                "PostgreSQL cluster defaults exceed the size limit",
            ));
        }
        journal.defaults = Some(fs.backup(path).map_err(fs_error)?);
        journal.persist(fs)?;
        config.extend_from_slice(b"\ncreate_main_cluster = false\n");
        fs.write_atomic(path, &config, 0o644, agent_owner())
            .map_err(fs_error)?;
        let confirmed = host_command(
            host.runner,
            deadline,
            "/usr/bin/pg_conftool",
            [CREATE_DEFAULTS, "show", "-bs", "create_main_cluster"],
        )
        .await?;
        if confirmed != "off" {
            return Err(internal("Could not suppress the package's default cluster"));
        }
        if let Some(server) = &journal.server {
            server.apply(host, deadline).await?;
        }
        restore_defaults(fs, journal)?;
    }
    let listing = clusters(host.runner, deadline).await?;
    if listing.lines().any(|line| {
        let mut fields = line.split_whitespace();
        fields.nth(1) == Some(CLUSTER) || fields.next() == Some(PORT)
    }) {
        return Err(cluster_collision());
    }
    check_paths(fs, &journal.major, owner)?;
    let config = config_path(&journal.major);
    let unit = unit_name(&journal.major);
    let boot_guard = boot_guard_path(&unit);
    journal.phase = Phase::Creating;
    journal.persist(fs)?;
    // Debian defaults to automatic startup if it sees a cluster without start.conf.
    // Persist the unit guard before pg_createcluster can expose any cluster files.
    let guard =
        format!("[Unit]\nConditionPathExists=|{ENABLED}\nConditionPathExists=|{PROBE_PERMIT}\n");
    let path = Path::new(&boot_guard);
    let guard_dir = path
        .parent()
        .ok_or_else(|| internal("Invalid PostgreSQL unit path"))?;
    fs.durable_protected_directory(guard_dir)
        .map_err(fs_error)?;
    fs.write_atomic(path, guard.as_bytes(), 0o644, agent_owner())
        .map_err(fs_error)?;
    host_command(
        host.runner,
        deadline,
        "/usr/bin/systemctl",
        ["daemon-reload"],
    )
    .await?;
    fs.write_atomic(HBA, HBA_CONTENT, 0o644, agent_owner())
        .map_err(fs_error)?;
    let reserved = if supports_reserved_connections(&journal.major) {
        "reserved_connections = 1
"
    } else {
        ""
    };
    let settings = format!(
        "listen_addresses = ''\npassword_encryption = scram-sha-256\nmax_prepared_transactions = 0\n\
         temp_file_limit = {TEMP_FILE_LIMIT_KB}\nmax_connections = {MAX_CONNECTIONS}\n\
         superuser_reserved_connections = {SUPERUSER_CONNECTIONS}\n\
         max_locks_per_transaction = {MAX_LOCKS_PER_TRANSACTION}\nssl = off\n{reserved}"
    );
    fs.write_atomic(CLUSTER_DEFAULTS, settings.as_bytes(), 0o644, agent_owner())
        .map_err(fs_error)?;
    host_command(
        host.runner,
        deadline,
        "/usr/bin/pg_createcluster",
        [
            "--no-status",
            "--start-conf=manual",
            "--createclusterconf=/etc/postgresql-common/lpanel-create.conf",
            "--environment=/dev/null",
            "--locale=C.UTF-8",
            "--socketdir=/var/run/postgresql",
            "--port",
            PORT,
            "--datadir",
            DATA,
            "--pgoption=hba_file=/etc/postgresql-common/lpanel-hba.conf",
            &journal.major,
            CLUSTER,
        ],
    )
    .await?;
    host_command(
        host.runner,
        deadline,
        "/usr/share/postgresql-common/pg_updateaptconfig",
        [],
    )
    .await?;
    let cluster = Cluster {
        fs,
        runner: host.runner,
        major: journal.major.clone(),
        account: None,
        owner,
        deadline,
    };
    let config_file = format!("config_file={config}/postgresql.conf");
    let program = cluster.executable("postgres");
    for (name, expected) in [
        ("listen_addresses", ""),
        ("hba_file", HBA),
        ("data_directory", DATA),
    ] {
        let value = host_command(
            host.runner,
            deadline,
            "/usr/sbin/runuser",
            [
                "-u",
                "postgres",
                "--",
                &program,
                "-D",
                DATA,
                "-c",
                &config_file,
                "-C",
                name,
            ],
        )
        .await?;
        if value != expected {
            return Err(internal("PostgreSQL configuration validation failed"));
        }
    }
    bootstrap(&cluster, &config_file).await?;
    fs.sync_service_files(Path::new(&config), owner.uid, DEBIAN_CONFIG_FILES)
        .map_err(fs_error)?;
    fs.sync_service_files(Path::new(DATA), owner.uid, &[])
        .map_err(fs_error)?;
    // The explicit validation start may run this boot only. Reboot discards the permit.
    journal.phase = Phase::Probing;
    journal.persist(fs)?;
    fs.write_atomic(PROBE_PERMIT, b"", 0o600, agent_owner())
        .map_err(fs_error)?;
    host_command(
        host.runner,
        deadline,
        "/usr/bin/systemctl",
        ["start", &unit],
    )
    .await?;
    verify(&cluster).await?;
    if cluster
        .sql(
            ADMIN_DB,
            "SELECT NOT EXISTS (
        SELECT FROM pg_database d
        CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a
        WHERE d.datname IN ('postgres', 'template0', 'template1') AND a.grantee = 0
    );",
        )
        .await?
        != "t"
    {
        return Err(internal(
            "PostgreSQL template database access could not be verified",
        ));
    }
    // The boot guard still requires the marker when auto becomes visible.
    fs.remove_file(Path::new(PROBE_PERMIT)).map_err(fs_error)?;
    let start_conf = format!("{config}/start.conf");
    fs.write_service_config(Path::new(&start_conf), b"auto\n", owner.uid)
        .map_err(fs_error)?;
    host_command(
        host.runner,
        deadline,
        "/usr/bin/systemctl",
        ["daemon-reload"],
    )
    .await?;
    fs.verify_service_config(Path::new(&start_conf), b"auto\n", owner.uid)
        .map_err(fs_error)?;
    fs.sync_service_files(
        Path::new("/etc/apt/apt.conf.d"),
        owner.uid,
        &["02autoremove-postgresql"],
    )
    .map_err(fs_error)?;
    remaining(deadline)?;
    fs.durable_private_directory(Path::new(DIRECTORY))
        .map_err(fs_error)?;
    fs.write_atomic(ENABLED, journal.major.as_bytes(), 0o600, agent_owner())
        .map_err(fs_error)?;
    clear_journal(fs, journal)
}

async fn bootstrap(cluster: &Cluster<'_>, config_file: &str) -> Result<(), ResponseError> {
    // Initialize database ACLs without opening a listening socket.
    let command = Command::new("/usr/sbin/runuser", remaining(cluster.deadline)?)
        .args([
            "-u",
            "postgres",
            "--",
            &cluster.executable("postgres"),
            "--single",
            "-D",
            DATA,
            "-c",
            config_file,
            ADMIN_DB,
        ])
        .clear_environment()
        .wait_for_exit_on_failure()
        .input(Zeroizing::new(
            b"REVOKE ALL ON DATABASE postgres, template0, template1 FROM PUBLIC;\n".to_vec(),
        ));
    let output = run(
        cluster.runner,
        &command,
        "Could not initialize PostgreSQL database access",
    )
    .await?;
    // Single-user mode can exit successfully after a SQL error. The live
    // probe also checks the ACL before any tenant login can exist.
    if output
        .stderr
        .windows(7)
        .any(|part| part == b"ERROR: " || part == b"FATAL: ")
    {
        return Err(internal("Could not initialize PostgreSQL database access"));
    }
    Ok(())
}

async fn verify(cluster: &Cluster<'_>) -> Result<(), ResponseError> {
    let result = cluster.sql(ADMIN_DB, &format!(
        "SELECT current_setting('listen_addresses') = ''
         AND current_setting('data_directory') = '{DATA}'
         AND current_setting('port') = '{PORT}'
         AND current_setting('unix_socket_directories') IN ('{SOCKET}', '/var/run/postgresql')
         AND current_setting('hba_file') = '{HBA}'
         AND current_setting('password_encryption') = 'scram-sha-256'
         AND current_setting('max_prepared_transactions') = '0'
         AND pg_size_bytes(current_setting('temp_file_limit')) = {TEMP_FILE_LIMIT_KB}::bigint * 1024
         AND current_setting('max_connections')::int = {MAX_CONNECTIONS}
         AND current_setting('superuser_reserved_connections')::int = {SUPERUSER_CONNECTIONS}
         AND current_setting('max_locks_per_transaction')::int = {MAX_LOCKS_PER_TRANSACTION}
         AND COALESCE(current_setting('reserved_connections', true)::int, 0) = {reserved}
         AND NOT EXISTS (SELECT FROM pg_file_settings WHERE error IS NOT NULL)
         AND NOT EXISTS (SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL)
         AND (SELECT array_agg(type || ':' || array_to_string(database, ',') || ':' ||
                 array_to_string(user_name, ',') || ':' || auth_method ORDER BY line_number)
              FROM pg_hba_file_rules) = ARRAY['local:all:postgres:peer','local:all:all:scram-sha-256'];",
        reserved = u8::from(supports_reserved_connections(&cluster.major))
    )).await?;
    if result != "t" {
        return Err(internal(
            "PostgreSQL did not apply the managed configuration",
        ));
    }
    Ok(())
}

fn unit_name(major: &str) -> String {
    format!("postgresql@{major}-{CLUSTER}.service")
}

fn boot_guard_path(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}.d/lpanel-enable.conf")
}

fn config_path(major: &str) -> String {
    format!("/etc/postgresql/{major}/{CLUSTER}")
}

fn log_prefix(major: &str) -> String {
    format!("postgresql-{major}-{CLUSTER}.log")
}

fn snapshot_parents(major: &str) -> [String; 6] {
    [
        format!("/etc/systemd/system/{}.d", unit_name(major)),
        format!("/etc/postgresql/{major}"),
        "/etc/postgresql".into(),
        LOG_DIR.into(),
        SOCKET.into(),
        DIRECTORY.into(),
    ]
}

fn cluster_collision() -> ResponseError {
    conflict("The PostgreSQL cluster name, socket port, log or configuration is already in use")
}

fn check_paths(fs: &FsRoot, major: &str, owner: Owner) -> Result<(), ResponseError> {
    for path in [
        config_path(major).as_str(),
        DATA,
        HBA,
        CLUSTER_DEFAULTS,
        PROBE_PERMIT,
    ] {
        if service_present(fs, path, owner.uid)? {
            return Err(cluster_collision());
        }
    }
    let unit = unit_name(major);
    for directory in [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
    ] {
        for path in [
            format!("{directory}/{unit}"),
            format!("{directory}/{unit}.d"),
        ] {
            if present(fs, &path)? {
                return Err(cluster_collision());
            }
        }
    }
    if log_entries(fs, major, owner, false)? || socket_entries(fs, major, owner, false)? {
        return Err(cluster_collision());
    }
    Ok(())
}

fn log_entries(
    fs: &FsRoot,
    major: &str,
    owner: Owner,
    remove: bool,
) -> Result<bool, ResponseError> {
    let prefix = log_prefix(major);
    fs.postgresql_entries(
        Path::new(LOG_DIR),
        owner,
        |name| name.as_encoded_bytes().starts_with(prefix.as_bytes()),
        remove,
    )
    .map_err(fs_error)
}

fn socket_entries(
    fs: &FsRoot,
    major: &str,
    owner: Owner,
    remove: bool,
) -> Result<bool, ResponseError> {
    let names = [
        format!(".s.PGSQL.{PORT}"),
        format!(".s.PGSQL.{PORT}.lock"),
        format!("{major}-{CLUSTER}.pid"),
    ];
    fs.postgresql_entries(
        Path::new(SOCKET),
        owner,
        |name| {
            names
                .iter()
                .any(|entry| name == std::ffi::OsStr::new(entry))
        },
        remove,
    )
    .map_err(fs_error)
}

fn restore_defaults(fs: &FsRoot, journal: &mut Journal) -> Result<(), ResponseError> {
    if let Some(backup) = journal.defaults.as_ref() {
        restore_file(fs, backup, CREATE_DEFAULTS)?;
    }
    if let Some(backup) = journal.defaults.take() {
        journal.persist(fs)?;
        fs.discard_backup(&backup).map_err(fs_error)?;
    }
    Ok(())
}

fn restore_file(fs: &FsRoot, backup: &Backup, path: &str) -> Result<(), ResponseError> {
    if backup.path() != Path::new(path) {
        return Err(internal("Invalid PostgreSQL configuration snapshot"));
    }
    fs.restore_backup(backup).map_err(fs_error)?;
    fs.verify_php_host_backup(backup).map_err(fs_error)
}

fn clear_journal(fs: &FsRoot, journal: &Journal) -> Result<(), ResponseError> {
    fs.remove_file(Path::new(JOURNAL)).map_err(fs_error)?;
    fs.discard_backup(&journal.apt_policy).map_err(fs_error)
}

pub(crate) async fn recover(fs: &FsRoot, runner: &dyn CommandRunner) -> Result<(), ResponseError> {
    let bytes = match fs.read_journal(Path::new(JOURNAL)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    let mut journal: Journal = serde_json::from_slice(&bytes)
        .map_err(|_| internal("Invalid PostgreSQL enablement journal"))?;
    if !validate::postgresql_major(&journal.major) {
        return Err(internal("Invalid PostgreSQL journal version"));
    }
    let deadline = Instant::now() + RECOVERY_TIME;
    if let Some(major) = read_enabled(fs)? {
        if major != journal.major || journal.phase != Phase::Probing || journal.defaults.is_some() {
            return Err(internal(
                "PostgreSQL enabled marker does not match the journal",
            ));
        }
        // Complete a marker rename interrupted after the synced start.conf
        // and successful live probe.
        let start_conf = format!("{}/start.conf", config_path(&major));
        fs.verify_service_config(Path::new(&start_conf), b"auto\n", system_owner(fs)?.uid)
            .map_err(fs_error)?;
        fs.sync_service_files(Path::new(DIRECTORY), agent_owner().uid, &["enabled"])
            .map_err(fs_error)?;
        return clear_journal(fs, &journal);
    }

    let owner = account::postgresql_system_owner(fs)?.unwrap_or_else(agent_owner);
    if journal.phase != Phase::Packages {
        let unit = unit_name(&journal.major);
        if journal.phase == Phase::Probing {
            fs.remove_file(Path::new(PROBE_PERMIT)).map_err(fs_error)?;
            host_command(runner, deadline, "/usr/bin/systemctl", ["stop", &unit]).await?;
            // Persist the stop before removing the unit guard or its package.
            journal.phase = Phase::Creating;
            journal.persist(fs)?;
        }
        for path in [&config_path(&journal.major), DATA] {
            if service_present(fs, path, owner.uid)? {
                fs.remove_service_tree(Path::new(path), owner.uid, deadline)
                    .map_err(fs_error)?;
            }
        }
        log_entries(fs, &journal.major, owner, true)?;
        socket_entries(fs, &journal.major, owner, true)?;
        let unit_drop_in = format!("/etc/systemd/system/{unit}.d");
        if present(fs, &unit_drop_in)? {
            // The instance drop-in directory was absent at preflight. Remove
            // the whole tree, including a guard write interrupted before rename.
            fs.remove_service_tree(Path::new(&unit_drop_in), agent_owner().uid, deadline)
                .map_err(fs_error)?;
        }
        for path in [HBA, CLUSTER_DEFAULTS] {
            if present(fs, path)? {
                fs.remove_file(Path::new(path)).map_err(fs_error)?;
            }
        }
        host_command(runner, deadline, "/usr/bin/systemctl", ["daemon-reload"]).await?;
        journal.phase = Phase::Packages;
        journal.persist(fs)?;
    }
    restore_defaults(fs, &mut journal)?;
    let host = PhpHost {
        fs,
        runner,
        package_unit: None,
        apt_options: &[],
    };
    if let Some(server) = journal.server.take() {
        server.restore(&host, deadline).await?;
        journal.persist(fs)?;
    }
    if let Some(common) = journal.common.take() {
        common.restore(&host, deadline).await?;
        journal.persist(fs)?;
    }
    // Package rollback can regenerate this file as well.
    restore_file(fs, &journal.apt_policy, APT_POLICY)?;
    for (missing, path) in journal
        .absent_parents
        .into_iter()
        .zip(snapshot_parents(&journal.major))
    {
        if missing && path == DIRECTORY && present(fs, DIRECTORY)? {
            // Only this transaction could have written to this state directory.
            fs.remove_service_tree(Path::new(DIRECTORY), agent_owner().uid, deadline)
                .map_err(fs_error)?;
        } else if missing {
            fs.remove_empty_service_directory(Path::new(&path), owner.uid)
                .map_err(fs_error)?;
        }
    }
    clear_journal(fs, &journal)
}

fn present(fs: &FsRoot, path: &str) -> Result<bool, ResponseError> {
    service_present(fs, path, agent_owner().uid)
}

fn service_present(fs: &FsRoot, path: &str, uid: u32) -> Result<bool, ResponseError> {
    match fs.service_path_exists(Path::new(path), uid) {
        Ok(found) => Ok(found),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(fs_error(error)),
    }
}

async fn clusters(runner: &dyn CommandRunner, deadline: Instant) -> Result<String, ResponseError> {
    host_command(runner, deadline, "/usr/bin/pg_lsclusters", ["--no-header"]).await
}

async fn host_command(
    runner: &dyn CommandRunner,
    deadline: Instant,
    program: &str,
    args: impl IntoIterator<Item = &str>,
) -> Result<String, ResponseError> {
    let command = Command::new("/usr/bin/env", remaining(deadline)?)
        .args([
            "-i",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL=C",
            program,
        ])
        .args(args)
        .clear_environment()
        .wait_for_exit_on_failure();
    let output = run(runner, &command, "PostgreSQL setup command failed").await?;
    if output.stdout.len() >= crate::command::MAX_CAPTURE_BYTES {
        return Err(internal("PostgreSQL setup response exceeded the limit"));
    }
    Ok(String::from_utf8(output.stdout)
        .map_err(|_| internal("Invalid PostgreSQL setup response"))?
        .trim()
        .into())
}

#[cfg(test)]
mod tests {
    use super::{super::tests::reply, *};
    use crate::{command::test_support::FakeRunner, fs_root::TransactionWrite};
    use std::{fs, future::Future, os::unix::fs::PermissionsExt, pin::Pin, sync::Mutex};

    const APT_ORIGINAL: &[u8] = b"# keep my existing clusters\n";
    const LOG_OTHER: &str = "var/log/postgresql/postgresql-15-main.log.1.gz";

    fn fixture_root() -> (tempfile::TempDir, FsRoot) {
        let root = tempfile::tempdir().unwrap();
        for path in [
            "etc/postgresql-common",
            "etc/apt/apt.conf.d",
            "var/lib",
            "var/log/postgresql",
            "run",
        ] {
            fs::create_dir_all(root.path().join(path)).unwrap();
        }
        fs::write(
            root.path().join("etc/os-release"),
            "ID=debian\nVERSION_CODENAME=bookworm\n",
        )
        .unwrap();
        fs::write(
            root.path().join("etc/passwd"),
            "postgres:x:105:105::/var/lib/postgresql:/bin/bash\n",
        )
        .unwrap();
        fs::write(root.path().join("etc/group"), "postgres:x:105:\n").unwrap();
        fs::write(root.path().join(LOG_OTHER), b"other cluster log").unwrap();
        let state = FsRoot::new(root.path()).unwrap();
        state
            .write_atomic(APT_POLICY, APT_ORIGINAL, 0o640, agent_owner())
            .unwrap();
        (root, state)
    }

    fn journal(fs: &FsRoot) -> Journal {
        let mut absent_parents = [false; 6];
        for (missing, path) in absent_parents.iter_mut().zip(snapshot_parents("15")) {
            *missing = !present(fs, &path).unwrap();
        }
        Journal {
            major: "15".into(),
            common: None,
            server: None,
            defaults: None,
            apt_policy: fs.backup(APT_POLICY).unwrap(),
            absent_parents,
            phase: Phase::Packages,
        }
    }

    struct ClusterFixture<'a> {
        root: &'a Path,
        fail: Option<&'a str>,
        calls: Mutex<Vec<&'static str>>,
    }

    impl<'a> ClusterFixture<'a> {
        fn new(root: &'a Path, fail: Option<&'a str>) -> Self {
            Self {
                root,
                fail,
                calls: Mutex::default(),
            }
        }

        fn at(&self, path: &str) -> std::path::PathBuf {
            self.root.join(path.trim_start_matches('/'))
        }

        fn cluster_files(&self, manual: bool) -> io::Result<()> {
            let config = self.at(&config_path("15"));
            fs::create_dir_all(&config)?;
            for name in DEBIAN_CONFIG_FILES {
                fs::write(config.join(name), b"")?;
            }
            fs::write(
                config.join("start.conf"),
                if manual {
                    b"manual\n".as_slice()
                } else {
                    b"auto\n"
                },
            )?;
            fs::create_dir_all(self.at(DATA))?;
            // The default and rotated log files are part of the same snapshot.
            for extension in ["", ".1.gz"] {
                fs::write(
                    self.at(&format!("{LOG_DIR}/{}{extension}", log_prefix("15"))),
                    b"new log",
                )?;
            }
            fs::write(self.at(APT_POLICY), b"changed APT policy")?;
            fs::set_permissions(self.at(APT_POLICY), fs::Permissions::from_mode(0o444))
        }
    }

    impl CommandRunner for ClusterFixture<'_> {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let args = &command.args;
                let any = |value: &str| args.iter().any(|arg| arg == value);
                let start = self.at(&format!("{}/start.conf", config_path("15")));
                let (point, response) = if any("/usr/bin/pg_createcluster") {
                    assert!(any("--start-conf=manual"));
                    assert!(self.at(&boot_guard_path(&unit_name("15"))).exists());
                    assert!(self.at(JOURNAL).exists());
                    assert!(!self.at(PROBE_PERMIT).exists());
                    assert!(!self.at(ENABLED).exists());
                    let settings = fs::read_to_string(self.at(CLUSTER_DEFAULTS))?;
                    assert!(settings.contains("temp_file_limit = 8192"));
                    assert!(settings.contains("max_connections = 128"));
                    assert!(settings.contains("max_locks_per_transaction = 64"));
                    self.cluster_files(true)?;
                    if self.fail == Some("create") {
                        fs::remove_file(start)?;
                    }
                    ("create", "")
                } else if any("--single") {
                    assert_eq!(fs::read(start)?, b"manual\n");
                    let input = std::str::from_utf8(command.stdin_bytes().unwrap()).unwrap();
                    assert!(input.contains(
                        "REVOKE ALL ON DATABASE postgres, template0, template1 FROM PUBLIC"
                    ));
                    ("bootstrap", "")
                } else if any("start") {
                    assert_eq!(fs::read(start)?, b"manual\n");
                    assert!(self.at(PROBE_PERMIT).exists());
                    assert!(!self.at(ENABLED).exists());
                    assert!(self.calls.lock().unwrap().contains(&"bootstrap"));
                    ("start", "")
                } else if any("stop") {
                    assert!(!self.at(PROBE_PERMIT).exists());
                    ("stop", "")
                } else if any("daemon-reload") {
                    assert!(!self.at(ENABLED).exists());
                    if fs::read(start).is_ok_and(|mode| mode == b"auto\n") {
                        assert!(!self.at(PROBE_PERMIT).exists());
                        ("auto", "")
                    } else if self.at(&boot_guard_path(&unit_name("15"))).exists() {
                        ("guard", "")
                    } else {
                        ("rollback", "")
                    }
                } else if any("-C") {
                    match args.last().unwrap().to_str().unwrap() {
                        "listen_addresses" => ("config", ""),
                        "hba_file" => ("hba", HBA),
                        "data_directory" => ("data", DATA),
                        _ => panic!("unexpected config check"),
                    }
                } else if any("/usr/bin/pg_lsclusters") {
                    ("listing", "15 main 5432 online postgres /somewhere data")
                } else if any("/usr/share/postgresql-common/pg_updateaptconfig") {
                    ("apt-policy", "")
                } else if any("/usr/bin/dpkg-query") {
                    ("packages", "postgresql-15\tamd64\t15.14\tii \n")
                } else if any("/usr/lib/postgresql/15/bin/psql") {
                    let input = std::str::from_utf8(command.stdin_bytes().unwrap()).unwrap();
                    if input.contains("aclexplode") {
                        ("acl", "t")
                    } else {
                        assert!(input.contains("current_setting('max_locks_per_transaction')"));
                        ("probe", "t")
                    }
                } else {
                    // Package database audit and APT extended state read.
                    assert!(any("/usr/bin/dpkg") || any("/usr/bin/apt-mark"), "{args:?}");
                    ("package state", "")
                };
                self.calls.lock().unwrap().push(point);
                reply(i32::from(self.fail == Some(point)), response)
            })
        }
    }

    fn assert_restored(fs: &FsRoot, fixture: &ClusterFixture<'_>) {
        for path in [
            JOURNAL,
            ENABLED,
            PROBE_PERMIT,
            DATA,
            HBA,
            CLUSTER_DEFAULTS,
            &config_path("15"),
            &boot_guard_path(&unit_name("15")),
        ] {
            assert!(!fixture.at(path).exists(), "{path}");
        }
        assert!(!log_entries(fs, "15", system_owner(fs).unwrap(), false).unwrap());
        assert_eq!(
            fs::read(fixture.at(LOG_OTHER)).unwrap(),
            b"other cluster log"
        );
        assert_eq!(fs::read(fixture.at(APT_POLICY)).unwrap(), APT_ORIGINAL);
        assert_eq!(
            fs::metadata(fixture.at(APT_POLICY))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
    }

    #[tokio::test]
    async fn enablement_recovers_at_each_command_failure_and_commits_after_the_auto_reload() {
        let failures = [
            "listing",
            "guard",
            "create",
            "apt-policy",
            "config",
            "hba",
            "data",
            "bootstrap",
            "start",
            "probe",
            "acl",
            "auto",
        ];
        for fail in failures.into_iter().map(Some).chain([None]) {
            let (root, fs) = fixture_root();
            let fixture = ClusterFixture::new(root.path(), fail);
            let host = PhpHost {
                fs: &fs,
                runner: &fixture,
                package_unit: None,
                apt_options: &[],
            };
            let mut journal = journal(&fs);
            journal.persist(&fs).unwrap();
            let result = install(&host, &mut journal, Instant::now() + RECOVERY_TIME).await;
            assert_eq!(result.is_err(), fail.is_some(), "{fail:?}: {result:?}");
            if fail.is_some() {
                recover(&fs, &fixture).await.unwrap();
                assert_restored(&fs, &fixture);
            } else {
                assert_eq!(installed(&fs).unwrap().as_deref(), Some("15"));
                assert_eq!(
                    fs::read(fixture.at(&format!("{}/start.conf", config_path("15")))).unwrap(),
                    b"auto\n"
                );
                assert_eq!(fixture.calls.lock().unwrap().last(), Some(&"auto"));
            }
        }
    }

    #[tokio::test]
    async fn recovery_replays_each_phase_and_retries_a_failed_stop() {
        for (phase, manual) in [
            (Phase::Packages, true),
            (Phase::Creating, true),
            (Phase::Probing, true),
            (Phase::Probing, false),
        ] {
            let (root, fs) = fixture_root();
            let fixture = ClusterFixture::new(root.path(), None);
            let mut journal = journal(&fs);
            journal.phase = phase;
            journal.persist(&fs).unwrap();
            if phase == Phase::Packages {
                fs::write(fixture.at(APT_POLICY), b"package rewrote policy").unwrap();
            } else {
                fixture.cluster_files(manual).unwrap();
                let path = fixture.at(DATA).join("external-link");
                std::os::unix::fs::symlink(fixture.at(LOG_OTHER), &path).unwrap();
            }
            if phase == Phase::Creating {
                let guard = fixture.at(&boot_guard_path(&unit_name("15")));
                let staging = guard.parent().unwrap().join(".lpanel-partial");
                fs::create_dir_all(&staging).unwrap();
                fs::write(staging.join("content"), b"unpublished guard").unwrap();
            }
            if phase == Phase::Probing {
                let error = recover(&fs, &ClusterFixture::new(root.path(), Some("stop"))).await;
                assert!(error.is_err());
                assert!(fixture.at(JOURNAL).exists());
                assert!(fixture.at(DATA).exists());
            }
            recover(&fs, &fixture).await.unwrap();
            assert_restored(&fs, &fixture);
        }
    }

    #[tokio::test]
    async fn preexisting_rotated_logs_and_units_are_collisions_without_changes() {
        for path in [
            format!("{LOG_DIR}/{}.5.gz", log_prefix("15")),
            format!("/etc/systemd/system/{}", unit_name("15")),
            boot_guard_path(&unit_name("15")),
            format!("{}/start.conf", config_path("15")),
        ] {
            let (root, fs) = fixture_root();
            let fixture = ClusterFixture::new(root.path(), None);
            let existing = fixture.at(&path);
            fs::create_dir_all(existing.parent().unwrap()).unwrap();
            fs::write(&existing, b"pre-existing").unwrap();
            let host = PhpHost {
                fs: &fs,
                runner: &fixture,
                package_unit: None,
                apt_options: &[],
            };
            assert!(matches!(
                snapshot(
                    &host,
                    "15".into(),
                    system_owner(&fs).unwrap(),
                    Instant::now() + RECOVERY_TIME
                )
                .await
                .err()
                .unwrap()
                .code,
                ErrorCode::Conflict
            ));
            assert!(fixture.calls.lock().unwrap().is_empty());
            assert_eq!(fs::read(existing).unwrap(), b"pre-existing");
            assert!(!fixture.at(JOURNAL).exists());
        }
    }

    #[tokio::test]
    async fn recovery_commits_only_a_visible_marker_with_durable_start_conf() {
        let (root, fs) = fixture_root();
        let fixture = ClusterFixture::new(root.path(), None);
        let mut journal = journal(&fs);
        journal.phase = Phase::Probing;
        journal.persist(&fs).unwrap();
        fixture.cluster_files(false).unwrap();
        fs.durable_private_directory(Path::new(DIRECTORY)).unwrap();
        fs.write_atomic(ENABLED, b"15", 0o600, agent_owner())
            .unwrap();
        assert_eq!(installed(&fs).unwrap(), None);

        // Until both files can be synced, the journal stays available.
        let start = fixture.at(&format!("{}/start.conf", config_path("15")));
        fs::remove_file(&start).unwrap();
        assert!(recover(&fs, &fixture).await.is_err());
        assert!(fixture.at(JOURNAL).exists());
        fs::write(start, b"auto\n").unwrap();
        recover(&fs, &fixture).await.unwrap();
        assert_eq!(installed(&fs).unwrap().as_deref(), Some("15"));
        assert!(fixture.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn journal_write_failure_prevents_mutations_and_marker_parent_failure_rolls_back() {
        let (root, fs) = fixture_root();
        let fixture = ClusterFixture::new(root.path(), None);
        let host = PhpHost {
            fs: &fs,
            runner: &fixture,
            package_unit: None,
            apt_options: &[],
        };
        let mut journal = journal(&fs);
        fs.on_transaction_write(|path, step| {
            if path == Path::new(JOURNAL) && matches!(step, TransactionWrite::Write) {
                return Err(io::Error::other("injected journal failure"));
            }
            Ok(())
        });
        assert!(journal.persist(&fs).is_err());
        assert_restored(&fs, &fixture);
        fs.on_transaction_write(|_, _| Ok(()));
        journal.persist(&fs).unwrap();
        fs.fail_next_protected_directory_parent_sync("postgresql");
        assert!(
            install(&host, &mut journal, Instant::now() + RECOVERY_TIME)
                .await
                .is_err()
        );
        recover(&fs, &fixture).await.unwrap();
        assert_restored(&fs, &fixture);
    }

    #[tokio::test]
    async fn recovery_restores_the_distribution_cluster_defaults_and_an_absent_apt_policy() {
        let (_root, fs) = fixture_root();
        fs.remove_file(Path::new(APT_POLICY)).unwrap();
        let original = b"# operator defaults\ncreate_main_cluster = true\n";
        fs.write_atomic(CREATE_DEFAULTS, original, 0o644, agent_owner())
            .unwrap();
        let journal = Journal {
            defaults: Some(fs.backup(CREATE_DEFAULTS).unwrap()),
            ..journal(&fs)
        };
        journal.persist(&fs).unwrap();
        fs.write_atomic(APT_POLICY, b"generated", 0o444, agent_owner())
            .unwrap();
        fs.write_atomic(
            CREATE_DEFAULTS,
            b"create_main_cluster = false\n",
            0o644,
            agent_owner(),
        )
        .unwrap();
        recover(&fs, &FakeRunner::new([])).await.unwrap();
        assert_eq!(fs::read(fs.system_path(CREATE_DEFAULTS)).unwrap(), original);
        assert!(!present(&fs, APT_POLICY).unwrap());
        assert!(!present(&fs, JOURNAL).unwrap());
    }
}
