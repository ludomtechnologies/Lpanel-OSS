mod daemon;
pub(crate) mod ports;

use std::{
    collections::HashSet,
    io::{self, Read},
    path::Path,
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{
        self,
        ftp::{self, FtpRequest},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    account::{config_error, ready_account},
    command::{Command, CommandRunner},
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::{FsRoot, Owner},
    operations::Operations,
    site::agent_owner,
};

const DIR: &str = "/var/lib/lpanel-agent/ftp";
const RECORDS: &str = "/var/lib/lpanel-agent/ftp/users.json";
const ENABLED: &str = "/var/lib/lpanel-agent/ftp/enabled";
pub(crate) const UNIT: &str = "lpanel-ftp.service";
pub(crate) const SLICE: &str = "lpanelftp.slice";
pub(crate) const CONNECTIONS_PER_SOURCE: u32 = 4;
const AGENT: &str = "/opt/lpanel/current/bin/lpanel-agent";
const MAX_RECORDS: usize = 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(60);

pub use daemon::{check, launch, probe, reload};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Login {
    user: String,
    name: String,
    site: String,
    uid: u32,
    gid: u32,
    hash: String,
    quota_mb: u32,
    quota_files: u32,
    sessions: u32,
    #[serde(default)]
    uses_staging: bool,
}

impl Login {
    fn username(&self) -> String {
        format!("{}.{}", self.user, self.name)
    }

    fn view(&self) -> Value {
        json!({
            "name": self.name, "username": self.username(), "site": self.site,
            "directory": format!("{}/{}", daemon::STAGING, self.site),
            "quota_mb": self.quota_mb, "quota_files": self.quota_files, "sessions": self.sessions,
        })
    }
}

pub(crate) fn enabled(fs: &FsRoot) -> io::Result<bool> {
    match fs.open_trusted_file(Path::new(ENABLED), 0o077) {
        Ok(file) => {
            let mut contents = Vec::new();
            file.take(3).read_to_end(&mut contents)?;
            if contents != b"1\n" {
                return Err(io::Error::other("invalid FTPS enablement record"));
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn logins(fs: &FsRoot) -> io::Result<Vec<Login>> {
    let file = match fs.open_trusted_file(Path::new(RECORDS), 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(1024 * 1024).read_to_end(&mut bytes)?;
    let records: Vec<Login> = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("invalid FTPS login registry"))?;
    let mut keys = HashSet::new();
    let mut sites = HashSet::new();
    if records.len() > MAX_RECORDS
        || records.iter().any(|login| {
            validate::account_name(&login.user).is_err()
                || ftp::ftp_name(&login.name).is_err()
                || !validate::normalize_domain(&login.site).is_ok_and(|name| name == login.site)
                || ftp::ftp_hash(&login.hash).is_err()
                || ftp::ftp_limits(login.quota_mb, login.quota_files, login.sessions).is_err()
                || login.uid < 1000
                || login.gid < 1000
                || !keys.insert((&login.user, &login.name))
                || !sites.insert((&login.user, &login.site))
        })
    {
        return Err(io::Error::other("invalid FTPS login registry"));
    }
    Ok(records)
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    configuration: bool,
) -> Result<Value, ResponseError> {
    let request = ftp::ftp_request(params)?;
    if configuration != matches!(request, FtpRequest::Configure { .. }) {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "invalid FTPS action for this operation",
        ));
    }
    match request {
        FtpRequest::Status {} => {
            let mut result = status(ops).await?;
            if let Ok(records) = logins(&ops.fs) {
                result["login_count"] = json!(records.len());
                result["login_limit"] = json!(MAX_RECORDS);
            }
            return Ok(result);
        }
        FtpRequest::List { user } => {
            let (owner, _) = ready_account(&ops.fs, &user)?;
            let entries = logins(&ops.fs).map_err(storage_error)?;
            return Ok(json!({
                "enabled": enabled(&ops.fs).map_err(storage_error)?,
                "accounts": entries.iter().filter(|login| login.user == user && login.uid == owner.uid
                    && login.gid == owner.gid).map(Login::view).collect::<Vec<_>>(),
                "limit": ftp::FTP_ACCOUNT_LIMIT,
            }));
        }
        _ => {}
    }
    let ops = ops.clone();
    // ConfigTxn and package recovery finish independently of the RPC connection.
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        if let FtpRequest::Configure { enabled: desired } = request {
            return configure(&ops, &guard, desired, deadline).await;
        }
        let mut records = logins(&ops.fs).map_err(storage_error)?;
        let running = enabled(&ops.fs).map_err(storage_error)?;
        let (result, published_root) = match request {
            FtpRequest::Save {
                user,
                name,
                site,
                hash,
                quota_mb,
                quota_files,
                sessions,
                create,
            } => {
                if !running {
                    return Err(conflict("FTPS is disabled."));
                }
                let (owner, suspended) = ready_account(&ops.fs, &user)?;
                if suspended || owner.uid < 1000 || owner.gid < 1000 {
                    return Err(conflict("Hosting account is unavailable."));
                }
                crate::site::require_active_ftp_site(&ops.fs, &user, &site, deadline)?;
                let old = records
                    .iter()
                    .position(|row| row.user == user && row.name == name);
                match (create, old) {
                    (true, Some(_)) => return Err(conflict("That FTP login already exists.")),
                    (false, None) => return Err(not_found()),
                    _ => {}
                }
                if old.is_some_and(|index| {
                    (records[index].uid, records[index].gid) != (owner.uid, owner.gid)
                }) {
                    return Err(not_found());
                }
                if records
                    .iter()
                    .enumerate()
                    .any(|(index, row)| Some(index) != old && row.user == user && row.site == site)
                {
                    return Err(conflict("This site already has an FTP login."));
                }
                if create
                    && (records.len() >= MAX_RECORDS
                        || records.iter().filter(|row| row.user == user).count()
                            >= ftp::FTP_ACCOUNT_LIMIT)
                {
                    return Err(conflict("The FTP login limit has been reached."));
                }
                let record = Login {
                    user,
                    name,
                    site,
                    uid: owner.uid,
                    gid: owner.gid,
                    hash,
                    quota_mb,
                    quota_files,
                    sessions,
                    uses_staging: true,
                };
                let directory =
                    daemon::staging_directory(&ops.fs, &record.user, owner, &record.site, true)
                        .map_err(|_| {
                            conflict("The site's FTP staging directory is unavailable or unsafe.")
                        })?;
                daemon::initialize_quota(ops.runner.as_ref(), &record, &directory, deadline)
                    .await
                    .map_err(storage_error)?;
                let target = daemon::target_for(&record, &directory).map_err(storage_error)?;
                let result = record.view();
                if let Some(index) = old {
                    records[index] = record;
                } else {
                    records.push(record);
                }
                (result, Some(target))
            }
            FtpRequest::Delete { user, name } => {
                let (owner, _) = ready_account(&ops.fs, &user)?;
                let index = records
                    .iter()
                    .position(|row| {
                        row.user == user
                            && row.name == name
                            && (row.uid, row.gid) == (owner.uid, owner.gid)
                    })
                    .ok_or_else(not_found)?;
                records.remove(index);
                (Value::Null, None)
            }
            _ => return Err(conflict("Unsupported FTPS operation.")),
        };
        let mut txn = ConfigTxn::new(ops.fs.clone());
        stage_records(&ops.fs, &mut txn, &records, running)?;
        if let Some(root) = published_root {
            txn.require_ftp_publication(root);
        }
        txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        Ok(result)
    })
    .await
    .map_err(storage_error)?
}

async fn status(ops: &Operations) -> Result<Value, ResponseError> {
    let is_enabled = enabled(&ops.fs).map_err(storage_error)?;
    let running = if is_enabled {
        let output = ops
            .runner
            .run(&systemctl("is-active"))
            .await
            .map_err(storage_error)?;
        output.status.success()
    } else {
        false
    };
    Ok(json!({
        "enabled": is_enabled,
        "running": running,
        "installed": crate::php_versions::ftp_package::installed(&ops.fs).map_err(storage_error)?,
    }))
}

async fn configure(
    ops: &Operations,
    guard: &ConfigGuard,
    desired: bool,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    if desired {
        daemon::certificate(&ops.fs).map_err(|_| conflict(
            "Install a valid system TLS certificate for the configured mail hostname before enabling FTPS."
        ))?;
    }
    if desired {
        crate::php_versions::ftp_package::install(ops, deadline).await?;
    }
    let mut txn = ConfigTxn::new(ops.fs.clone());
    ops.fs
        .durable_private_directory(Path::new(DIR))
        .map_err(storage_error)?;
    if !desired && !enabled(&ops.fs).map_err(storage_error)? {
        return status(ops).await;
    }
    if desired {
        txn.stage(ENABLED, b"1\n", 0o600, agent_owner())
            .map_err(storage_error)?;
    } else {
        txn.stage_removal(ENABLED).map_err(storage_error)?;
    }
    txn.test(agent_command("ftp-check"));
    txn.reload_for(agent_command("ftp-configure"), [ENABLED])
        .map_err(storage_error)?;
    txn.apply_locked(guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    ops.recovery.clear_issue(UNIT).await;
    status(ops).await
}

fn stage_records(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    records: &[Login],
    running: bool,
) -> Result<(), ResponseError> {
    fs.durable_private_directory(Path::new(DIR))
        .map_err(storage_error)?;
    txn.stage(
        RECORDS,
        serde_json::to_vec(records).map_err(storage_error)?,
        0o600,
        agent_owner(),
    )
    .map_err(storage_error)?;
    if running {
        txn.test(agent_command("ftp-check"));
        txn.reload_for(agent_command("ftp-apply-logins"), [RECORDS])
            .map_err(storage_error)?;
    }
    Ok(())
}

pub(crate) fn is_registry(path: &Path) -> bool {
    path == Path::new(RECORDS)
}

pub(crate) fn stage_suspension(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
) -> Result<bool, ResponseError> {
    let records = logins(fs).map_err(storage_error)?;
    if enabled(fs).map_err(storage_error)? && records.iter().any(|record| record.user == user) {
        // Rebuild authentication from the staged account state and terminate old sessions.
        stage_records(fs, txn, &records, true)?;
        return Ok(true);
    }
    Ok(false)
}

pub(crate) fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
    site: Option<&str>,
) -> Result<(), ResponseError> {
    let mut records = logins(fs).map_err(storage_error)?;
    let before = records.len();
    records.retain(|login| login.user != user || site.is_some_and(|domain| login.site != domain));
    if records.len() != before {
        stage_records(fs, txn, &records, enabled(fs).map_err(storage_error)?)?;
    }
    Ok(())
}

fn systemctl(action: &str) -> Command {
    Command::new("/usr/bin/systemctl", Duration::from_secs(30))
        .args([action, UNIT])
        .wait_for_exit_on_failure()
}

fn agent_command(action: &str) -> Command {
    Command::new(AGENT, RPC_TIMEOUT)
        .args([action])
        .wait_for_exit_on_failure()
}

pub(crate) fn is_apply(command: &Command) -> bool {
    command.program == AGENT
        && command
            .args
            .first()
            .is_some_and(|action| action == "ftp-apply-logins" || action == "ftp-configure")
}

pub(crate) async fn verify_publication(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    target: &Path,
) -> io::Result<()> {
    if !active(runner).await? {
        return Err(io::Error::other("FTPS is not running"));
    }
    daemon::require_published(fs, target)
}

async fn active(runner: &dyn CommandRunner) -> io::Result<bool> {
    let output = runner.run(&systemctl("is-active")).await?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(3) => Ok(false),
        _ => Err(io::Error::other(
            "could not determine the FTPS service state",
        )),
    }
}

pub async fn apply(fs: &FsRoot, runner: &dyn CommandRunner, firewall: bool) -> io::Result<()> {
    let running = enabled(fs)?;
    if !firewall {
        if running && active(runner).await? {
            crate::config_txn::run(runner, &systemctl("reload"), "publish FTPS logins")
                .await
                .map_err(io::Error::other)?;
            if !active(runner).await? {
                return Err(io::Error::other("FTPS stopped during login publication"));
            }
        }
        return Ok(());
    }
    if running {
        crate::firewall::refresh_ftp(fs, runner).await?;
        crate::config_txn::run(runner, &systemctl("restart"), "start FTPS")
            .await
            .map_err(io::Error::other)?;
    } else {
        crate::config_txn::run(runner, &systemctl("stop"), "stop FTPS")
            .await
            .map_err(io::Error::other)?;
        crate::firewall::refresh_ftp(fs, runner).await?;
    }
    if active(runner).await? != running {
        return Err(io::Error::other("could not verify the FTPS service state"));
    }
    Ok(())
}

pub(crate) async fn restore(ops: &Operations) {
    let outcome = async {
        if !enabled(&ops.fs).map_err(storage_error)? {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(600);
        let _guard = loop {
            match ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery).await
            {
                Ok(guard) => break guard,
                Err(crate::config_txn::ConfigError::ActivationInProgress)
                    if Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(error) => return Err(config_error(error)),
            }
        };
        if enabled(&ops.fs).map_err(storage_error)? {
            crate::firewall::refresh_ftp(&ops.fs, ops.runner.as_ref())
                .await
                .map_err(|error| conflict(&error.to_string()))?;
            crate::config_txn::run(ops.runner.as_ref(), &systemctl("start"), "restore FTPS")
                .await
                .map_err(storage_error)?;
            if !active(ops.runner.as_ref()).await.map_err(storage_error)? {
                return Err(conflict("Could not confirm FTPS startup."));
            }
        }
        Ok::<(), ResponseError>(())
    }
    .await;
    if let Err(error) = outcome
        && crate::firewall::ftps_firewall_issue(&ops.fs).is_none()
    {
        ops.recovery.record_issue(UNIT, error.message).await;
    }
}

fn storage_error(error: impl std::fmt::Display) -> ResponseError {
    tracing::warn!(%error, "FTPS operation failed");
    ResponseError::new(
        ErrorCode::Internal,
        "Could not complete the FTPS operation.",
    )
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn not_found() -> ResponseError {
    ResponseError::new(ErrorCode::NotFound, "FTP login not found.")
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
    };

    use super::*;
    use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth};

    pub(super) fn output(code: i32) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    #[tokio::test]
    async fn status_reports_only_aggregate_login_counts() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(dir.path()).unwrap();
        fs.durable_private_directory(Path::new(DIR)).unwrap();
        let login = Login {
            user: "alice".into(),
            name: "publish".into(),
            site: "site.example.org".into(),
            uid: 1001,
            gid: 1001,
            hash: format!(
                "$argon2id$v=19$m=7168,t=5,p=1${}${}",
                "a".repeat(22),
                "b".repeat(43)
            ),
            quota_mb: 32,
            quota_files: 100,
            sessions: 2,
            uses_staging: true,
        };
        fs.write_atomic(
            RECORDS,
            &serde_json::to_vec(&[login]).unwrap(),
            0o600,
            agent_owner(),
        )
        .unwrap();
        let ops = Operations::new(
            fs,
            std::sync::Arc::new(FakeRunner::new([])),
            RecoveryHealth::default(),
        );
        let reply = dispatch(
            &ops,
            &Map::from_iter([("action".into(), json!("status"))]),
            Instant::now() + Duration::from_secs(10),
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            reply,
            json!({
                "enabled": false, "running": false, "installed": false,
                "login_count": 1, "login_limit": MAX_RECORDS,
            })
        );
    }

    #[tokio::test]
    async fn login_publication_reloads_a_running_daemon_without_restarting_it() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(dir.path()).unwrap();
        fs.durable_private_directory(Path::new(DIR)).unwrap();
        fs.write_atomic(ENABLED, b"1\n", 0o600, agent_owner())
            .unwrap();
        let runner = FakeRunner::new([0, 0, 0].into_iter().map(|code| Ok(output(code))));
        apply(&fs, &runner, false).await.unwrap();
        let calls = runner.calls();
        assert!(calls.iter().all(|command| command.args[0] != "restart"));
        assert_eq!(calls[1].args[0], "reload");
    }

    #[tokio::test]
    async fn failed_login_publication_restores_the_previous_registry_and_reapplies_it() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(dir.path()).unwrap();
        fs.durable_private_directory(Path::new(DIR)).unwrap();
        fs.write_atomic(RECORDS, b"[]", 0o600, agent_owner())
            .unwrap();
        let mut txn = ConfigTxn::new(fs.clone());
        stage_records(&fs, &mut txn, &[], true).unwrap();
        // A distinguishable, valid empty registry gives rollback observable bytes.
        fs.write_atomic(RECORDS, b"[]\n", 0o600, agent_owner())
            .unwrap();
        let runner = std::sync::Arc::new(FakeRunner::new(
            [0, 1, 0, 0].into_iter().map(|code| Ok(output(code))),
        ));
        assert!(
            txn.apply(
                runner.clone(),
                Instant::now() + Duration::from_secs(10),
                RecoveryHealth::default()
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(fs.system_path(RECORDS)).unwrap(), b"[]\n");
        let actions: Vec<_> = runner
            .calls()
            .into_iter()
            .map(|command| command.args[0].clone())
            .collect();
        assert_eq!(
            actions,
            [
                "ftp-check",
                "ftp-apply-logins",
                "ftp-check",
                "ftp-apply-logins"
            ]
        );
    }

    #[tokio::test]
    async fn a_successful_reload_without_the_requested_root_rolls_back_the_registry() {
        for (existing, listed, running) in [
            (false, false, 0),
            (true, false, 0),
            (true, true, 3),
            (true, true, 0),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let fs = FsRoot::new(dir.path()).unwrap();
            fs.durable_private_directory(Path::new(DIR)).unwrap();
            fs.durable_private_directory(Path::new("/run/lpanel-ftp"))
                .unwrap();
            let mut record = Login {
                user: "alice".into(),
                name: "publish".into(),
                site: "site.example.org".into(),
                uid: 1001,
                gid: 1001,
                hash: "previous-credential".into(),
                quota_mb: 32,
                quota_files: 100,
                sessions: 2,
                uses_staging: true,
            };
            let previous = if existing {
                serde_json::to_vec(&[&record]).unwrap()
            } else {
                b"[]".to_vec()
            };
            fs.write_atomic(RECORDS, &previous, 0o600, agent_owner())
                .unwrap();
            record.hash = "requested-credential".into();
            let target = Path::new("/run/lpanel-ftp/site-requested");
            let roots = if listed {
                [target]
            } else {
                [Path::new("/run/lpanel-ftp/site-previous")]
            };
            fs.write_atomic(
                daemon::PUBLISHED,
                &serde_json::to_vec(&roots).unwrap(),
                0o600,
                agent_owner(),
            )
            .unwrap();
            let mut txn = ConfigTxn::new(fs.clone());
            let requested = [record];
            stage_records(&fs, &mut txn, &requested, true).unwrap();
            txn.require_ftp_publication(target.to_owned());
            let success = listed && running == 0;
            let results = [0, 0, running]
                .into_iter()
                .chain((!success).then_some(0))
                .chain((!success).then_some(0));
            let runner = std::sync::Arc::new(FakeRunner::new(results.map(|code| Ok(output(code)))));
            let result = txn
                .apply(
                    runner.clone(),
                    Instant::now() + Duration::from_secs(10),
                    RecoveryHealth::default(),
                )
                .await;
            assert_eq!(result.is_ok(), success, "{result:?}");
            let expected = if success {
                serde_json::to_vec(&requested).unwrap()
            } else {
                previous
            };
            assert_eq!(std::fs::read(fs.system_path(RECORDS)).unwrap(), expected);
            assert_eq!(runner.calls().len(), if success { 3 } else { 5 });
        }
    }
}
