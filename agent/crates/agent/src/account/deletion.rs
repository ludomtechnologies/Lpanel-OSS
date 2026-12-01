use std::{
    io,
    path::{Path, PathBuf},
};

use lpanel_proto::validate;
use serde::{Deserialize, Serialize};
use tokio::{task::spawn_blocking, time::Instant};

use super::{LoginExpiry, database, identity};
use crate::{
    command::CommandRunner,
    config_txn::ConfigError,
    fs_root::{FsRoot, Owner},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountDeletion {
    user: String,
    owner: Owner,
    #[serde(default)]
    provisioning_home: bool,
    // Older journals infer this from the provisioning flag. New journals also
    // record whether there was a home to restore when deletion began.
    #[serde(default)]
    home_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot: Option<database::Snapshot>,
}

impl AccountDeletion {
    pub(crate) fn new(
        user: &str,
        owner: Owner,
        provisioning_home: bool,
        home_required: bool,
    ) -> Self {
        Self {
            user: user.to_owned(),
            owner,
            provisioning_home,
            home_required: Some(home_required),
            snapshot: None,
        }
    }

    pub(crate) fn is_database(path: &Path) -> bool {
        database::PATHS
            .iter()
            .any(|database| path == Path::new(database))
    }

    pub(crate) fn home_path(&self) -> PathBuf {
        Path::new("/home").join(&self.user)
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        validate::account_name(&self.user).map_err(|error| io::Error::other(error.message))?;
        if self.owner.uid < 1000 || self.owner.gid < 1000 {
            return Err(io::Error::other("invalid account identity for deletion"));
        }
        if let Some(snapshot) = &self.snapshot {
            snapshot.validate(&self.user, self.owner.uid)?;
        }
        Ok(())
    }

    pub(crate) async fn prepare(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        if Instant::now() >= deadline {
            return Err(ConfigError::TimedOut);
        }
        // ConfigTxn has already removed the pool and retired its PHP-FPM workers.
        drain_workers(runner, self.owner.uid, deadline).await?;
        let quarantine_fs = fs.clone();
        let user = self.user.clone();
        let owner = self.owner;
        let provisioning_home = self.provisioning_home;
        spawn_blocking(move || {
            quarantine_fs.quarantine_account_home(&user, owner, provisioning_home, deadline)
        })
        .await?
        .map_err(|source| self.home_error("quarantine", source))
    }

    pub(crate) fn reserve_snapshot(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        if let Some(snapshot) = &self.snapshot {
            snapshot
                .reserve_subordinate(fs, Instant::now() + super::CONFIG_TIMEOUT)
                .map_err(|source| Self::passwd_error("reserve retired subordinate IDs", source))?;
        }
        Ok(())
    }

    pub(crate) fn has_snapshot(&self) -> bool {
        self.snapshot.is_some()
    }

    pub(crate) fn validate_expiry(&self, expiry: &LoginExpiry) -> io::Result<()> {
        if expiry.locks(&self.user, self.owner) {
            Ok(())
        } else {
            Err(io::Error::other(
                "account deletion has a mismatched login lock",
            ))
        }
    }

    pub(crate) fn keep_original_expiry(&mut self, expiry: &LoginExpiry) -> Result<(), ConfigError> {
        if let Some(snapshot) = &mut self.snapshot {
            snapshot
                .set_shadow_expiry(expiry.previous())
                .map_err(|source| Self::passwd_error("preserve original login expiry", source))?;
        }
        Ok(())
    }

    pub(crate) async fn verify_workers_stopped(
        &self,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        drain_workers(runner, self.owner.uid, deadline).await
    }

    pub(crate) fn rollback_notice(&self) -> Option<String> {
        self.snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.rollback_notice(&self.user))
    }

    pub(crate) fn capture(
        &mut self,
        fs: &FsRoot,
        deadline: Instant,
    ) -> Result<database::Locks, ConfigError> {
        let capture_error = |source| Self::passwd_error("capture account rollback records", source);
        if Instant::now() >= deadline {
            return Err(ConfigError::TimedOut);
        }
        identity::require_local_subids(fs)
            .map_err(|error| capture_error(io::Error::other(error.message)))?;
        let locks = database::Locks::acquire(fs).map_err(capture_error)?;
        database::verify_removable(fs, &self.user, self.owner).map_err(capture_error)?;
        let snapshot =
            database::Snapshot::capture(fs, &self.user, self.owner).map_err(capture_error)?;
        snapshot
            .reserve_subordinate(fs, deadline)
            .map_err(capture_error)?;
        self.snapshot = Some(snapshot);
        Ok(locks)
    }

    pub(crate) fn apply(
        &self,
        fs: &FsRoot,
        locks: &database::Locks,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        database::remove_records(fs, &self.user, self.owner, locks, deadline)
            .map_err(|source| Self::passwd_error("remove account records", source))
    }

    pub(crate) async fn removal_complete(&self, fs: &FsRoot) -> Result<bool, ConfigError> {
        if !self.has_snapshot() {
            return Ok(false);
        }
        let fs = fs.clone();
        let user = self.user.clone();
        let uid = self.owner.uid;
        spawn_blocking(move || {
            identity::require_local_subids(&fs).map_err(|error| io::Error::other(error.message))?;
            database::removal_complete(&fs, &user, Some(uid))
        })
        .await?
        .map_err(|source| Self::passwd_error("check deleted account", source))
    }

    pub(crate) fn restore(&self, fs: &FsRoot) -> Vec<ConfigError> {
        let _locks = match database::Locks::acquire(fs).and_then(|locks| {
            database::verify_owner(fs, &self.user, self.owner)?;
            Ok(locks)
        }) {
            Ok(locks) => locks,
            Err(source) => {
                return vec![Self::passwd_error(
                    "verify account rollback identity",
                    source,
                )];
            }
        };

        let mut failures = Vec::new();
        if let Some(snapshot) = &self.snapshot {
            failures.extend(
                snapshot
                    .restore(fs, &self.user, self.owner)
                    .into_iter()
                    .map(|(path, source)| ConfigError::File {
                        action: "restore account records",
                        path: PathBuf::from(path),
                        source,
                    }),
            );
        }
        if let Err(error) = self.restore_home(fs) {
            failures.push(error);
        }
        failures
    }

    pub(crate) fn restore_home(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        fs.restore_quarantined_home(
            &self.user,
            self.owner,
            self.provisioning_home,
            self.home_required.unwrap_or(!self.provisioning_home),
        )
        .map_err(|source| self.home_error("restore", source))
    }

    fn home_error(&self, action: &'static str, source: io::Error) -> ConfigError {
        ConfigError::File {
            action,
            path: self.home_path(),
            source,
        }
    }

    fn passwd_error(action: &'static str, source: io::Error) -> ConfigError {
        ConfigError::File {
            action,
            path: PathBuf::from("/etc/passwd"),
            source,
        }
    }
}

const WORKER_DRAIN: std::time::Duration = std::time::Duration::from_secs(2);
const SIGNAL_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

// pgrep/pkill select the real UID, not a caller-provided PID or command
// name. The UID remains reserved throughout cleanup, including on failure.
pub(crate) async fn drain_workers(
    runner: &dyn CommandRunner,
    uid: u32,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let uid = uid.to_string();
    // Leave time for escalation even when the RPC budget is shorter than the
    // maximum drain interval. Every probe/signal still checks the deadline.
    let drain = WORKER_DRAIN.min(deadline.saturating_duration_since(Instant::now()) / 2);
    if wait_for_workers(runner, &uid, drain, deadline).await? {
        return Ok(());
    }
    for signal in ["TERM", "KILL"] {
        let output = worker_command(
            runner,
            "/usr/bin/pkill",
            &["--signal", signal, "--uid", &uid],
            deadline,
        )
        .await?;
        if !matches!(output.status.code(), Some(0 | 1)) {
            return Err(ConfigError::CommandExit {
                phase: "stop account workers",
                program: "/usr/bin/pkill".into(),
                output,
            });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let grace = if signal == "TERM" {
            SIGNAL_GRACE.min(remaining / 2)
        } else {
            SIGNAL_GRACE.min(remaining)
        };
        if wait_for_workers(runner, &uid, grace, deadline).await? {
            return Ok(());
        }
    }
    Err(AccountDeletion::passwd_error(
        "stop account workers",
        io::Error::other("processes still run as account UID"),
    ))
}

async fn wait_for_workers(
    runner: &dyn CommandRunner,
    uid: &str,
    grace: std::time::Duration,
    deadline: Instant,
) -> Result<bool, ConfigError> {
    let until = (Instant::now() + grace).min(deadline);
    loop {
        let output = worker_command(runner, "/usr/bin/pgrep", &["--uid", uid], deadline).await?;
        match output.status.code() {
            Some(1) => return Ok(true),
            Some(0) => (),
            _ => {
                return Err(ConfigError::CommandExit {
                    phase: "check account workers",
                    program: "/usr/bin/pgrep".into(),
                    output,
                });
            }
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        tokio::time::sleep_until((Instant::now() + std::time::Duration::from_secs(1)).min(until))
            .await;
    }
}

async fn worker_command(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    deadline: Instant,
) -> Result<std::process::Output, ConfigError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ConfigError::TimedOut);
    }
    let command = crate::command::Command::new(program, remaining.min(super::CONFIG_TIMEOUT))
        .args(args.iter().copied());
    runner
        .run(&command)
        .await
        .map_err(|source| ConfigError::Command {
            phase: "account worker cleanup",
            program: program.into(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::test_support::FakeRunner;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
        time::Duration,
    };

    fn fake(codes: impl IntoIterator<Item = i32>) -> FakeRunner {
        FakeRunner::new(codes.into_iter().map(|code| {
            Ok(Output {
                status: ExitStatus::from_raw(code << 8),
                stdout: vec![],
                stderr: vec![],
            })
        }))
    }

    #[tokio::test(start_paused = true)]
    async fn workers_exit_during_drain_without_signals() {
        let runner = fake([0, 0, 1]);
        let start = Instant::now();
        drain_workers(&runner, 23001, start + Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(Instant::now() - start, Duration::from_secs(2));
        assert_eq!(runner.calls().len(), 3);
        for call in runner.calls() {
            assert_eq!(call.program, "/usr/bin/pgrep");
            assert_eq!(call.args, ["--uid", "23001"]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn workers_receive_term_then_kill_for_only_the_account_uid() {
        let runner = fake([0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let start = Instant::now();
        drain_workers(&runner, 23001, start + Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(Instant::now() - start, Duration::from_secs(4));
        let signals: Vec<_> = runner
            .calls()
            .into_iter()
            .filter(|call| call.program == "/usr/bin/pkill")
            .collect();
        assert_eq!(signals.len(), 2);
        assert_eq!(signals[0].args, ["--signal", "TERM", "--uid", "23001"]);
        assert_eq!(signals[1].args, ["--signal", "KILL", "--uid", "23001"]);
        for call in runner.calls() {
            assert_eq!(call.args.last().unwrap(), "23001");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn term_can_finish_cleanup_without_kill() {
        let runner = fake([0, 0, 0, 0, 1]);
        drain_workers(&runner, 23001, Instant::now() + Duration::from_secs(60))
            .await
            .unwrap();
        let signals: Vec<_> = runner
            .calls()
            .into_iter()
            .filter(|call| call.program == "/usr/bin/pkill")
            .collect();
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].args, ["--signal", "TERM", "--uid", "23001"]);
    }

    #[tokio::test(start_paused = true)]
    async fn surviving_workers_and_probe_errors_prevent_deletion() {
        let runner = fake(std::iter::repeat_n(0, 11));
        let start = Instant::now();
        assert!(
            drain_workers(&runner, 23001, start + Duration::from_secs(60))
                .await
                .is_err()
        );
        assert_eq!(Instant::now() - start, Duration::from_secs(6));
        let runner = fake([2]);
        assert!(
            drain_workers(&runner, 23001, Instant::now() + Duration::from_secs(60))
                .await
                .is_err()
        );
        assert_eq!(runner.calls().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_request_never_starts_worker_cleanup() {
        let runner = fake([]);
        assert!(matches!(
            drain_workers(&runner, 23001, Instant::now()).await,
            Err(ConfigError::TimedOut)
        ));
        assert!(runner.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn short_request_budget_still_allows_term_and_kill() {
        let runner = fake([0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let start = Instant::now();
        drain_workers(&runner, 23001, start + Duration::from_secs(6))
            .await
            .unwrap();
        assert!(Instant::now() < start + Duration::from_secs(6));
        let signals: Vec<_> = runner
            .calls()
            .into_iter()
            .filter(|call| call.program == "/usr/bin/pkill")
            .collect();
        assert_eq!(signals.len(), 2);
        assert_eq!(signals[0].args, ["--signal", "TERM", "--uid", "23001"]);
        assert_eq!(signals[1].args, ["--signal", "KILL", "--uid", "23001"]);
    }
}
