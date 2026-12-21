//! The connection unit retains its namespace supervisor. After authentication,
//! systemd adopts the remaining processes into a scope in the hosting account.
//! The root agent makes the systemd calls so jailed units keep socket filtering.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use lpanel_proto::validate;
use ring::digest::{SHA256, digest};
use tokio::time::{Instant, sleep};

use super::{
    CGROUP_ROOT, Connection, RUNTIME, current_unit, named_unit, read, verify_budget,
    verify_connection_budget,
};
use crate::{
    account, account_slice,
    command::{Command, CommandRunner},
    config_txn::{self, queue},
    fs_root::FsRoot,
    operations::Operations,
    site::agent_owner,
};

const TIMEOUT: Duration = Duration::from_secs(3);
const PLACEMENT: &str = "placement";
const REQUESTED: &str = "requested";
const MOVING: &str = "moving";
const READY: &str = "ready";
const FAILED: &str = "failed";
const NO_TASK_HEADROOM: &str = "tasks-full";
const ADMISSION_FULL: &str = "admission-full";
const SCOPE_TASKS_MAX: u64 = 64;

#[derive(Debug, thiserror::Error)]
pub(in crate::ssh) enum Refusal {
    #[error("Hosting account TasksMax has insufficient headroom for this session")]
    Tasks,
    #[error("SSH and terminal session capacity is full")]
    Capacity,
}

#[derive(Clone, Copy)]
struct Budget {
    global: usize,
    per_account: usize,
    memory: u64,
    cpu: u64,
}

impl Budget {
    fn load() -> io::Result<Self> {
        let value = |name, default| match std::env::var(name) {
            Ok(value) => value.parse::<u64>().map_err(io::Error::other),
            Err(std::env::VarError::NotPresent) => Ok(default),
            Err(error) => Err(io::Error::other(error)),
        };
        Self::new(
            value("LPANEL_SESSION_GLOBAL_CAP", 3)?,
            value("LPANEL_SESSION_ACCOUNT_CAP", 2)?,
            value("LPANEL_SESSION_MEMORY_MIB", 192)?,
            value("LPANEL_SESSION_CPU_PERCENT", 50)?,
        )
    }

    fn new(global: u64, per_account: u64, memory_mib: u64, cpu_percent: u64) -> io::Result<Self> {
        if !(2..=24).contains(&global)
            || per_account == 0
            || per_account >= global
            || !(global * 32..=4096).contains(&memory_mib)
            || !(global..=6400).contains(&cpu_percent)
        {
            return Err(error("invalid SSH and terminal session budget"));
        }
        Ok(Self {
            global: global as usize,
            per_account: per_account as usize,
            memory: (memory_mib / global) << 20,
            cpu: (cpu_percent * 10_000) / global,
        })
    }

    fn memory_high(self) -> u64 {
        self.memory - (self.memory / 8)
    }
}

fn scope_hash(unit: &str) -> String {
    let hash = digest(&SHA256, unit.as_bytes());
    data_encoding::HEXLOWER.encode(hash.as_ref())
}

fn scope_prefix(connection: Connection) -> &'static str {
    match connection {
        Connection::Terminal => "lpanel-session-terminal-",
        Connection::Public | Connection::Verification => "lpanel-session-ssh-",
    }
}

pub(super) fn scope(connection: Connection, user: &str, unit: &str) -> String {
    format!(
        "{}{user}-{}.scope",
        scope_prefix(connection),
        scope_hash(unit)
    )
}

pub(super) fn listener_scope(connection: Connection, unit: &str) -> String {
    format!("{}{}.scope", scope_prefix(connection), scope_hash(unit))
}

pub(super) fn legacy_scope(unit: &str) -> String {
    format!("lpanel-session-{}.scope", scope_hash(unit))
}

fn error(message: &str) -> io::Error {
    io::Error::other(message)
}

fn write_state(fs: &FsRoot, path: &Path, state: &str) -> io::Result<()> {
    fs.write_atomic(path, state.as_bytes(), 0o600, agent_owner())
}

pub(in crate::ssh) async fn place(fs: &FsRoot, user: &str) -> io::Result<()> {
    validate::account_name(user).map_err(|_| error("invalid hosting account"))?;
    let (connection, unit) = current_unit(fs)?;
    if connection == Connection::Verification {
        return Err(error("unexpected verification connection"));
    }
    let directory = Path::new(RUNTIME).join(&unit);
    if read(fs, &directory.join("account"), 0o077)? != user {
        return Err(error("jailed connection identity changed"));
    }
    let state = directory.join(PLACEMENT);
    write_state(fs, &state, REQUESTED)?;
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        match read(fs, &state, 0o077)?.as_str() {
            READY => {
                let path = account_slice::cgroup(user).join(scope(connection, user, &unit));
                let expected = path.strip_prefix(CGROUP_ROOT).map_err(io::Error::other)?;
                let expected = format!("0::/{}", expected.display());
                if std::fs::read_to_string(fs.system_path("/proc/self/cgroup"))?
                    .lines()
                    .any(|line| line == expected)
                {
                    return Ok(());
                }
                return Err(error("jailed session is outside its hosting account slice"));
            }
            REQUESTED | MOVING => sleep(Duration::from_millis(50)).await,
            NO_TASK_HEADROOM => return Err(io::Error::other(Refusal::Tasks)),
            ADMISSION_FULL => return Err(io::Error::other(Refusal::Capacity)),
            _ => return Err(error("jailed session placement failed")),
        }
    }
    Err(error("jailed session placement timed out"))
}

pub(crate) async fn run(ops: Arc<Operations>) {
    loop {
        if let Ok(names) = ops.fs.protected_names(Path::new(RUNTIME)) {
            for name in names {
                let Some(unit) = name.to_str() else {
                    continue;
                };
                let Some(connection) = [Connection::Public, Connection::Terminal]
                    .into_iter()
                    .find(|kind| named_unit(unit, kind.prefix()))
                else {
                    continue;
                };
                let directory = Path::new(RUNTIME).join(unit);
                let state = directory.join(PLACEMENT);
                if let Ok(value) = read(&ops.fs, &state, 0o077)
                    && matches!(value.as_str(), REQUESTED | MOVING)
                    && let Err(error) = adopt(&ops, connection, unit, &directory, &value).await
                {
                    tracing::warn!(%error, %unit, "could not place jailed session");
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
}

fn original_cgroup(connection: Connection, unit: &str) -> PathBuf {
    Path::new(CGROUP_ROOT)
        .join(connection.slice().trim_start_matches('/'))
        .join(unit)
}

async fn adopt(
    ops: &Operations,
    connection: Connection,
    unit: &str,
    directory: &Path,
    previous: &str,
) -> io::Result<()> {
    let fs = &ops.fs;
    let runner = ops.runner.as_ref();
    let placement = directory.join(PLACEMENT);
    let cgroup = original_cgroup(connection, unit);
    let deadline = Instant::now() + TIMEOUT;
    let user = read(fs, &directory.join("account"), 0o077)?;
    validate::account_name(&user).map_err(|_| error("invalid hosting account"))?;
    let scope_unit = scope(connection, &user, unit);
    if previous == MOVING {
        // A previous agent may have frozen the unit or started the scope.
        // systemd thaws frozen units before stopping them.
        return reject(fs, runner, &placement, unit, &scope_unit).await;
    }
    let _configuration = match fs.lock_configuration_for_read() {
        Ok(Some(guard)) => guard,
        Ok(None) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
        Err(error) => return Err(error),
    };
    validate::username_at(&user, &fs.system_path("/etc/passwd"))
        .map_err(|reason| error(&reason.message))?;
    if !account::ready_account(fs, &user).is_ok_and(|(_, suspended)| !suspended) {
        return write_state(fs, &placement, FAILED);
    }
    verify_connection_budget(fs, connection)?;
    let budget = Budget::load()?;
    if !scope_slot_available(fs, runner, budget, &user, deadline).await? {
        return write_state(fs, &placement, ADMISSION_FULL);
    }
    let account_cgroup = account_slice::cgroup(&user);
    match fs.trusted_directory(&account_cgroup) {
        Ok(_) => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            systemctl(
                runner,
                &["start", "--", &account_slice::name(&user)],
                deadline,
            )
            .await?;
        }
        Err(err) => return Err(err),
    }
    let main_pid = systemctl(
        runner,
        &["show", "--value", "--property=MainPID", "--", unit],
        deadline,
    )
    .await?
    .trim()
    .parse::<u32>()
    .ok()
    .filter(|pid| *pid > 1)
    .ok_or_else(|| error("no running jailed connection supervisor"))?;
    write_state(fs, &placement, MOVING)?;
    let adopted = async {
        // No session code can run yet. Freezing keeps the kernel PID list
        // stable while it is read and submitted to the service manager.
        systemctl(runner, &["freeze", "--", unit], deadline).await?;
        wait_for_freeze(fs, &cgroup, true, deadline).await?;
        let members = pids(fs, &cgroup)?;
        let moved = members
            .iter()
            .copied()
            .filter(|pid| *pid != main_pid)
            .collect::<Vec<_>>();
        if !members.contains(&main_pid) || moved.is_empty() {
            return Err(error("invalid jailed connection process list"));
        }
        let incoming = thread_count(fs, &moved)?;
        if incoming > SCOPE_TASKS_MAX {
            return Err(error("jailed session exceeds its scope task limit"));
        }
        if let Err(error) = verify_task_capacity(fs, &account_cgroup, Some((&cgroup, incoming))) {
            tracing::warn!(%user, %error, "jailed session does not have task headroom");
            write_state(fs, &placement, NO_TASK_HEADROOM)?;
            return thaw(fs, runner, unit, &cgroup, deadline).await;
        }
        let command = start_scope(unit, &scope_unit, &user, &moved, budget);
        config_txn::run_before_deadline(runner, &command, "place jailed session", deadline)
            .await
            .map_err(io::Error::other)?;
        let destination = account_cgroup.join(&scope_unit);
        loop {
            if pids(fs, &destination)
                .is_ok_and(|actual| moved.iter().all(|pid| actual.contains(pid)))
                && pids(fs, &cgroup)? == [main_pid]
            {
                // Other account workloads can fork during attachment. Check
                // the live counters as soon as placement is confirmed.
                verify_task_capacity(fs, &destination, None)?;
                verify_scope_budget(fs, &destination, budget)?;
                thaw(fs, runner, unit, &cgroup, Instant::now() + TIMEOUT).await?;
                return write_state(fs, &placement, READY);
            }
            if Instant::now() >= deadline {
                return Err(error("systemd did not adopt the complete jailed session"));
            }
            sleep(Duration::from_millis(20)).await;
        }
    }
    .await;
    if adopted.is_err() {
        reject(fs, runner, &placement, unit, &scope_unit).await?;
    }
    adopted
}

async fn reject(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    placement: &Path,
    unit: &str,
    scope: &str,
) -> io::Result<()> {
    queue::stop_units(runner, &[unit, scope], Instant::now() + TIMEOUT * 2)
        .await
        .map_err(io::Error::other)?;
    match write_state(fs, placement, FAILED) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

async fn scope_slot_available(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    budget: Budget,
    user: &str,
    deadline: Instant,
) -> io::Result<bool> {
    // Admission runs in one agent loop. Include queued and older scopes to
    // keep a budget change or an agent restart from overbooking the host.
    let scopes = systemctl(
        runner,
        &[
            "list-units",
            "--all",
            "--plain",
            "--full",
            "--no-legend",
            "--no-pager",
            "--",
            "lpanel-session-*.scope",
        ],
        deadline,
    )
    .await?;
    let names: Vec<_> = scopes
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().next())
        .collect();
    if names.len() >= budget.global {
        return Ok(false);
    }
    let mut account_count = 0;
    for name in names {
        let owner = [Connection::Public, Connection::Terminal]
            .into_iter()
            .find_map(|kind| name.strip_prefix(scope_prefix(kind)))
            .and_then(|name| name.split_once('-'))
            .filter(|(owner, _)| validate::account_name(owner).is_ok())
            .map(|(owner, _)| owner);
        let Some(owner) = owner else { return Ok(false) };
        if verify_scope_budget(fs, &account_slice::cgroup(owner).join(name), budget).is_err() {
            return Ok(false);
        }
        account_count += usize::from(owner == user);
    }
    Ok(account_count < budget.per_account)
}

fn thread_count(fs: &FsRoot, members: &[u32]) -> io::Result<u64> {
    let mut count = 0;
    for pid in members {
        let tasks = fs.system_path("/proc").join(pid.to_string()).join("task");
        let threads = tasks
            .read_dir()?
            .try_fold(0, |total, task| task.map(|_| total + 1))?;
        if threads == 0 {
            return Err(error("jailed session process has no tasks"));
        }
        count += threads;
    }
    Ok(count)
}

fn verify_scope_budget(fs: &FsRoot, path: &Path, budget: Budget) -> io::Result<()> {
    verify_budget(fs, path, budget.memory, budget.cpu)?;
    for (file, max) in [
        ("memory.high", budget.memory_high()),
        ("pids.max", SCOPE_TASKS_MAX),
    ] {
        let value = read(fs, &path.join(file), 0o022)?;
        if !value
            .trim()
            .parse::<u64>()
            .is_ok_and(|limit| limit > 0 && limit <= max)
        {
            return Err(error("jailed session scope limits are not enforced"));
        }
    }
    Ok(())
}

fn verify_task_capacity(
    fs: &FsRoot,
    cgroup: &Path,
    transfer: Option<(&Path, u64)>,
) -> io::Result<()> {
    for path in cgroup
        .ancestors()
        .take_while(|p| *p != Path::new(CGROUP_ROOT))
    {
        let limit = read(fs, &path.join("pids.max"), 0o022)?;
        let current = read(fs, &path.join("pids.current"), 0o022)?;
        let current = current.trim().parse::<u64>().map_err(io::Error::other)?;
        if limit.trim() != "max" {
            // Common ancestors already include the incoming threads.
            let incoming = transfer
                .filter(|(source, _)| !source.starts_with(path))
                .map_or(0, |(_, threads)| threads);
            let limit = limit.trim().parse::<u64>().map_err(io::Error::other)?;
            if current
                .checked_add(incoming)
                .is_none_or(|needed| needed > limit)
            {
                return Err(error("jailed session exceeds the cgroup task limit"));
            }
        }
    }
    Ok(())
}

async fn systemctl(
    runner: &dyn CommandRunner,
    args: &[&str],
    deadline: Instant,
) -> io::Result<String> {
    let command = Command::new("/usr/bin/systemctl", TIMEOUT).args(args.iter().copied());
    let output =
        config_txn::run_before_deadline(runner, &command, "control jailed connection", deadline)
            .await
            .map_err(io::Error::other)?;
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

async fn thaw(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    unit: &str,
    cgroup: &Path,
    deadline: Instant,
) -> io::Result<()> {
    let result = systemctl(runner, &["thaw", "--", unit], deadline).await;
    match wait_for_freeze(fs, cgroup, false, deadline).await {
        Ok(()) => Ok(()),
        Err(error) => result.map(|_| ()).and(Err(error)),
    }
}

async fn wait_for_freeze(
    fs: &FsRoot,
    cgroup: &Path,
    frozen: bool,
    deadline: Instant,
) -> io::Result<()> {
    let state = if frozen { "frozen 1" } else { "frozen 0" };
    loop {
        match read(fs, &cgroup.join("cgroup.events"), 0o022) {
            Ok(events) if events.lines().any(|line| line == state) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound && !frozen => return Ok(()),
            Err(error) => return Err(error),
            Ok(_) if Instant::now() >= deadline => {
                return Err(error("jailed connection freezer did not settle"));
            }
            Ok(_) => sleep(Duration::from_millis(20)).await,
        }
    }
}

fn pids(fs: &FsRoot, cgroup: &Path) -> io::Result<Vec<u32>> {
    read(fs, &cgroup.join("cgroup.procs"), 0o022)?
        .lines()
        .map(|line| {
            line.parse::<u32>()
                .ok()
                .filter(|pid| *pid > 1)
                .ok_or_else(|| error("invalid jailed connection PID"))
        })
        .collect()
}

fn start_scope(unit: &str, scope: &str, user: &str, pids: &[u32], budget: Budget) -> Command {
    Command::new("/usr/bin/busctl", TIMEOUT)
        .args([
            "--system",
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            scope,
            "fail",
            "11",
            "Slice",
            "s",
            &account_slice::name(user),
            "BindsTo",
            "as",
            "1",
            unit,
            "After",
            "as",
            "1",
            unit,
            "MemoryMax",
            "t",
            &budget.memory.to_string(),
            "MemoryHigh",
            "t",
            &budget.memory_high().to_string(),
            "MemorySwapMax",
            "t",
            "0",
            "CPUQuotaPerSecUSec",
            "t",
            &budget.cpu.to_string(),
            "TasksMax",
            "t",
            &SCOPE_TASKS_MAX.to_string(),
            "TimeoutStopUSec",
            "t",
            "3000000",
            "CollectMode",
            "s",
            "inactive-or-failed",
            "PIDs",
            "au",
            &pids.len().to_string(),
        ])
        .args(pids.iter().map(u32::to_string))
        .args(["0"])
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        process::{ExitStatus, Output},
    };

    use super::*;
    use crate::command::test_support::FakeRunner;

    #[tokio::test]
    async fn scope_admission_combines_listeners_and_preserves_another_accounts_slot() {
        let temp = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(temp.path()).unwrap();
        let budget = Budget::new(3, 2, 192, 50).unwrap();
        assert!(budget.memory * 3 <= 192 << 20);
        assert!(budget.cpu * 3 <= 500_000);
        assert!(Budget::new(3, 3, 192, 50).is_err());
        let names = [
            ("alice", scope(Connection::Public, "alice", "ssh")),
            ("alice", scope(Connection::Terminal, "alice", "terminal")),
            ("bobby", scope(Connection::Public, "bobby", "ssh2")),
        ];
        for (owner, unit) in &names {
            let path = temp.path().join(
                account_slice::cgroup(owner)
                    .join(unit)
                    .strip_prefix("/")
                    .unwrap(),
            );
            fs::create_dir_all(&path).unwrap();
            for (file, value) in [
                ("memory.max", budget.memory.to_string()),
                ("memory.swap.max", "0".to_owned()),
                ("memory.high", budget.memory_high().to_string()),
                ("cpu.max", "16666 100000".to_owned()),
                ("pids.max", "64".to_owned()),
            ] {
                fs::write(path.join(file), value).unwrap();
            }
        }
        let runner = FakeRunner::new([2, 2, 3].map(|count| {
            let stdout = names[..count]
                .iter()
                .map(|(_, unit)| format!("{unit} loaded active running\n"))
                .collect::<String>();
            Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        }));
        let deadline = Instant::now() + TIMEOUT;
        assert!(
            !scope_slot_available(&fs, &runner, budget, "alice", deadline)
                .await
                .unwrap()
        );
        assert!(
            scope_slot_available(&fs, &runner, budget, "bobby", deadline)
                .await
                .unwrap()
        );
        assert!(
            !scope_slot_available(&fs, &runner, budget, "carol", deadline)
                .await
                .unwrap()
        );
    }

    #[test]
    fn adoption_counts_threads_and_checks_task_headroom_before_and_after_moving() {
        let temp = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(temp.path()).unwrap();
        for path in ["301/task/301", "301/task/302", "303/task/303"] {
            fs::create_dir_all(fs.system_path("/proc").join(path)).unwrap();
        }
        let moved = thread_count(&fs, &[301, 303]).unwrap();
        assert_eq!(moved, 3);
        assert!(thread_count(&fs, &[301, 999]).is_err());

        let account = account_slice::cgroup("alice");
        let source = original_cgroup(Connection::Public, "lpanel-ssh@1.service");
        let transfer = Some((source.as_path(), moved));
        let destination = account.join(scope(Connection::Public, "alice", "lpanel-ssh@1.service"));
        let on_disk = |path: &Path| temp.path().join(path.strip_prefix("/").unwrap());
        for (path, current, max) in [
            (account.parent().unwrap().parent().unwrap(), "15", "15"),
            (account.parent().unwrap(), "9", "12"),
            (account.as_path(), "6", "8"),
            (destination.as_path(), "3", "64"),
        ] {
            fs::create_dir_all(on_disk(path)).unwrap();
            fs::write(on_disk(path).join("pids.current"), current).unwrap();
            fs::write(on_disk(path).join("pids.max"), max).unwrap();
        }
        assert!(verify_task_capacity(&fs, &account, transfer).is_err());
        fs::write(on_disk(&account).join("pids.current"), "5").unwrap();
        verify_task_capacity(&fs, &account, transfer).unwrap();
        fs::write(
            on_disk(account.parent().unwrap()).join("pids.current"),
            "10",
        )
        .unwrap();
        assert!(verify_task_capacity(&fs, &account, transfer).is_err());
        fs::write(
            on_disk(account.parent().unwrap()).join("pids.current"),
            "12",
        )
        .unwrap();
        fs::write(on_disk(&account).join("pids.current"), "8").unwrap();
        verify_task_capacity(&fs, &destination, None).unwrap();
        fs::write(on_disk(&account).join("pids.current"), "9").unwrap();
        assert!(verify_task_capacity(&fs, &destination, None).is_err());
        fs::remove_file(on_disk(&account).join("pids.max")).unwrap();
        assert!(verify_task_capacity(&fs, &account, transfer).is_err());
    }

    #[test]
    fn adopted_scope_preserves_connection_limits_and_lifecycle() {
        let unit = "lpanel-ssh@1.service";
        let name = scope(Connection::Public, "alice", unit);
        let command = start_scope(
            unit,
            &name,
            "alice",
            &[301, 302],
            Budget::new(3, 2, 192, 50).unwrap(),
        );
        assert!(
            command
                .args
                .windows(3)
                .any(|args| args == ["Slice", "s", "lpanel-acct-alice.slice"])
        );
        for args in [
            ["MemoryMax", "t", "67108864"],
            ["MemoryHigh", "t", "58720256"],
            ["MemorySwapMax", "t", "0"],
            ["CPUQuotaPerSecUSec", "t", "166666"],
            ["TasksMax", "t", "64"],
        ] {
            assert!(command.args.windows(3).any(|passed| passed == args));
        }
        assert!(
            command
                .args
                .windows(4)
                .any(|args| args == ["BindsTo", "as", "1", unit])
        );
        assert!(
            command
                .args
                .ends_with(&["PIDs", "au", "2", "301", "302", "0"].map(Into::into))
        );
    }
}
