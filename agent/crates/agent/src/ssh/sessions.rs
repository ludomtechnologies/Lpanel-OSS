use std::{
    fs,
    io::{self, Read},
    path::Path,
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::fcntl::{Flock, FlockArg};
use tokio::time::Instant;

use crate::{
    command::{Command, CommandRunner},
    fs_root::FsRoot,
    site::agent_owner,
};

const RUNTIME: &str = "/run/lpanel-ssh-sessions";
const SLICE: &str = "/lpanel.slice/lpanel-ssh.slice";
const VERIFICATION_SLICE: &str = "/lpanel.slice/lpanel-sshverify.slice";
const TERMINAL_SLICE: &str = "/lpanel.slice/lpanel-terminal.slice";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MEMORY_MAX: u64 = 192 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Connection {
    Public,
    Verification,
    Terminal,
}

impl Connection {
    fn slice(self) -> &'static str {
        match self {
            Self::Public => SLICE,
            Self::Verification => VERIFICATION_SLICE,
            Self::Terminal => TERMINAL_SLICE,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Public => "lpanel-ssh@",
            Self::Verification => "lpanel-ssh-verify@",
            Self::Terminal => "lpanel-terminal@",
        }
    }
}

pub(super) fn verify_connection(fs: &FsRoot) -> io::Result<Connection> {
    let (connection, unit) = current_unit(fs)?;
    fs.trusted_directory(&Path::new(RUNTIME).join(unit))?;
    verify_budget(fs, connection.slice())?;
    Ok(connection)
}

fn verify_budget(fs: &FsRoot, slice: &str) -> io::Result<()> {
    let slice = Path::new(CGROUP_ROOT).join(slice.trim_start_matches('/'));
    let ram = read(fs, &slice.join("memory.max"), 0o022)?;
    let swap = read(fs, &slice.join("memory.swap.max"), 0o022)?;
    if !ram
        .trim()
        .parse::<u64>()
        .is_ok_and(|limit| limit <= MEMORY_MAX)
        || swap.trim() != "0"
    {
        return Err(io::Error::other("SSH slice memory limits are not enforced"));
    }
    let cpu = read(fs, &slice.join("cpu.max"), 0o022)?;
    let mut limits = cpu.split_whitespace();
    let quota = limits.next().and_then(|value| value.parse::<u64>().ok());
    let period = limits.next().and_then(|value| value.parse::<u64>().ok());
    if !quota
        .zip(period)
        .is_some_and(|(quota, period)| quota > 0 && quota <= period / 2)
        || limits.next().is_some()
    {
        return Err(io::Error::other("SSH slice CPU quota is not enforced"));
    }
    Ok(())
}

pub(super) fn enroll(fs: &FsRoot, user: &str) -> io::Result<()> {
    let (connection, unit) = current_unit(fs)?;
    if connection != Connection::Public {
        return Err(io::Error::other(
            "only public SSH connections enroll an account",
        ));
    }
    enroll_unit(fs, user, &unit)
}

// Hold the shared runtime directory lock while checking and publishing a
// terminal marker. The service runtime directory preserves the slot until all
// of the unit's processes have been stopped, including after API failure.
pub(super) fn enroll_terminal(fs: &FsRoot, user: &str) -> io::Result<bool> {
    let (connection, unit) = current_unit(fs)?;
    if connection != Connection::Terminal {
        return Err(io::Error::other("not a web terminal connection unit"));
    }
    let runtime = fs.trusted_directory(Path::new(RUNTIME))?;
    let _lock = Flock::lock(runtime, FlockArg::LockExclusive).map_err(|(_, error)| error)?;
    if enrolled_units(fs, user, &[Connection::Terminal])?
        .iter()
        .any(|(other, _)| other != &unit)
    {
        return Ok(false);
    }
    enroll_unit(fs, user, &unit)?;
    Ok(true)
}

fn enroll_unit(fs: &FsRoot, user: &str, unit: &str) -> io::Result<()> {
    let directory = Path::new(RUNTIME).join(unit);
    fs.trusted_directory(&directory)?;
    let marker = directory.join("account");
    match read(fs, &marker, 0o077) {
        Ok(owner) if owner == user => Ok(()),
        Ok(_) => Err(io::Error::other("SSH connection identity changed")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs.write_atomic(marker, user.as_bytes(), 0o600, agent_owner())
        }
        Err(error) => Err(error),
    }
}

fn current_unit(fs: &FsRoot) -> io::Result<(Connection, String)> {
    let cgroup = fs::read_to_string(fs.system_path("/proc/self/cgroup"))?;
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"));
    for connection in [
        Connection::Public,
        Connection::Verification,
        Connection::Terminal,
    ] {
        if let Some(unit) = path
            .and_then(|path| path.strip_prefix(connection.slice()))
            .and_then(|path| path.strip_prefix('/'))
            .filter(|unit| named_unit(unit, connection.prefix()))
        {
            return Ok((connection, unit.to_owned()));
        }
    }
    Err(io::Error::other(
        "SSH connection is outside its systemd slice",
    ))
}

fn named_unit(unit: &str, prefix: &str) -> bool {
    unit.len() <= 255
        && unit
            .strip_prefix(prefix)
            .and_then(|name| name.strip_suffix(".service"))
            .is_some_and(|name| !name.is_empty())
        && unit.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':' | b'@' | b'\\')
        })
}

/// The caller holds the exclusive configuration lock throughout revocation.
pub(crate) async fn drain(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    user: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let units = enrolled_units(fs, user, &[Connection::Public, Connection::Terminal])
        .map_err(session_error)?;
    if units.is_empty() {
        return Ok(());
    }
    super::component::run(
        runner,
        Command::new("/usr/bin/systemctl", Duration::from_secs(10))
            .args(["stop", "--"])
            .args(units.iter().map(|(unit, _)| unit)),
        deadline,
        "Stop the account's jailed connections",
    )
    .await?;
    for (unit, connection) in units {
        let events = Path::new(CGROUP_ROOT)
            .join(connection.slice().trim_start_matches('/'))
            .join(unit)
            .join("cgroup.events");
        match read(fs, &events, 0o022) {
            Ok(events) if events.lines().any(|line| line == "populated 0") => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(session_error(error)),
            Ok(_) => {
                return Err(ResponseError::new(
                    ErrorCode::CommandFailed,
                    "The account's jailed connections are still running.",
                ));
            }
        }
    }
    Ok(())
}

fn enrolled_units(
    fs: &FsRoot,
    user: &str,
    connections: &[Connection],
) -> io::Result<Vec<(String, Connection)>> {
    let directory = Path::new(RUNTIME);
    let names = match fs.protected_names(directory) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut units = Vec::new();
    for name in names {
        let Some(unit) = name.to_str() else {
            continue;
        };
        let Some(connection) = connections
            .iter()
            .find(|connection| named_unit(unit, connection.prefix()))
        else {
            continue;
        };
        match read(fs, &directory.join(unit).join("account"), 0o077) {
            Ok(owner) if owner == user => units.push((unit.to_owned(), *connection)),
            Ok(owner) if validate::account_name(&owner).is_ok() => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
            Ok(_) => return Err(io::Error::other("invalid jailed SSH connection owner")),
        }
    }
    Ok(units)
}

fn read(fs: &FsRoot, path: &Path, forbidden_mode: u32) -> io::Result<String> {
    let mut data = String::new();
    fs.open_trusted_file(path, forbidden_mode)?
        .take(1024)
        .read_to_string(&mut data)?;
    Ok(data)
}

fn session_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "could not inspect jailed SSH connections");
    ResponseError::new(
        ErrorCode::Internal,
        "Could not inspect jailed SSH connections.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_requires_the_aggregate_memory_and_cpu_budgets() {
        let unit = include_str!("../../../../../packaging/systemd/panel/lpanel-ssh.slice");
        assert!(unit.lines().any(|line| line == "CPUQuota=50%"));
        assert!(unit.lines().any(|line| line == "MemoryMax=192M"));
        assert!(unit.lines().any(|line| line == "MemorySwapMax=0"));
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let slice = fs
            .system_path(CGROUP_ROOT)
            .join(SLICE.trim_start_matches('/'));
        fs::create_dir_all(&slice).unwrap();
        let ram = slice.join("memory.max");
        let swap = slice.join("memory.swap.max");
        let cpu = slice.join("cpu.max");
        assert!(verify_budget(&fs, SLICE).is_err());
        fs::write(&cpu, "50000 100000\n").unwrap();
        fs::write(&ram, "max\n").unwrap();
        fs::write(&swap, "0\n").unwrap();
        assert!(verify_budget(&fs, SLICE).is_err());
        fs::write(&ram, format!("{MEMORY_MAX}\n")).unwrap();
        fs::write(&swap, "max\n").unwrap();
        assert!(verify_budget(&fs, SLICE).is_err());
        fs::write(&swap, "0\n").unwrap();
        verify_budget(&fs, SLICE).unwrap();

        fs::remove_file(&cpu).unwrap();
        assert!(verify_budget(&fs, SLICE).is_err());
        for limit in [
            "max 100000",
            "50001 100000",
            "0 100000",
            "50000 0",
            "50000",
            "50000 100000 extra",
        ] {
            fs::write(&cpu, limit).unwrap();
            assert!(verify_budget(&fs, SLICE).is_err(), "{limit}");
        }
        fs::write(&cpu, "10000 40000\n").unwrap();
        verify_budget(&fs, SLICE).unwrap();
    }

    #[test]
    fn connection_enrollment_is_bound_to_its_unit_and_account() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs::create_dir_all(fs.system_path("/proc/self")).unwrap();
        let unit = "lpanel-ssh@0-::1:2222-::1:40001.service";
        let cgroup = fs.system_path("/proc/self/cgroup");
        fs::write(&cgroup, format!("0::{SLICE}/../{unit}\n")).unwrap();
        assert!(enroll(&fs, "alice").is_err());
        fs::write(&cgroup, format!("0::{SLICE}/{unit}\n")).unwrap();
        assert!(enroll(&fs, "alice").is_err());
        fs::create_dir_all(fs.system_path(RUNTIME).join(unit)).unwrap();
        enroll(&fs, "alice").unwrap();
        enroll(&fs, "alice").unwrap();
        assert!(enroll(&fs, "bobby").is_err());
        let connections = [Connection::Public, Connection::Terminal];
        assert_eq!(
            enrolled_units(&fs, "alice", &connections).unwrap(),
            [(unit.into(), Connection::Public)]
        );
        assert!(
            enrolled_units(&fs, "bobby", &connections)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn terminal_slot_is_per_account_and_follows_unit_lifetime() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs::create_dir_all(fs.system_path("/proc/self")).unwrap();
        let cgroup = fs.system_path("/proc/self/cgroup");
        let unit_a = "lpanel-terminal@0-1.service";
        let unit_b = "lpanel-terminal@1-1.service";
        for unit in [unit_a, unit_b] {
            fs::create_dir_all(fs.system_path(RUNTIME).join(unit)).unwrap();
        }
        fs::write(&cgroup, format!("0::{TERMINAL_SLICE}/{unit_a}\n")).unwrap();
        assert!(enroll_terminal(&fs, "alice").unwrap());
        assert!(enroll(&fs, "alice").is_err());
        fs::write(&cgroup, format!("0::{TERMINAL_SLICE}/{unit_b}\n")).unwrap();
        assert!(!enroll_terminal(&fs, "alice").unwrap());
        assert!(enroll_terminal(&fs, "bobby").unwrap());
        let connections = [Connection::Public, Connection::Terminal];
        assert_eq!(
            enrolled_units(&fs, "alice", &connections).unwrap(),
            [(unit_a.into(), Connection::Terminal)]
        );
        fs::remove_dir_all(fs.system_path(RUNTIME).join(unit_a)).unwrap();
        fs::remove_dir_all(fs.system_path(RUNTIME).join(unit_b)).unwrap();
        fs::create_dir_all(fs.system_path(RUNTIME).join(unit_b)).unwrap();
        assert!(enroll_terminal(&fs, "alice").unwrap());
    }
}
