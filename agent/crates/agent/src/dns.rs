use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs::File,
    future::Future,
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::dns::{self, Zone},
};
use nix::unistd::{Group, User};
use rustix::{fs::fgetxattr_query, io::Errno};
use serde_json::{Map, Value, json};
use tokio::{task::spawn_blocking, time::Instant};

use crate::{
    account::config_error,
    command::{Command, CommandRunner},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn, run_before_deadline},
    fs_root::{FsRoot, Owner},
    operations::Operations,
    site::{agent_owner, check_dispatch_deadline},
};

pub(crate) mod replica;
mod signing;

pub(crate) const DIRECTORY: &str = "/etc/powerdns/lpanel";
pub(crate) const REGISTRY: &str = "/etc/powerdns/lpanel/named.conf";
pub(crate) const ZONES: &str = "/etc/powerdns/lpanel/zones";
pub(crate) const DIRECTORY_MODE: u32 = 0o750;
pub(crate) const FILE_MODE: u32 = 0o640;
pub(crate) const CONTROL: &str = "/usr/bin/pdns_control";
const UTIL: &str = "/usr/bin/pdnsutil";
const CLI_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_ZONE_BYTES: u64 = 450_000;

pub(crate) fn is_pong(stdout: &[u8]) -> bool {
    String::from_utf8_lossy(stdout)
        .trim()
        .eq_ignore_ascii_case("pong")
}

pub(crate) fn validate(params: &Map<String, Value>) -> Result<Value, ResponseError> {
    dns::params(params)?;
    Ok(json!({}))
}

pub(crate) async fn apply<F: Future<Output = Result<(), ResponseError>>>(
    ops: &Operations,
    params: Map<String, Value>,
    deadline: Instant,
    authorize: impl FnOnce(String) -> F,
) -> Result<Value, ResponseError> {
    apply_with_group(ops, params, deadline, powerdns_group, authorize).await
}

pub(crate) fn powerdns_identity() -> io::Result<Option<u32>> {
    let group = Group::from_name("pdns")?;
    let gid = group.as_ref().map(|entry| entry.gid.as_raw());
    if group.is_some_and(|entry| {
        !(1..1000).contains(&entry.gid.as_raw()) || entry.mem.iter().any(|name| name != "pdns")
    }) || User::from_name("pdns")?.is_some_and(|user| {
        !(1..1000).contains(&user.uid.as_raw()) || Some(user.gid.as_raw()) != gid
    }) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "PowerDNS needs a dedicated system user and group",
        ));
    }
    Ok(gid)
}

pub(crate) fn powerdns_group() -> io::Result<u32> {
    powerdns_identity()?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing PowerDNS service group"))
}

async fn apply_with_group<F: Future<Output = Result<(), ResponseError>>>(
    ops: &Operations,
    mut params: Map<String, Value>,
    deadline: Instant,
    service_group: fn() -> io::Result<u32>,
    authorize: impl FnOnce(String) -> F,
) -> Result<Value, ResponseError> {
    let generation = dns::take_ownership_generation(&mut params)?;
    let signing_request = dns::take_dnssec(&mut params)?;
    let (domain, zone, dispatch_deadline) = dns::params(&params)?;
    if dispatch_deadline.is_none() {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "missing DNS dispatch deadline",
        ));
    }
    if zone.is_some()
        && [
            "LPANEL_ADMIN_DOMAIN",
            "LPANEL_PANEL_DOMAIN",
            "LPANEL_MAIL_HOST",
            "LPANEL_LANDING_DOMAIN",
            "LPANEL_ACCOUNT_PORTAL_DOMAIN",
        ]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .filter_map(|name| lpanel_proto::validate::normalize_domain(&name).ok())
        .any(|name| overlaps(&name, &domain))
    {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            "DNS zone overlaps a panel domain",
        ));
    }

    let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    if crate::php_versions::dns_package::enabled(&ops.fs).map_err(|source| {
        config_error(ConfigError::File {
            action: "read DNS settings",
            path: "/etc/lpanel/lpanel.conf".into(),
            source,
        })
    })? == Some(false)
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Authoritative DNS is disabled.",
        ));
    }
    check_dispatch_deadline(dispatch_deadline)?;
    let ping = Command::new(CONTROL, CLI_TIMEOUT).args(["rping"]);
    let output = run_before_deadline(ops.runner.as_ref(), &ping, "PowerDNS preflight", deadline)
        .await
        .map_err(config_error)?;
    if !is_pong(&output.stdout) {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "PowerDNS control socket did not respond",
        ));
    }
    check_dispatch_deadline(dispatch_deadline)?;
    authorize(generation).await?;
    check_dispatch_deadline(dispatch_deadline)?;

    let signing = signing::prepare(
        &ops.fs,
        ops.runner.as_ref(),
        &domain,
        signing_request,
        zone.is_none(),
        deadline,
    )
    .await
    .map_err(config_error)?;
    let fs = ops.fs.clone();
    let target = domain.clone();
    let receipt = signing.receipt(&domain).map_err(config_error)?;
    let txn = spawn_blocking(move || {
        service_group()
            .and_then(|gid| prepare(&fs, &target, zone, gid, Some(&signing)))
            .map_err(|error| zone_error(&target, error))
    })
    .await
    .map_err(|err| config_error(err.into()))?
    .map_err(config_error)?;
    check_dispatch_deadline(dispatch_deadline)?;

    let ops = ops.clone();
    // The detached worker retains the lock through verified rollback.
    tokio::spawn(async move {
        if let Some(txn) = txn {
            txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
        } else {
            run_before_deadline(
                ops.runner.as_ref(),
                &whole_set_check(CLI_TIMEOUT),
                "PowerDNS zone set validation",
                deadline,
            )
            .await
            .map_err(config_error)?;
            reload(
                &ops.fs,
                ops.runner.as_ref(),
                &domain,
                ReloadMode::Plain,
                deadline,
            )
            .await
            .map_err(config_error)?;
        }
        let serial = expected_serial(&ops.fs, &domain).map_err(config_error)?;
        Ok(match receipt {
            Some(receipt) => json!({"serial": serial, "dnssec": receipt}),
            None => json!({"serial": serial}),
        })
    })
    .await
    .map_err(|err| config_error(err.into()))?
}

fn overlaps(a: &str, b: &str) -> bool {
    a == b
        || a.strip_suffix(b)
            .is_some_and(|prefix| prefix.ends_with('.'))
        || b.strip_suffix(a)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn zone_path(domain: &str) -> PathBuf {
    Path::new(ZONES).join(domain)
}

pub(crate) fn check_access(file: &File, gid: u32, mode: u32) -> io::Result<()> {
    let metadata = file.metadata()?;
    let insecure = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DNS storage requires root:pdns, directories 0750, files 0640, and no extended ACLs",
        )
    };
    if metadata.gid() != gid || metadata.mode() & 0o7777 != mode {
        return Err(insecure());
    }
    let default_acl = metadata.is_dir().then_some("system.posix_acl_default");
    for acl in std::iter::once("system.posix_acl_access").chain(default_acl) {
        match fgetxattr_query(file, acl) {
            Err(Errno::NODATA | Errno::NOTSUP) => {}
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(insecure()),
        }
    }
    Ok(())
}

pub(crate) fn private_file(fs: &FsRoot, path: &Path, gid: u32) -> io::Result<File> {
    let file = fs.open_trusted_file(path, 0o022)?;
    check_access(&file, gid, FILE_MODE)?;
    Ok(file)
}

fn prepare(
    fs: &FsRoot,
    domain: &str,
    zone: Option<Zone>,
    gid: u32,
    signing: Option<&signing::Change>,
) -> io::Result<Option<ConfigTxn>> {
    // These are created by the operator before enabling authoritative DNS.
    for path in [DIRECTORY, ZONES] {
        check_access(&fs.trusted_directory(Path::new(path))?, gid, DIRECTORY_MODE)?;
    }
    private_file(fs, Path::new(REGISTRY), gid)?;
    let path = zone_path(domain);
    let old = match private_file(fs, &path, gid) {
        Ok(file) => {
            let mut contents = String::new();
            file.take(MAX_ZONE_BYTES + 1)
                .read_to_string(&mut contents)?;
            if contents.len() as u64 > MAX_ZONE_BYTES {
                return Err(io::Error::other("managed DNS zone exceeds file limit"));
            }
            let (header, body) = contents
                .split_once('\n')
                .ok_or_else(|| io::Error::other("missing managed DNS zone header"))?;
            Some((serial_from_header(header)?, body.to_owned()))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let mut txn = ConfigTxn::new(fs.clone());
    let key_change = signing.is_some_and(|change| change.changed);
    let owner = Owner {
        gid,
        ..agent_owner()
    };
    match zone {
        Some(zone) => {
            let body = render(&zone, old.as_ref().map_or(1, |(serial, _)| *serial));
            let changed = key_change || old.as_ref().is_none_or(|(_, previous)| previous != &body);
            if !changed && !signing.is_some_and(signing::Change::managed) {
                return Ok(None);
            }
            let serial = old
                .as_ref()
                .map_or(1, |(serial, _)| serial.wrapping_add(u32::from(changed)));
            txn.stage(
                &path,
                format!("; serial {serial}\n{}", render(&zone, serial)),
                FILE_MODE,
                owner,
            )?;
            if old.is_none() {
                let mut names = registry_names(fs, gid)?;
                names.insert(domain.to_owned());
                txn.stage(REGISTRY, registry(&names), FILE_MODE, owner)?;
            }
        }
        None if old.is_some() => {
            let mut names = registry_names(fs, gid)?;
            names.remove(domain);
            txn.stage(REGISTRY, registry(&names), FILE_MODE, owner)?;
            txn.stage_removal(&path)?;
        }
        None if !key_change => return Ok(None),
        None => {}
    }
    if let Some(signing) = signing {
        signing.stage(&mut txn, domain)?;
    }
    txn.test(whole_set_check(CLI_TIMEOUT));
    // Replay verifies the affected zone against the restored files.
    txn.reload(if let Some(signing) = signing {
        signing.reload(fs, domain)?
    } else {
        Command::new(CONTROL, CLI_TIMEOUT).args(["rediscover", domain])
    });
    Ok(Some(txn))
}

pub(crate) fn registry_names(fs: &FsRoot, gid: u32) -> io::Result<BTreeSet<String>> {
    fs.protected_names(Path::new(ZONES))?
        .iter()
        .filter_map(|name| dns::zone_domain(name.to_str()?).ok())
        .map(|domain| {
            private_file(fs, &zone_path(&domain), gid)?;
            Ok(domain)
        })
        .collect()
}

fn serial_from_header(header: &str) -> io::Result<u32> {
    header
        .strip_prefix("; serial ")
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| io::Error::other("invalid managed DNS serial"))
}

fn render(zone: &Zone, serial: u32) -> String {
    let primary = &zone.nameservers[0];
    let contact = if zone.domain.len() <= 242 {
        zone.domain.as_str()
    } else {
        "invalid"
    };
    let mut result = format!(
        "{domain}. 300 IN SOA {primary} hostmaster.{contact}. {serial} 3600 600 1209600 300\n",
        domain = zone.domain,
    );
    for name in &zone.nameservers {
        let _ = writeln!(result, "{}. 300 IN NS {name}", zone.domain);
    }
    for record in &zone.records {
        let _ = writeln!(result, "{record}");
    }
    result
}

pub(crate) fn registry(names: &BTreeSet<String>) -> String {
    let mut output = String::from("// Managed by Lpanel\n");
    for domain in names {
        let _ = writeln!(
            output,
            "zone \"{domain}\" {{ type native; file \"{ZONES}/{domain}\"; }};"
        );
    }
    output
}

pub(crate) fn whole_set_check(timeout: Duration) -> Command {
    Command::new(UTIL, timeout).args(["check-all-zones", "exit-on-error"])
}

pub(crate) fn is_validator(command: &Command) -> bool {
    command.program == UTIL
        && (command.args == ["check-all-zones", "exit-on-error"]
            || command_domain(command, UTIL, "check-zone").is_some())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReloadMode {
    Plain,
    Signing { previous_export: bool, export: bool },
    Replica,
    ReplicaOffline,
}

pub(crate) fn reload_domain(command: &Command) -> Option<(String, ReloadMode)> {
    if command.program == CONTROL {
        let export_enabled = |arg: &std::ffi::OsStr| match arg.to_str()? {
            "export-on" => Some(true),
            "export-off" => Some(false),
            _ => None,
        };
        let (domain, mode) = match command.args.as_slice() {
            [op, domain] if op == "rediscover" => (domain, ReloadMode::Plain),
            [op, domain, marker] if op == "rediscover" && marker == "replica" => {
                (domain, ReloadMode::Replica)
            }
            [op, domain, marker] if op == "rediscover" && marker == "replica-offline" => {
                (domain, ReloadMode::ReplicaOffline)
            }
            [op, domain, marker] if op == "rediscover" && marker == "dnssec" => {
                // Older journals did not capture transfer permission. Revoke it.
                (
                    domain,
                    ReloadMode::Signing {
                        previous_export: false,
                        export: false,
                    },
                )
            }
            [op, domain, marker, previous, desired] if op == "rediscover" && marker == "dnssec" => {
                (
                    domain,
                    ReloadMode::Signing {
                        previous_export: export_enabled(previous)?,
                        export: export_enabled(desired)?,
                    },
                )
            }
            _ => return None,
        };
        return dns::zone_domain(domain.to_str()?)
            .ok()
            .map(|name| (name, mode));
    }
    None
}

fn command_domain(command: &Command, program: &str, action: &str) -> Option<String> {
    let [op, domain] = command.args.as_slice() else {
        return None;
    };
    if command.program != program || op != action {
        return None;
    }
    dns::zone_domain(domain.to_str()?).ok()
}

fn zone_error(domain: &str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action: "manage DNS zone",
        path: zone_path(domain),
        source,
    }
}

pub(crate) fn expected_serial(fs: &FsRoot, domain: &str) -> Result<Option<u32>, ConfigError> {
    read_serial(fs, domain).map_err(|error| zone_error(domain, error))
}

fn read_serial(fs: &FsRoot, domain: &str) -> io::Result<Option<u32>> {
    let file = match fs.open_trusted_file(&zone_path(domain), 0o022) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut header = String::new();
    BufReader::new(file.take(64)).read_line(&mut header)?;
    serial_from_header(header.trim_end()).map(Some)
}

pub(crate) async fn reload(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    domain: &str,
    mode: ReloadMode,
    deadline: Instant,
) -> Result<(), ConfigError> {
    reload_zone(fs, runner, domain, mode, false, deadline).await
}

pub(crate) async fn recover_reload(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    domain: &str,
    mode: ReloadMode,
    deadline: Instant,
) -> Result<(), ConfigError> {
    reload_zone(fs, runner, domain, mode, true, deadline).await
}

async fn reload_zone(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    domain: &str,
    mode: ReloadMode,
    recovering: bool,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let serial = expected_serial(fs, domain)?;
    // The daemon only has read access. Replay the restored key snapshot as
    // root first so SQLite can clear an interrupted writer's hot journal.
    let mut state = if let ReloadMode::Signing {
        previous_export, ..
    } = mode
        && recovering
    {
        signing::sync(fs, domain, previous_export, deadline).await?
    } else {
        None
    };
    let replica_keys = if matches!(mode, ReloadMode::Replica | ReloadMode::ReplicaOffline) {
        let keys = replica::sync_presigned(fs, domain, deadline).await?;
        if !recovering {
            run_before_deadline(
                runner,
                &whole_set_check(CLI_TIMEOUT),
                "config test",
                deadline,
            )
            .await?;
        }
        if mode == ReloadMode::ReplicaOffline {
            return Ok(());
        }
        Some(keys)
    } else {
        None
    };
    let command = |args: &[&str]| Command::new(CONTROL, CLI_TIMEOUT).args(args.iter().copied());
    let rediscover = command(&["rediscover"]);
    let run_rediscover =
        || run_before_deadline(runner, &rediscover, "PowerDNS rediscover", deadline);
    let output = match run_rediscover().await {
        Err(error) if mode == ReloadMode::Replica && recovering => {
            // Persistent files and metadata are restored. If the daemon has
            // stopped, it will load them on its next start. Never start a replica
            // listener as a side effect of rollback.
            let activity = Command::new("/usr/bin/systemctl", CLI_TIMEOUT).args([
                "show",
                "--property=ActiveState",
                "--value",
                "--",
                "pdns.service",
            ]);
            let result =
                run_before_deadline(runner, &activity, "PowerDNS service state", deadline).await?;
            return match String::from_utf8_lossy(&result.stdout).trim() {
                "inactive" | "failed" | "activating" => Ok(()),
                _ => Err(error),
            };
        }
        Err(_) if matches!(mode, ReloadMode::Signing { .. }) && recovering => {
            // DNS apply requires a live daemon at preflight. A failed start
            // during the outage can only be retried once the database is readable.
            let start = Command::new("/usr/bin/systemctl", CLI_TIMEOUT).args([
                "start",
                "--",
                "pdns.service",
            ]);
            run_before_deadline(runner, &start, "PowerDNS recovery start", deadline).await?;
            run_rediscover().await?
        }
        output => output?,
    };
    // PowerDNS can return a rejection in stdout with a successful exit status.
    if !String::from_utf8_lossy(&output.stdout)
        .trim()
        .starts_with("Ok Done parsing domains, 0 rejected,")
    {
        return Err(zone_error(
            domain,
            io::Error::other("PowerDNS rejected the zone registry"),
        ));
    }
    let fqdn = format!("{domain}.");
    if serial.is_some() {
        let reload = run_before_deadline(
            runner,
            &command(&["bind-reload-now", &fqdn]),
            "PowerDNS zone reload",
            deadline,
        )
        .await?;
        if !String::from_utf8_lossy(&reload.stdout)
            .split_once(':')
            .is_some_and(|(name, status)| {
                name == fqdn && status.trim_start().starts_with("parsed into memory at ")
            })
        {
            return Err(zone_error(
                domain,
                io::Error::other("PowerDNS rejected the zone reload"),
            ));
        }
    }
    // Rediscover is recorded before touching metadata so ConfigTxn can replay
    // the previous keys and transfer permission on failure.
    if let ReloadMode::Signing { export, .. } = mode
        && !recovering
    {
        state = signing::sync(fs, domain, export, deadline).await?;
    }
    let suffix = format!("{fqdn}$");
    let purge = run_before_deadline(
        runner,
        &command(&["purge", &suffix]),
        "PowerDNS cache purge",
        deadline,
    )
    .await?;
    if String::from_utf8_lossy(&purge.stdout)
        .trim()
        .parse::<u64>()
        .is_err()
    {
        return Err(zone_error(
            domain,
            io::Error::other("PowerDNS did not acknowledge the cache purge"),
        ));
    }
    verify_soa(runner, domain, serial, deadline).await?;
    if matches!(mode, ReloadMode::Signing { .. })
        && let Some(serial) = serial
    {
        signing::verify(runner, domain, state.as_ref(), serial, deadline).await?;
    }
    if let (Some(snapshot), Some(serial)) = (replica_keys, serial) {
        replica::verify_nameservers(fs, runner, domain, deadline).await?;
        signing::verify_public(
            runner,
            domain,
            snapshot.keys,
            serial,
            recovering,
            snapshot.signature_expires_at,
            deadline,
        )
        .await?;
    }
    Ok(())
}

async fn verify_soa(
    runner: &dyn CommandRunner,
    domain: &str,
    serial: Option<u32>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let fqdn = format!("{domain}.");
    let query = Command::new("/usr/bin/dig", CLI_TIMEOUT).args([
        "-r",
        "@127.0.0.1",
        &fqdn,
        "SOA",
        "+tcp",
        "+norecurse",
        "+tries=1",
        "+time=2",
        "+noall",
        "+comments",
        "+answer",
    ]);
    let answer =
        run_before_deadline(runner, &query, "PowerDNS authoritative SOA query", deadline).await?;
    if !verified(&String::from_utf8_lossy(&answer.stdout), &fqdn, serial) {
        return Err(zone_error(
            domain,
            io::Error::other("PowerDNS authoritative SOA does not match the zone file"),
        ));
    }
    Ok(())
}

fn response_status(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        line.split_once("status: ")
            .and_then(|(_, right)| right.split(',').next())
    })
}

fn authoritative_noerror(output: &str) -> bool {
    response_status(output) == Some("NOERROR")
        && output.lines().any(|line| {
            line.strip_prefix(";; flags: ")
                .and_then(|flags| flags.split(';').next())
                .is_some_and(|flags| flags.split_ascii_whitespace().any(|flag| flag == "aa"))
        })
}

fn verified(output: &str, fqdn: &str, serial: Option<u32>) -> bool {
    let soa = output.lines().find_map(|line| {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        match fields.as_slice() {
            [name, _, "IN", "SOA", _, _, serial, ..] if name.eq_ignore_ascii_case(fqdn) => {
                serial.parse::<u32>().ok()
            }
            _ => None,
        }
    });
    match serial {
        Some(expected) => authoritative_noerror(output) && soa == Some(expected),
        None => {
            matches!(
                response_status(output),
                Some("REFUSED" | "NXDOMAIN" | "NOERROR")
            ) && soa.is_none()
        }
    }
}

#[cfg(test)]
mod tests {
    use nix::unistd::{Gid, chown};
    use std::{
        fs,
        os::unix::{fs::PermissionsExt, process::ExitStatusExt},
        process::{ExitStatus, Output},
        sync::Arc,
    };
    use tempfile::TempDir;

    use crate::command::test_support::FakeRunner;

    use super::*;

    pub(super) const DOMAIN: &str = "customer.example";
    pub(super) const REDISCOVERED: &str = "Ok Done parsing domains, 0 rejected, 0 new, 0 removed\n";
    pub(super) const LOADED: &str =
        "customer.example.: \tparsed into memory at 2026-12-03 15:00:00\n";

    pub(super) fn params(value: Value) -> Map<String, Value> {
        json!({
            "domain": DOMAIN,
            "nameservers": if value.is_null() { vec![] } else { vec!["ns1.dns.example.net"] },
            "records": value,
        })
        .as_object()
        .unwrap()
        .clone()
    }

    pub(super) fn records(ip: &str) -> Value {
        json!([{"name": "@", "type": "A", "ttl": 300, "value": ip}])
    }

    pub(super) fn result(stdout: &str, code: i32) -> io::Result<Output> {
        Ok(Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: vec![],
        })
    }

    pub(super) fn soa(serial: u32) -> io::Result<Output> {
        result(
            &format!(
                ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 347\n\
             ;; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\
             {DOMAIN}. 300 IN SOA ns1.dns.example.net. hostmaster.{DOMAIN}. {serial} 3600 600 1209600 300\n"
            ),
            0,
        )
    }

    pub(super) fn fixture(
        outputs: impl IntoIterator<Item = io::Result<Output>>,
    ) -> (TempDir, Operations, Arc<FakeRunner>) {
        let root = TempDir::new().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs::create_dir_all(fs.system_path(ZONES)).unwrap();
        fs::write(fs.system_path(REGISTRY), "// Managed by Lpanel\n").unwrap();
        for (path, mode) in [
            (DIRECTORY, DIRECTORY_MODE),
            (ZONES, DIRECTORY_MODE),
            (REGISTRY, FILE_MODE),
        ] {
            let path = fs.system_path(path);
            if agent_owner().gid != service_gid() {
                chown(&path, None, Some(Gid::from_raw(service_gid()))).unwrap();
            }
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
        let runner = Arc::new(FakeRunner::new(outputs));
        let ops = Operations::new(fs, runner.clone(), Default::default());
        (root, ops, runner)
    }

    pub(super) fn service_gid() -> u32 {
        let owner = agent_owner();
        if owner.uid == 0 { 987 } else { owner.gid }
    }

    pub(super) async fn apply_zone(
        ops: &Operations,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let mut request = params.clone();
        request.insert("ownership_generation".to_owned(), json!("a".repeat(64)));
        request
            .entry("dispatch_deadline_ns")
            .or_insert(json!(u64::MAX));
        apply_with_group(
            ops,
            request,
            deadline,
            || Ok(service_gid()),
            |_| async { Ok(()) },
        )
        .await
    }

    #[tokio::test]
    async fn refuses_public_or_wrong_group_dns_storage_before_writing() {
        for (path, mode) in [(DIRECTORY, 0o755), (ZONES, 0o755), (REGISTRY, 0o644)] {
            let (_root, ops, runner) = fixture([result("PONG", 0)]);
            fs::set_permissions(ops.fs.system_path(path), fs::Permissions::from_mode(mode))
                .unwrap();
            assert!(
                apply_zone(
                    &ops,
                    &params(records("192.0.2.10")),
                    Instant::now() + Duration::from_secs(10),
                )
                .await
                .is_err()
            );
            assert_eq!(runner.calls().len(), 1);
            assert!(ops.fs.protected_names(Path::new(ZONES)).unwrap().is_empty());
            assert!(ops.fs.journals().unwrap().is_empty());
        }
        let (_root, ops, _) = fixture([]);
        let (_, zone, _) = dns::params(&params(records("192.0.2.10"))).unwrap();
        let error = prepare(&ops.fs, DOMAIN, zone, service_gid() ^ 1, None)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        let owner = Owner {
            gid: service_gid(),
            ..agent_owner()
        };
        ops.fs
            .write_atomic(zone_path(DOMAIN), b"; serial 1\n", 0o644, owner)
            .unwrap();
        let error = prepare(&ops.fs, DOMAIN, None, service_gid(), None)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn refuses_extended_acls_on_otherwise_private_directories() {
        use rustix::fs::{XattrFlags, fsetxattr};

        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 5, agent_owner().uid ^ 1),
            (4, 5, u32::MAX),
            (16, 5, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend(tag.to_le_bytes());
            acl.extend(permissions.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        for attribute in ["system.posix_acl_access", "system.posix_acl_default"] {
            let (_root, ops, _) = fixture([]);
            let directory = ops.fs.trusted_directory(Path::new(DIRECTORY)).unwrap();
            fsetxattr(&directory, attribute, &acl, XattrFlags::empty()).unwrap();
            assert_eq!(
                directory.metadata().unwrap().mode() & 0o7777,
                DIRECTORY_MODE
            );
            let error = check_access(&directory, service_gid(), DIRECTORY_MODE).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[tokio::test]
    async fn expired_dns_dispatch_cannot_apply() {
        let (_root, ops, runner) = fixture([]);
        let mut request = params(records("192.0.2.10"));
        request.insert("dispatch_deadline_ns".to_owned(), json!(1));
        let error = apply_zone(&ops, &request, Instant::now() + Duration::from_secs(10))
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Validation));
        assert!(error.message.contains("dispatch deadline has passed"));
        assert!(runner.calls().is_empty());
        assert!(ops.fs.protected_names(Path::new(ZONES)).unwrap().is_empty());
    }

    #[tokio::test]
    async fn denied_ownership_generation_leaves_config_untouched() {
        let (_root, ops, runner) = fixture([result("PONG", 0)]);
        let generation = "a".repeat(64);
        let mut request = params(records("192.0.2.10"));
        request.insert("ownership_generation".to_owned(), json!(generation));
        request.insert("dispatch_deadline_ns".to_owned(), json!(u64::MAX));
        let error = apply_with_group(
            &ops,
            request,
            Instant::now() + Duration::from_secs(10),
            || Ok(service_gid()),
            |received| async move {
                assert_eq!(received, "a".repeat(64));
                Err(ResponseError::new(ErrorCode::Conflict, "ownership changed"))
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert_eq!(runner.calls().len(), 1);
        assert_eq!(
            fs::read_to_string(ops.fs.system_path(REGISTRY)).unwrap(),
            registry(&BTreeSet::new())
        );
        assert!(ops.fs.protected_names(Path::new(ZONES)).unwrap().is_empty());
        assert!(ops.fs.journals().unwrap().is_empty());
    }

    #[test]
    fn renders_native_zone_and_registry() {
        let (_, zone, _) = dns::params(&params(records("192.0.2.10"))).unwrap();
        insta::assert_snapshot!(render(&zone.unwrap(), 42), @"
        customer.example. 300 IN SOA ns1.dns.example.net. hostmaster.customer.example. 42 3600 600 1209600 300
        customer.example. 300 IN NS ns1.dns.example.net.
        customer.example. 300 IN A 192.0.2.10
        ");
        insta::assert_snapshot!(registry(&BTreeSet::from([DOMAIN.to_owned()])), @r#"
        // Managed by Lpanel
        zone "customer.example" { type native; file "/etc/powerdns/lpanel/zones/customer.example"; };
        "#);
    }

    #[tokio::test]
    async fn publishes_updates_and_withdraws_using_powerdns_cli() {
        let (_root, ops, runner) = fixture([
            result("PONG", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(1),
            result("PONG", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(2),
            result("PONG", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(2),
            result("PONG", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result("0", 0),
            result(";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1", 0),
        ]);
        let deadline = || Instant::now() + Duration::from_secs(10);
        let result = apply_zone(&ops, &params(records("192.0.2.10")), deadline())
            .await
            .unwrap();
        assert_eq!(result, json!({"serial": 1}));
        for path in [PathBuf::from(REGISTRY), zone_path(DOMAIN)] {
            let file = private_file(&ops.fs, &path, service_gid()).unwrap();
            let metadata = file.metadata().unwrap();
            assert_eq!(metadata.uid(), agent_owner().uid);
            assert_eq!(metadata.mode() & 0o7777, 0o640);
        }
        let result = apply_zone(&ops, &params(records("192.0.2.11")), deadline())
            .await
            .unwrap();
        assert_eq!(result, json!({"serial": 2}));
        let result = apply_zone(&ops, &params(records("192.0.2.11")), deadline())
            .await
            .unwrap();
        assert_eq!(result, json!({"serial": 2}));
        assert!(
            fs::read_to_string(ops.fs.system_path(REGISTRY))
                .unwrap()
                .contains(DOMAIN)
        );
        assert_eq!(
            apply_zone(&ops, &params(Value::Null), deadline())
                .await
                .unwrap(),
            json!({"serial": null})
        );
        assert!(expected_serial(&ops.fs, DOMAIN).unwrap().is_none());
        assert!(
            !fs::read_to_string(ops.fs.system_path(REGISTRY))
                .unwrap()
                .contains(DOMAIN)
        );
        let calls = runner.calls();
        assert_eq!(calls[0].args, ["rping"]);
        assert_eq!(calls[1].args, ["check-all-zones", "exit-on-error"]);
        assert_eq!(calls[2].args, ["rediscover"]);
        assert_eq!(calls[3].args, ["bind-reload-now", "customer.example."]);
        assert_eq!(calls[4].args, ["purge", "customer.example.$"]);
        assert_eq!(calls[19].args, ["check-all-zones", "exit-on-error"]);
        assert!(ops.fs.journals().unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_candidate_zone_set_restores_child_and_releases_config_guard() {
        let (_root, ops, runner) = fixture([
            result("PONG", 0),
            result("missing delegation for existing child", 1),
        ]);
        let child = format!("child.{DOMAIN}");
        let owner = Owner {
            gid: service_gid(),
            ..agent_owner()
        };
        let old_registry = registry(&BTreeSet::from([child.clone()]));
        ops.fs
            .write_atomic(REGISTRY, old_registry.as_bytes(), FILE_MODE, owner)
            .unwrap();
        let old_child = b"; serial 17\n";
        ops.fs
            .write_atomic(zone_path(&child), old_child, FILE_MODE, owner)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(
            apply_zone(&ops, &params(records("192.0.2.10")), deadline)
                .await
                .is_err()
        );
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].args, ["check-all-zones", "exit-on-error"]);
        assert_eq!(
            fs::read_to_string(ops.fs.system_path(REGISTRY)).unwrap(),
            old_registry
        );
        let mut child_contents = Vec::new();
        private_file(&ops.fs, &zone_path(&child), service_gid())
            .unwrap()
            .read_to_end(&mut child_contents)
            .unwrap();
        assert_eq!(child_contents, old_child);
        assert!(expected_serial(&ops.fs, DOMAIN).unwrap().is_none());
        assert!(ops.fs.journals().unwrap().is_empty());
        let _guard = ConfigGuard::acquire(&ops.fs, runner.as_ref(), deadline, &ops.recovery)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn failed_validation_and_failed_wire_probe_restore_previous_zone() {
        let (_root, ops, runner) = fixture([
            result("PONG", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(1),
            result("PONG", 0),
            result("", 1),
            result("PONG", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(1),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(1),
        ]);
        let deadline = || Instant::now() + Duration::from_secs(10);
        apply_zone(&ops, &params(records("192.0.2.10")), deadline())
            .await
            .unwrap();
        let initial = fs::read_to_string(
            ops.fs
                .system_path("/etc/powerdns/lpanel/zones/customer.example"),
        )
        .unwrap();
        for address in ["192.0.2.11", "192.0.2.12"] {
            assert!(
                apply_zone(&ops, &params(records(address)), deadline())
                    .await
                    .is_err()
            );
            private_file(&ops.fs, &zone_path(DOMAIN), service_gid()).unwrap();
            assert_eq!(
                fs::read_to_string(
                    ops.fs
                        .system_path("/etc/powerdns/lpanel/zones/customer.example")
                )
                .unwrap(),
                initial
            );
            assert!(ops.fs.journals().unwrap().is_empty());
        }
        assert_eq!(runner.calls()[14].args, ["rediscover"]);
    }

    #[tokio::test]
    async fn rejected_registry_with_successful_cli_exit_rolls_back_withdrawal() {
        let (_root, ops, runner) = fixture([
            result("PONG", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(1),
            result("PONG", 0),
            result("checked remaining zones", 0),
            result("Error parsing bind configuration", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(1),
        ]);
        let deadline = || Instant::now() + Duration::from_secs(10);
        apply_zone(&ops, &params(records("192.0.2.10")), deadline())
            .await
            .unwrap();
        assert!(
            apply_zone(&ops, &params(Value::Null), deadline())
                .await
                .is_err()
        );
        assert_eq!(expected_serial(&ops.fs, DOMAIN).unwrap(), Some(1));
        assert!(
            fs::read_to_string(ops.fs.system_path(REGISTRY))
                .unwrap()
                .contains(DOMAIN)
        );
        assert_eq!(runner.calls()[7].args, ["check-all-zones", "exit-on-error"]);
        assert_eq!(runner.calls()[9].args, ["rediscover"]);
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}
