use std::{collections::BTreeSet, net::IpAddr, os::unix::fs::MetadataExt as _};

use nix::{
    sys::stat::{Mode, fchmod},
    unistd::{Gid, fchown},
};
use ring::digest::{SHA256, digest};
use rustix::{fs::fremovexattr, io::Errno};

use super::*;
use crate::{
    dns::{self, CONTROL, DIRECTORY, DIRECTORY_MODE, FILE_MODE, REGISTRY, ZONES},
    firewall,
    fs_root::Owner,
};

pub(crate) mod listen;

pub(crate) const JOURNAL: &str = "/var/lib/lpanel-agent/transactions/dns-package.json";
const RECOVERY: &str = "PowerDNS package transaction";
const UNIT: &str = "pdns.service";
const PACKAGE_UNIT: &str = "lpanel-install-dns.service";
const PACKAGES: &[&str] = &["pdns-server", "pdns-backend-bind", "bind9-dnsutils"];
const SETTINGS: &str = "/etc/lpanel/lpanel.conf";
const CONFIG: &str = "/etc/powerdns/pdns.conf";
const DROPIN_DIR: &str = "/etc/systemd/system/pdns.service.d";
const DROPIN: &str = "/etc/systemd/system/pdns.service.d/50-lpanel-dns.conf";
const LIMIT: u64 = 256 * 1024;
const ENABLED: &str = "LPANEL_DNS_ENABLED";
const SERVING: &str = "LPANEL_DNS_SERVING";
const SERVERS: &str = "LPANEL_DNS_NAMESERVERS";
const LISTEN: &str = "LPANEL_DNS_LISTEN";
const BOUND_ADDRESS: &str = "LPANEL_DNS_BOUND_ADDRESS";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Install {
    plan: Option<DistributionInstall>,
    was_active: bool,
    config_hash: String,
    #[serde(default)]
    previous_powerdns: Option<ConfigFile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    text: String,
    owner: Owner,
    mode: u32,
}

impl ConfigFile {
    fn read(fs: &FsRoot, path: &str) -> io::Result<Self> {
        let file = fs.open_trusted_file(Path::new(path), 0o022)?;
        let meta = file.metadata()?;
        let mut text = String::new();
        file.take(LIMIT + 1).read_to_string(&mut text)?;
        if text.len() as u64 > LIMIT {
            return Err(io::Error::other(
                "DNS or panel config exceeds the size limit",
            ));
        }
        Ok(Self {
            text,
            owner: Owner {
                uid: meta.uid(),
                gid: meta.gid(),
            },
            mode: meta.mode() & 0o777,
        })
    }
    // Lpanel writes plain, single-line assignments. Keep track of quote and
    // continuation boundaries so embedded lines in other variables stay intact.
    fn assignments(&self) -> impl Iterator<Item = (usize, &str, &str, &str)> {
        self.text
            .split_inclusive('\n')
            .scan((0, None, false), |(offset, quote, continued), line| {
                let start = *offset;
                *offset += line.len();
                let trimmed = line.trim();
                let assignment = if quote.is_none() && !*continued {
                    if trimmed.starts_with(['#', ';']) {
                        return Some(None);
                    }
                    trimmed.split_once('=')
                } else {
                    None
                };
                let mut escaped = false;
                for c in line.trim_end_matches(['\r', '\n']).chars() {
                    if escaped {
                        escaped = false;
                    } else if Some(c) == *quote {
                        *quote = None;
                    } else if c == '\\' && *quote != Some('\'') {
                        escaped = true;
                    } else if quote.is_none() && matches!(c, '\'' | '"') {
                        *quote = Some(c);
                    }
                }
                *continued = escaped;
                Some(
                    assignment
                        .filter(|_| quote.is_none() && !escaped)
                        .map(|(key, value)| {
                            (
                                start,
                                line,
                                key.trim(),
                                value.trim().trim_matches(['"', '\'']),
                            )
                        }),
                )
            })
            .flatten()
    }

    fn setting(&self, key: &str) -> Option<&str> {
        self.assignments()
            .filter(|(_, _, name, _)| *name == key)
            .map(|(_, _, _, value)| value)
            .last()
    }

    fn flag(&self, key: &str) -> bool {
        self.setting(key).is_some_and(|value| {
            ["true", "1", "on", "yes", "t", "y"]
                .iter()
                .any(|word| value.eq_ignore_ascii_case(word))
        })
    }

    fn public_address(&self) -> Option<IpAddr> {
        self.setting("LPANEL_PUBLIC_IP")
            .and_then(|value| value.parse::<IpAddr>().ok())
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
    }

    fn firewall_address(
        &self,
        fs: &FsRoot,
        previous: Option<&ConfigFile>,
    ) -> io::Result<Option<IpAddr>> {
        if !self.flag(ENABLED) && !self.flag(SERVING) {
            return Ok(None);
        }
        if let Some(ip) = self.setting(BOUND_ADDRESS) {
            return Ok(ip.parse().ok().filter(|ip| listen::usable(*ip)));
        }
        if let Some(config) = previous {
            return Ok(configured_address(&config.text));
        }
        // Panels provisioned before the bound address was recorded already
        // have a PowerDNS configuration to consult at boot.
        match ConfigFile::read(fs, CONFIG) {
            Ok(config) => Ok(configured_address(&config.text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn edit(&self, enabled: bool, setup: Option<(&[String], IpAddr)>) -> String {
        use std::fmt::Write as _;

        // Disabling publication leaves the listener and its firewall access.
        let save_serving = enabled || !self.flag(SERVING);
        let mut next = String::with_capacity(self.text.len() + 256);
        let mut start = 0;
        for (offset, line, key, _) in self.assignments() {
            if key == ENABLED
                || (save_serving && key == SERVING)
                || (setup.is_some() && matches!(key, SERVERS | BOUND_ADDRESS))
            {
                next.push_str(&self.text[start..offset]);
                start = offset + line.len();
            }
        }
        next.push_str(&self.text[start..]);
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        if save_serving {
            let _ = writeln!(next, "{SERVING}=\"true\"");
        }
        if let Some((names, address)) = setup {
            let _ = writeln!(next, "{SERVERS}=\"{}\"", names.join(" "));
            let _ = writeln!(next, "{BOUND_ADDRESS}=\"{address}\"");
        }
        let _ = writeln!(next, "{ENABLED}=\"{enabled}\"");
        next
    }

    fn publish(&self, fs: &FsRoot, next: &str) -> io::Result<()> {
        if next.len() as u64 > LIMIT {
            return Err(io::Error::other("Panel config exceeds the size limit"));
        }
        fs.replace_atomic_with_rollback(Path::new(SETTINGS), next.as_bytes(), self.mode, self.owner)
    }
}

pub(crate) fn enabled(fs: &FsRoot) -> io::Result<Option<bool>> {
    match ConfigFile::read(fs, SETTINGS) {
        Ok(config) => Ok(Some(config.flag(ENABLED))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn firewall_address(fs: &FsRoot) -> io::Result<Option<IpAddr>> {
    match ConfigFile::read(fs, SETTINGS) {
        Ok(config) => config.firewall_address(fs, None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn storage_error(error: io::Error) -> ResponseError {
    tracing::error!(%error, "PowerDNS setup filesystem operation failed");
    ResponseError::new(
        ErrorCode::Internal,
        "Could not access PowerDNS or panel configuration.",
    )
}

fn config_hash(text: &str) -> String {
    data_encoding::HEXLOWER.encode(digest(&SHA256, text.as_bytes()).as_ref())
}

fn checks_command(program: &str, args: &[&str]) -> Command {
    Command::new(program, Duration::from_secs(8))
        .clear_environment()
        .args(args.iter().copied())
}

fn verification_error(mut error: ResponseError, output: &Output) -> ResponseError {
    let tail = crate::package_log::report_failure_with_limits(&error.message, output, 10, 1024);
    if !tail.is_empty() {
        error.message.push('\n');
        error.message.push_str(&tail);
    }
    error
}

async fn run_dns_checked(
    host: &PhpHost<'_>,
    command: Command,
    deadline: Instant,
    step: &str,
) -> Result<Output, ResponseError> {
    let output = run_command(host, command.capture_output_tail(), deadline)
        .await
        .ok_or_else(|| package_failed(step))?;
    if !output.status.success() {
        return Err(verification_error(package_failed(step), &output));
    }
    Ok(output)
}

async fn unit_action(
    host: &PhpHost<'_>,
    args: &[&str],
    deadline: Instant,
    step: &str,
) -> Result<(), ResponseError> {
    run_dns_checked(
        host,
        Command::new("/usr/bin/systemctl", Duration::from_secs(25))
            .clear_environment()
            .args(args.iter().copied())
            .wait_for_exit_on_failure(),
        deadline,
        step,
    )
    .await
    .map(drop)
}

struct UnitState {
    load: String,
    active: String,
    output: Output,
}

impl UnitState {
    fn verify(&self, load: Option<&str>, active: &str, step: &str) -> Result<(), ResponseError> {
        if load.is_none_or(|load| self.load == load) && self.active == active {
            return Ok(());
        }
        Err(verification_error(package_failed(step), &self.output))
    }
}

async fn unit_state(host: &PhpHost<'_>, deadline: Instant) -> Result<UnitState, ResponseError> {
    let step = "Read PowerDNS service state";
    let output = run_dns_checked(
        host,
        checks_command(
            "/usr/bin/systemctl",
            &["show", "--property=LoadState,ActiveState", "--", UNIT],
        ),
        deadline,
        step,
    )
    .await?;
    let text = String::from_utf8_lossy(&output.stdout);
    let field = |key| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::to_owned)
    };
    match (field("LoadState="), field("ActiveState=")) {
        (Some(load), Some(active)) => Ok(UnitState {
            load,
            active,
            output,
        }),
        _ => Err(verification_error(package_failed(step), &output)),
    }
}

async fn ping(host: &PhpHost<'_>, deadline: Instant) -> Result<(), ResponseError> {
    let step = "Verify the PowerDNS control socket";
    // The distro unit runs with --guardian=no, so probe the server instance.
    let output = run_dns_checked(host, checks_command(CONTROL, &["rping"]), deadline, step).await?;
    if !dns::is_pong(&output.stdout) {
        return Err(verification_error(package_failed(step), &output));
    }
    Ok(())
}

fn verify_paths(fs: &FsRoot, group: fn() -> io::Result<u32>) -> io::Result<()> {
    let gid = group()?;
    for path in [DIRECTORY, ZONES] {
        dns::check_access(&fs.trusted_directory(Path::new(path))?, gid, DIRECTORY_MODE)?;
    }
    dns::private_file(fs, Path::new(REGISTRY), gid)?;
    dns::registry_names(fs, gid)?;
    Ok(())
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::dns::component_empty_params(params)?;
    let host = PhpHost::from(ops);
    let active = unit_state(&host, deadline).await?.active == "active";
    Ok(json!({
        "active": active,
        "ping": active && ping(&host, deadline).await.is_ok(),
        "paths_secure": verify_paths(host.fs, dns::powerdns_group).is_ok(),
        "listen_ip": if active { firewall_address(host.fs).map_err(storage_error)? } else { None },
    }))
}

fn local_address_line(config: &str) -> Option<(&str, &str)> {
    config.lines().rev().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "local-address").then_some((line, value))
    })
}

fn configured_address(config: &str) -> Option<IpAddr> {
    let (_, value) = local_address_line(config)?;
    let mut addresses = value
        .split(|ch: char| ch == ',' || ch.is_ascii_whitespace())
        .filter(|item| !item.is_empty());
    let mut external = None;
    addresses.try_for_each(|item| {
        let ip = item.parse::<IpAddr>().ok()?;
        if !ip.is_loopback() && (!listen::usable(ip) || external.replace(ip).is_some()) {
            return None;
        }
        Some(())
    })?;
    external
}

fn render(address: IpAddr) -> String {
    format!(
        "# Managed by Lpanel\nlaunch=bind\nbind-config={REGISTRY}\nbind-check-interval=0\n\
local-address=127.0.0.1,{address}\nlocal-port=53\nsocket-dir=/run/pdns\n\
disable-axfr=yes\ndnsupdate=no\nprimary=no\nsecondary=no\napi=no\nwebserver=no\n"
    )
}

fn configure(fs: &FsRoot, address: IpAddr, gid: u32) -> io::Result<()> {
    let owner = Owner {
        uid: agent_owner().uid,
        gid,
    };
    for path in [DIRECTORY, ZONES] {
        let dir = fs.durable_protected_directory(Path::new(path))?;
        for acl in ["system.posix_acl_default", "system.posix_acl_access"] {
            match fremovexattr(&dir, acl) {
                Ok(()) | Err(Errno::NODATA | Errno::NOTSUP) => (),
                Err(error) => return Err(error.into()),
            }
        }
        fchown(&dir, None, Some(Gid::from_raw(gid)))?;
        fchmod(&dir, Mode::from_bits_truncate(DIRECTORY_MODE))?;
        dir.sync_all()?;
    }
    fs.write_atomic(
        REGISTRY,
        dns::registry(&BTreeSet::new()).as_bytes(),
        FILE_MODE,
        owner,
    )?;
    fs.write_atomic(CONFIG, render(address).as_bytes(), FILE_MODE, owner)?;
    fs.durable_protected_directory(Path::new(DROPIN_DIR))?;
    fs.write_atomic(
        DROPIN,
        b"[Service]\nRuntimeDirectoryMode=0750\n",
        0o644,
        agent_owner(),
    )
}

async fn verify_listener(
    host: &PhpHost<'_>,
    address: IpAddr,
    deadline: Instant,
) -> Result<(), ResponseError> {
    unit_state(host, deadline)
        .await?
        .verify(None, "active", "Verify PowerDNS is active")?;
    ping(host, deadline).await?;
    let step = "Read the running PowerDNS configuration";
    let config = run_command(
        host,
        checks_command(CONTROL, &["current-config", "diff"]),
        deadline,
    )
    .await
    .ok_or_else(|| package_failed(step))?;
    if !config.status.success() {
        return Err(running_config_error(package_failed(step), config));
    }
    let text = String::from_utf8_lossy(&config.stdout);
    if !text.lines().any(|line| line.trim() == "launch=bind")
        || !text
            .lines()
            .any(|line| line.trim() == format!("bind-config={REGISTRY}"))
    {
        return Err(running_config_error(
            conflict("PowerDNS is not using Lpanel's dedicated BIND registry."),
            config,
        ));
    }
    if configured_address(&text) != Some(address) {
        return Err(running_config_error(
            conflict("PowerDNS is not listening on the selected local DNS address."),
            config,
        ));
    }
    // Root is outside every managed zone. An authoritative server with an
    // empty registry refuses the SOA request, with a valid DNS response.
    for transport in ["+notcp", "+tcp"] {
        let output = run_dns_checked(
            host,
            checks_command(
                "/usr/bin/dig",
                &[
                    "-r",
                    "@127.0.0.1",
                    ".",
                    "SOA",
                    transport,
                    "+ignore",
                    "+norecurse",
                    "+tries=1",
                    "+time=2",
                    "+noall",
                    "+comments",
                ],
            ),
            deadline,
            "Query PowerDNS SOA over loopback",
        )
        .await?;
        if !String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.starts_with(";; ->>HEADER<<- opcode: QUERY, status: REFUSED,"))
        {
            return Err(verification_error(
                package_failed("Verify the authoritative SOA response over loopback"),
                &output,
            ));
        }
    }
    Ok(())
}

fn running_config_error(error: ResponseError, mut output: Output) -> ResponseError {
    // The config dump can include credentials from a different backend or
    // from control and API settings. Keep only the listener-related fields.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let config_dump = stdout.starts_with("# Autogenerated configuration file");
    output.stdout = stdout
        .lines()
        .filter(|line| match line.split_once('=') {
            Some((key, _)) => matches!(
                key.trim(),
                "launch" | "bind-config" | "local-address" | "local-port" | "socket-dir"
            ),
            None => !config_dump && !line.trim_start().starts_with('#'),
        })
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes();
    verification_error(error, &output)
}

fn missing(fs: &FsRoot, path: &'static str) -> io::Result<bool> {
    match fs::symlink_metadata(fs.system_path(path)) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

fn remove_if_present(fs: &FsRoot, path: &'static str) -> io::Result<()> {
    if !missing(fs, path)? {
        fs.remove_file(Path::new(path))?;
    }
    Ok(())
}

pub(crate) async fn recover(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let Some(bytes) = read_file(fs, JOURNAL, 4 * 1024 * 1024)? else {
        return Ok(());
    };
    let change: Install = serde_json::from_slice(&bytes).map_err(|_| interrupted())?;
    let config = ConfigFile::read(fs, SETTINGS).map_err(storage_error)?;
    if config_hash(&config.text) != change.config_hash {
        // Configuration is the commit point. The old flag remains visible
        // throughout installation, including when recovering a crash.
        let _writer = firewall::writer_lock(fs, deadline)
            .await
            .map_err(storage_error)?;
        let firewall_result = async {
            let address = config
                .firewall_address(fs, change.previous_powerdns.as_ref())
                .map_err(storage_error)?;
            firewall::set_dns_ports(fs, runner, address).await
        }
        .await;
        let host = PhpHost {
            fs,
            runner,
            package_unit: None,
            apt_options: &[],
        };
        if change.plan.is_some() {
            // APT may have timed out before its dpkg child exited.
            packages::settle_package_writer(&host, PACKAGE_UNIT, deadline).await?;
        }
        let UnitState { load, active, .. } = unit_state(&host, deadline).await?;
        if !change.was_active && active != "inactive" {
            unit_action(
                &host,
                &["stop", "--", UNIT],
                deadline,
                "Stop PowerDNS during rollback",
            )
            .await?;
        }
        if let Some(previous) = change.previous_powerdns {
            fs.write_atomic(
                CONFIG,
                previous.text.as_bytes(),
                previous.mode,
                previous.owner,
            )
            .map_err(storage_error)?;
            if change.was_active {
                unit_action(
                    &host,
                    &["restart", "--", UNIT],
                    deadline,
                    "Restore the previous PowerDNS listener",
                )
                .await?;
                let address = configured_address(&previous.text).ok_or_else(interrupted)?;
                verify_listener(&host, address, deadline).await?;
            }
        }
        if let Some(plan) = change.plan {
            if load == "loaded" {
                unit_action(
                    &host,
                    &["disable", "--", UNIT],
                    deadline,
                    "Disable PowerDNS during rollback",
                )
                .await?;
            }
            if load != "masked" {
                unit_action(
                    &host,
                    &["mask", "--", UNIT],
                    deadline,
                    "Mask PowerDNS during rollback",
                )
                .await?;
            }
            // These directories did not exist at preflight. Remove any
            // staging entries left by an interrupted atomic write as well.
            for dir in [DROPIN_DIR, DIRECTORY] {
                if !missing(fs, dir).map_err(storage_error)? {
                    fs.remove_service_tree(Path::new(dir), agent_owner().uid, deadline)
                        .map_err(storage_error)?;
                }
            }
            let apt = repository::RuntimeApt::new(fs)?;
            plan.restore(&apt.host(fs, runner, PACKAGE_UNIT), deadline)
                .await?;
            remove_if_present(fs, CONFIG).map_err(storage_error)?;
            unit_action(
                &host,
                &["unmask", "--", UNIT],
                deadline,
                "Restore the original PowerDNS unit state",
            )
            .await?;
            unit_state(&host, deadline).await?.verify(
                Some("not-found"),
                "inactive",
                "Verify removal of the PowerDNS service",
            )?;
        } else if !change.was_active {
            unit_state(&host, deadline).await?.verify(
                None,
                "inactive",
                "Verify PowerDNS stopped after rollback",
            )?;
        }
        firewall_result?;
    }
    fs.remove_file(Path::new(JOURNAL)).map_err(storage_error)
}

async fn install(
    ops: &Operations,
    servers: Vec<String>,
    deadline: Instant,
    group: fn() -> io::Result<u32>,
    interfaces: fn() -> io::Result<listen::InterfaceAddresses>,
) -> Result<Value, ResponseError> {
    let config = ConfigFile::read(&ops.fs, SETTINGS).map_err(storage_error)?;
    let public = config
        .public_address()
        .ok_or_else(|| conflict("Set a usable panel public IP before enabling DNS."))?;
    let address = listen::select(
        &ops.fs,
        public,
        config.setting(LISTEN),
        LISTEN,
        &interfaces().map_err(storage_error)?,
    )?;
    let next = config.edit(true, Some((&servers, address)));
    let host = PhpHost::from(ops);
    let UnitState { load, active, .. } = unit_state(&host, deadline).await?;
    if next == config.text {
        verify_paths(host.fs, group).map_err(storage_error)?;
        verify_listener(&host, address, deadline).await?;
        return Ok(json!({"applied": true, "listen_ip": address}));
    }
    let fresh = load == "not-found" && active == "inactive";
    let apt;
    let plan = if fresh {
        for path in [DIRECTORY, CONFIG, DROPIN_DIR] {
            if !missing(host.fs, path).map_err(storage_error)? {
                return Err(conflict(
                    "An existing PowerDNS configuration must be reviewed before installation.",
                ));
            }
        }
        *ops.dns_setup_progress.lock().await = Some("apt_plan");
        crate::package_log::phase("Checking the distribution package plan");
        apt = repository::RuntimeApt::new(host.fs)?;
        let apt_host = apt.host(host.fs, host.runner, PACKAGE_UNIT);
        Some(
            prepare_distribution_install(
                &apt_host,
                PACKAGES,
                &DistributionDependency {
                    names: &["pdns-server"],
                    supported: |_| true,
                    missing_or_unsupported: "The distribution PowerDNS package is unavailable",
                },
                deadline,
            )
            .await?
            .ok_or_else(|| conflict("PowerDNS packages exist without a usable systemd service."))?,
        )
    } else {
        if load != "loaded" || !matches!(active.as_str(), "active" | "inactive") {
            return Err(conflict(
                "Restore the dedicated PowerDNS service before enabling DNS.",
            ));
        }
        verify_paths(host.fs, group).map_err(storage_error)?;
        None
    };
    let (previous_powerdns, listener_update) = if fresh {
        (None, None)
    } else {
        let current = ConfigFile::read(host.fs, CONFIG).map_err(storage_error)?;
        if configured_address(&current.text) == Some(address) {
            (None, None)
        } else {
            let (line, _) = local_address_line(&current.text)
                .filter(|_| current.text.starts_with("# Managed by Lpanel\n") && configured_address(&current.text).is_some())
                .ok_or_else(|| conflict("Configure the existing PowerDNS instance to listen on 127.0.0.1 and the selected local DNS address before enabling DNS."))?;
            let next =
                current
                    .text
                    .replacen(line, &format!("local-address=127.0.0.1,{address}"), 1);
            (Some(current), Some(next))
        }
    };
    let change = Install {
        plan,
        was_active: active == "active",
        config_hash: config_hash(&next),
        previous_powerdns,
    };
    host.fs
        .write_atomic(
            JOURNAL,
            &serde_json::to_vec(&change).map_err(|_| interrupted())?,
            0o600,
            agent_owner(),
        )
        .map_err(storage_error)?;
    let result = async {
        if let Some(plan) = &change.plan {
            unit_action(
                &host,
                &["mask", "--", UNIT],
                deadline,
                "Mask PowerDNS before package installation",
            )
            .await?;
            unit_state(&host, deadline).await?.verify(
                Some("masked"),
                "inactive",
                "Verify the PowerDNS installation mask",
            )?;
            *ops.dns_setup_progress.lock().await = Some("apt_install");
            crate::package_log::phase("Installing the PowerDNS distribution packages");
            let apt = repository::RuntimeApt::new(host.fs)?;
            plan.apply(&apt.host(host.fs, host.runner, PACKAGE_UNIT), deadline)
                .await?;
            unit_state(&host, deadline).await?.verify(
                Some("masked"),
                "inactive",
                "Verify PowerDNS stayed stopped during installation",
            )?;
            *ops.dns_setup_progress.lock().await = Some("dns_configure");
            crate::package_log::phase("Configuring the BIND backend and zone storage");
            configure(host.fs, address, group().map_err(storage_error)?).map_err(storage_error)?;
            verify_paths(host.fs, group).map_err(storage_error)?;
            validate_config(&host, deadline).await?;
            unit_action(
                &host,
                &["unmask", "--", UNIT],
                deadline,
                "Unmask configured PowerDNS",
            )
            .await?;
            unit_action(
                &host,
                &["daemon-reload"],
                deadline,
                "Load PowerDNS runtime directory permissions",
            )
            .await?;
        }
        let _firewall = firewall::writer_lock(host.fs, deadline)
            .await
            .map_err(storage_error)?;
        if let Some((next, previous)) = listener_update
            .as_ref()
            .zip(change.previous_powerdns.as_ref())
        {
            host.fs
                .write_atomic(CONFIG, next.as_bytes(), previous.mode, previous.owner)
                .map_err(storage_error)?;
            validate_config(&host, deadline).await?;
            if change.was_active {
                unit_action(
                    &host,
                    &["restart", "--", UNIT],
                    deadline,
                    "Apply the new PowerDNS listener",
                )
                .await?;
            }
        }
        *ops.dns_setup_progress.lock().await = Some("dns_verify");
        crate::package_log::phase("Verifying PowerDNS and DNS replies over loopback");
        if !change.was_active {
            unit_action(
                &host,
                &["start", "--", UNIT],
                deadline,
                "Start PowerDNS on the selected local address and 127.0.0.1",
            )
            .await?;
        }
        verify_listener(&host, address, deadline).await?;
        if fresh {
            unit_action(
                &host,
                &["enable", "--", UNIT],
                deadline,
                "Enable PowerDNS at boot",
            )
            .await?;
        }
        firewall::set_dns_ports(host.fs, host.runner, Some(address)).await?;
        if Instant::now() >= deadline {
            return Err(crate::operations::timed_out());
        }
        config.publish(host.fs, &next).map_err(storage_error)
    }
    .await;
    if let Err(error) = recover(
        host.fs,
        host.runner,
        Instant::now() + Duration::from_secs(120),
    )
    .await
    {
        ops.recovery
            .record_issue(RECOVERY, error.message.clone())
            .await;
        return Err(error);
    }
    ops.recovery.clear_issue(RECOVERY).await;
    result?;
    Ok(json!({"applied": true, "listen_ip": address}))
}

async fn validate_config(host: &PhpHost<'_>, deadline: Instant) -> Result<(), ResponseError> {
    run_dns_checked(
        host,
        checks_command("/usr/sbin/pdns_server", &["--config=check"]),
        deadline,
        "Validate PowerDNS configuration",
    )
    .await
    .map(drop)
}

pub(crate) async fn enable(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let servers = validate::dns::enable_params(params)?;
    let ops = ops.clone();
    crate::package_log::detach(async move {
        let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        // The package uses the fixed pdns identity. Refuse a collision with a
        // hosting account before a maintainer script can adopt its UID or GID.
        dns::powerdns_identity().map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied {
                conflict("PowerDNS requires the dedicated pdns system identity. Resolve the existing pdns user or group before enabling DNS.")
            } else {
                storage_error(error)
            }
        })?;
        let result = install(&ops, servers, deadline, dns::powerdns_group, listen::interfaces).await;
        *ops.dns_setup_progress.lock().await = None;
        result
    })
    .await
    .map_err(|_| interrupted())?
}

pub(crate) async fn disable(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::dns::component_empty_params(params)?;
    let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let config = ConfigFile::read(&ops.fs, SETTINGS).map_err(storage_error)?;
    if config.flag(ENABLED) {
        config
            .publish(&ops.fs, &config.edit(false, None))
            .map_err(storage_error)?;
    }
    Ok(json!({"applied": true}))
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        os::unix::process::ExitStatusExt,
        pin::Pin,
        process::ExitStatus,
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::command::test_support::FakeRunner;
    use repository::test_support::{assert_runtime_apt, configure_php_repository};

    const INDEX: &str = "http://deb.debian.org/debian bookworm/main amd64 Packages";
    const INITIAL: &str = "LPANEL_PUBLIC_IP=\"192.0.2.53\"\nLPANEL_DNS_ENABLED=false\n";
    const PONG: &str = "PONG\n";
    const GUARDIAN_ERROR: &str = "Unknown command: 'PING'\n";
    const ACTIVE: &str = "LoadState=loaded\nActiveState=active\n";
    const SOA: &str = ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 5\n";

    fn config_diff(addresses: &str, port: u16) -> String {
        format!(
            "# Autogenerated configuration file based on running instance (2026-12-18)\n\n\
             bind-config={REGISTRY}\nlaunch=bind\nlocal-address={addresses}\n\
             local-port={port}\nsocket-dir=/run/pdns\n"
        )
    }

    fn reply(stdout: &str, stderr: &str, code: i32) -> Output {
        Output {
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            status: ExitStatus::from_raw(code << 8),
        }
    }

    #[derive(Debug, Default)]
    struct State {
        masked: bool,
        installed: bool,
        active: bool,
        enabled: bool,
        apt_checks: usize,
        probes: usize,
    }

    struct Runner {
        fs: FsRoot,
        state: Mutex<State>,
        reject_apt: bool,
        reject_probe: bool,
    }

    fn fixture_group() -> io::Result<u32> {
        Ok(agent_owner().gid)
    }

    fn fixture_interfaces() -> io::Result<listen::InterfaceAddresses> {
        Ok(vec![
            ("other".into(), "10.0.1.53".parse().unwrap()),
            ("ens18".into(), "100.0.0.9".parse().unwrap()),
        ])
    }

    impl CommandRunner for Runner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let mut state = self.state.lock().unwrap();
                let args: Vec<_> = command
                    .args
                    .iter()
                    .map(|arg| arg.to_str().unwrap())
                    .collect();
                assert_runtime_apt(&self.fs, &args);
                let output = |text: &str, code| Ok(reply(text, "", code));
                let unchanged = || {
                    assert_eq!(
                        fs::read_to_string(self.fs.system_path(SETTINGS)).unwrap(),
                        INITIAL
                    )
                };

                match command.program.to_str().unwrap() {
                    "/usr/bin/systemctl" => {
                        if args == ["stop", "--", PACKAGE_UNIT] || args == ["daemon-reload"] {
                            return output("", 0);
                        }
                        assert_eq!(args.last(), Some(&UNIT));
                        match args[0] {
                            "show" => {
                                let load = if state.masked {
                                    "masked"
                                } else if state.installed {
                                    "loaded"
                                } else {
                                    "not-found"
                                };
                                let active = if state.active { "active" } else { "inactive" };
                                return output(
                                    &format!("LoadState={load}\nActiveState={active}\n"),
                                    0,
                                );
                            }
                            "mask" => {
                                assert!(self.fs.system_path(JOURNAL).is_file());
                                assert!(!state.active);
                                state.masked = true;
                            }
                            "unmask" => state.masked = false,
                            "start" => {
                                unchanged();
                                assert!(state.installed && !state.masked);
                                assert!(self.fs.system_path(DROPIN).is_file());
                                state.active = true;
                            }
                            "restart" => {
                                unchanged();
                                assert!(state.installed && state.active && !state.masked);
                            }
                            "enable" => {
                                assert!(state.active && state.probes == 2);
                                unchanged();
                                state.enabled = true;
                            }
                            "stop" => state.active = false,
                            "disable" => state.enabled = false,
                            action => panic!("unexpected unit action {action}"),
                        }
                        return output("", 0);
                    }
                    "/usr/sbin/pdns_server" => {
                        assert_eq!(args, ["--config=check"]);
                        assert!(state.installed && (state.masked || state.active));
                        unchanged();
                        return output("", 0);
                    }
                    CONTROL => {
                        assert!(state.active);
                        return match args.as_slice() {
                            ["ping"] => output(GUARDIAN_ERROR, 1),
                            ["rping"] => output(PONG, 0),
                            ["current-config", "diff"] => {
                                let config = fs::read_to_string(self.fs.system_path(CONFIG))?;
                                let (_, addresses) = local_address_line(&config).unwrap();
                                output(&config_diff(&addresses.replace(',', ", "), 53), 0)
                            }
                            _ => panic!("unexpected control arguments {args:?}"),
                        };
                    }
                    "/usr/bin/dig" => {
                        assert!(state.active);
                        assert!(args.starts_with(&["-r", "@127.0.0.1", ".", "SOA"]));
                        assert_eq!(
                            args[4],
                            if state.probes.is_multiple_of(2) {
                                "+notcp"
                            } else {
                                "+tcp"
                            }
                        );
                        unchanged();
                        state.probes += 1;
                        let config = fs::read_to_string(self.fs.system_path(CONFIG))?;
                        let reject = self.reject_probe && config.contains("100.0.0.9");
                        if reject && args[4] == "+notcp" {
                            // A failed UDP verification skips the TCP query.
                            state.probes += 1;
                        }
                        return output(if reject { "SERVFAIL" } else { SOA }, 0);
                    }
                    _ => (),
                }
                if args.contains(&"/usr/bin/dpkg-query") {
                    let installed = if state.installed {
                        PACKAGES
                            .iter()
                            .map(|pkg| format!("{pkg}\tamd64\t1.2-3\tii \n"))
                            .collect::<String>()
                    } else {
                        String::new()
                    };
                    return output(&installed, 0);
                }
                if args.contains(&"/usr/bin/dpkg")
                    || args.contains(&"/usr/bin/apt-mark")
                    || args.contains(&"update")
                {
                    return output("", 0);
                }
                if args.contains(&"policy") {
                    return output(
                        &format!(
                            "Package files:\n 500 {INDEX}\n     release o=Debian,a=oldstable,n=bookworm,c=main,b=amd64\n"
                        ),
                        0,
                    );
                }
                if args.contains(&"madison") {
                    let mut offers: String = PACKAGES
                        .iter()
                        .map(|pkg| format!("{pkg} | 1.2-3 | {INDEX}\n"))
                        .collect();
                    if self.reject_apt && state.apt_checks >= 2 {
                        offers.push_str("pdns-backend-bind | 1.2-3 | https://repo.example.test/debian bookworm/main amd64 Packages\n");
                    }
                    return output(&offers, 0);
                }
                if args.contains(&"purge") {
                    assert!(state.masked && !state.active);
                    if args.contains(&"--simulate") {
                        let steps: String = PACKAGES
                            .iter()
                            .map(|pkg| format!("Purg {pkg} [1.2-3]\n"))
                            .collect();
                        return output(&steps, 0);
                    }
                    state.installed = false;
                    return output("", 0);
                }
                assert!(
                    args.contains(&"install")
                        && args.contains(&"--no-remove")
                        && args.contains(&"--no-install-recommends"),
                    "{args:?}"
                );
                if args.contains(&"--simulate") {
                    state.apt_checks += 1;
                    let steps: String = PACKAGES
                        .iter()
                        .flat_map(|pkg| {
                            ["Inst", "Conf"]
                                .map(|action| format!("{action} {pkg} (1.2-3 Debian [amd64])\n"))
                        })
                        .collect();
                    return output(&steps, 0);
                }
                assert!(state.masked && state.apt_checks == 2);
                assert!(args.contains(&"--unit=lpanel-install-dns.service"));
                assert!(
                    PACKAGES
                        .iter()
                        .all(|pkg| args.contains(&format!("{pkg}=1.2-3").as_str()))
                );
                self.fs
                    .durable_protected_directory(Path::new("/etc/powerdns"))?;
                self.fs
                    .write_atomic(CONFIG, b"distribution config\n", FILE_MODE, agent_owner())?;
                state.installed = true;
                output("", 0)
            })
        }
    }

    #[test]
    fn reads_powerdns_5_config_diff_address_lists() {
        assert_eq!(configured_address(&config_diff("127.0.0.2", 5353)), None);
        for addresses in [
            "127.0.0.1, 100.0.0.9",
            "127.0.0.1,100.0.0.9",
            "127.0.0.1 100.0.0.9",
        ] {
            assert_eq!(
                configured_address(&config_diff(addresses, 53)),
                Some("100.0.0.9".parse().unwrap())
            );
        }
    }

    #[tokio::test]
    async fn probes_standalone_powerdns_and_checks_the_reply() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        for (stdout, stderr, code) in [
            (PONG, "", 0),
            (" \tPoNg\r\n", "", 0),
            (GUARDIAN_ERROR, "", 0),
            ("", GUARDIAN_ERROR, 1),
        ] {
            let runner = FakeRunner::new([Ok(reply(stdout, stderr, code))]);
            let host = PhpHost {
                fs: &fs,
                runner: &runner,
                package_unit: None,
                apt_options: &[],
            };
            let result = ping(&host, Instant::now() + Duration::from_secs(10)).await;
            if stdout.trim().eq_ignore_ascii_case("pong") && code == 0 {
                result.unwrap();
            } else {
                assert!(result.unwrap_err().message.ends_with(GUARDIAN_ERROR.trim()));
            }
            let calls = runner.calls();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].program, CONTROL);
            assert_eq!(calls[0].args, ["rping"]);
        }
    }

    #[tokio::test]
    async fn reports_listener_assessment_output_without_config_credentials() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let config = config_diff("127.0.0.1, 100.0.0.8", 53);
        let runner = FakeRunner::new([
            Ok(reply(ACTIVE, "", 0)),
            Ok(reply(PONG, "", 0)),
            Ok(reply(
                &format!("{config}api-key=private-value\nprivate-continuation\n"),
                "",
                0,
            )),
        ]);
        let host = PhpHost {
            fs: &fs,
            runner: &runner,
            package_unit: None,
            apt_options: &[],
        };
        let error = verify_listener(
            &host,
            "100.0.0.9".parse().unwrap(),
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(error.message.contains("local-address=127.0.0.1, 100.0.0.8"));
        assert!(!error.message.contains("private-"));
    }

    #[test]
    fn limits_and_sanitizes_verification_diagnostics() {
        let stdout: String = (0..12).map(|i| format!("line {i}\n")).collect();
        let output = reply(
            &stdout,
            "\x1b[31mCannot connect\x1b[0m to https://user:secret@mirror.example/path\n",
            1,
        );
        let error = verification_error(package_failed("Verify PowerDNS"), &output);
        let (_, tail) = error.message.split_once('\n').unwrap();
        assert_eq!(tail.lines().count(), 10);
        assert!(tail.starts_with("line 3\n"));
        assert!(tail.ends_with("Cannot connect to https://mirror.example"));

        let output = reply("", &"é".repeat(801), 1);
        let error = verification_error(package_failed("Verify PowerDNS"), &output);
        let (_, tail) = error.message.split_once('\n').unwrap();
        assert_eq!(tail.len(), 1024);
        assert_eq!(tail, "é".repeat(512));
    }

    fn fixture(
        root: &Path,
        reject_apt: bool,
        reject_probe: bool,
    ) -> (FsRoot, Arc<Runner>, Operations) {
        for dir in [
            "etc/apt/sources.list.d",
            "etc/apt/preferences.d",
            "etc/lpanel",
            "proc/net",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(
            root.join("etc/os-release"),
            "ID=debian\nVERSION_CODENAME=bookworm\n",
        )
        .unwrap();
        fs::write(root.join("proc/net/route"), V4_ROUTES).unwrap();
        let fs = FsRoot::new(root).unwrap();
        fs.write_atomic(SETTINGS, INITIAL.as_bytes(), 0o640, agent_owner())
            .unwrap();
        fs.durable_private_directory(Path::new(JOURNAL).parent().unwrap())
            .unwrap();
        configure_php_repository(&fs);
        let runner = Arc::new(Runner {
            fs: fs.clone(),
            state: Mutex::default(),
            reject_apt,
            reject_probe,
        });
        let ops = Operations::new(fs.clone(), runner.clone(), Default::default());
        (fs, runner, ops)
    }

    #[test]
    fn settings_edits_preserve_other_values_and_only_disable_publication() {
        let text = concat!(
            "OTHER=\"first line\n",
            "LPANEL_DNS_ENABLED=true\n",
            "last line\"\n",
            "LPANEL_DNS_ENABLED=false\n",
            "LPANEL_DNS_NAMESERVERS='old.example.net'\n",
        );
        let original = ConfigFile {
            text: text.into(),
            owner: agent_owner(),
            mode: 0o640,
        };
        assert!(!original.flag(ENABLED));
        let text = original.edit(
            true,
            Some((&["ns.example.net".into()], "100.0.0.9".parse().unwrap())),
        );
        assert!(text.starts_with("OTHER=\"first line\nLPANEL_DNS_ENABLED=true\nlast line\"\n"));
        let active = ConfigFile { text, ..original };
        assert!(active.flag(ENABLED));
        assert_eq!(active.setting(SERVERS), Some("ns.example.net"));
        let text = active.edit(false, None);
        let disabled = ConfigFile { text, ..active };
        assert!(!disabled.flag(ENABLED));
        assert!(disabled.flag(SERVING));
        assert_eq!(disabled.setting(SERVERS), Some("ns.example.net"));
        assert_eq!(
            disabled
                .assignments()
                .filter(|(_, _, key, _)| *key == ENABLED)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn rebinds_an_existing_managed_listener_or_restores_it_on_failure() {
        for reject_probe in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (fs, runner, ops) = fixture(root.path(), false, reject_probe);
            fs.durable_protected_directory(Path::new("/etc/powerdns"))
                .unwrap();
            let previous = "192.0.2.53".parse().unwrap();
            configure(&fs, previous, fixture_group().unwrap()).unwrap();
            runner.state.lock().unwrap().installed = true;
            runner.state.lock().unwrap().active = true;

            let result = install(
                &ops,
                vec!["ns1.example.com".into()],
                Instant::now() + Duration::from_secs(20),
                fixture_group,
                fixture_interfaces,
            )
            .await;
            assert_eq!(result.is_ok(), !reject_probe, "{result:?}");
            assert_eq!(enabled(&fs).unwrap(), Some(!reject_probe));
            assert!(runner.state.lock().unwrap().active);
            let config = fs::read_to_string(fs.system_path(CONFIG)).unwrap();
            let expected = if reject_probe {
                previous
            } else {
                "100.0.0.9".parse().unwrap()
            };
            assert_eq!(config, render(expected));
            assert!(!fs.system_path(JOURNAL).exists());
        }
    }

    #[tokio::test]
    async fn detects_third_party_packages_and_rolls_back_a_failed_listener() {
        for (reject_apt, reject_probe) in [(false, false), (true, false), (false, true)] {
            let root = tempfile::tempdir().unwrap();
            let (fs, runner, ops) = fixture(root.path(), reject_apt, reject_probe);
            let deadline = Instant::now() + Duration::from_secs(20);
            let result = install(
                &ops,
                vec!["ns1.example.com".into(), "ns2.example.com".into()],
                deadline,
                fixture_group,
                fixture_interfaces,
            )
            .await;
            let success = !reject_apt && !reject_probe;
            assert_eq!(
                result.is_ok(),
                success,
                "{result:?} {:?}",
                runner.state.lock().unwrap()
            );
            assert_eq!(enabled(&fs).unwrap(), Some(success));
            assert!(!fs.system_path(JOURNAL).exists());
            {
                let state = runner.state.lock().unwrap();
                assert_eq!(state.installed, success);
                assert_eq!(state.active, success);
                assert_eq!(state.enabled, success);
                assert!(!state.masked);
            }
            if success {
                verify_paths(&fs, fixture_group).unwrap();
                assert_eq!(
                    fs::read_to_string(fs.system_path(REGISTRY)).unwrap(),
                    "// Managed by Lpanel\n"
                );
                let config = fs::read_to_string(fs.system_path(CONFIG)).unwrap();
                for option in [
                    "launch=bind",
                    "bind-check-interval=0",
                    "local-address=127.0.0.1,100.0.0.9",
                    "local-port=53",
                    "disable-axfr=yes",
                    "dnsupdate=no",
                    "api=no",
                    "webserver=no",
                ] {
                    assert!(config.lines().any(|line| line == option), "{option}");
                }
                let mut zone = BTreeSet::new();
                zone.insert("example.net".into());
                fs.write_atomic(
                    REGISTRY,
                    dns::registry(&zone).as_bytes(),
                    FILE_MODE,
                    agent_owner(),
                )
                .unwrap();
                disable(&ops, &Map::new(), deadline).await.unwrap();
                assert_eq!(enabled(&fs).unwrap(), Some(false));
                assert_eq!(
                    firewall_address(&fs).unwrap(),
                    Some("100.0.0.9".parse().unwrap())
                );
                assert!(runner.state.lock().unwrap().active);
                assert_eq!(
                    fs::read_to_string(fs.system_path(REGISTRY)).unwrap(),
                    dns::registry(&zone)
                );
            } else {
                if reject_probe {
                    assert!(result.unwrap_err().message.ends_with("\nSERVFAIL"));
                }
                assert_eq!(
                    fs::read_to_string(fs.system_path(SETTINGS)).unwrap(),
                    INITIAL
                );
                for path in [DIRECTORY, REGISTRY, CONFIG, DROPIN] {
                    assert!(!fs.system_path(path).exists(), "{path}");
                }
            }
        }
    }

    const V4_ROUTES: &str = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
        other 00000000 0101000A 0003 0 0 200 00000000 0 0 0\n\
        lo 00000000 00000000 0201 0 0 0 00000000 0 0 0\n\
        ens18 00000000 01000064 0003 0 0 100 00000000 0 0 0\n";

    #[test]
    fn selects_local_public_address_or_validated_override_before_default_route() {
        let root = tempfile::tempdir().unwrap();
        let (fs, _, _) = fixture(root.path(), false, false);
        let interfaces = fixture_interfaces().unwrap();
        let select = |public: &str, explicit| {
            listen::select(&fs, public.parse().unwrap(), explicit, LISTEN, &interfaces)
        };
        assert_eq!(select("192.0.2.53", None).unwrap().to_string(), "100.0.0.9");
        assert_eq!(select("10.0.1.53", None).unwrap().to_string(), "10.0.1.53");
        assert_eq!(
            select("100.0.0.9", Some("10.0.1.53")).unwrap().to_string(),
            "10.0.1.53"
        );
        for invalid in [
            "192.0.2.53",
            "bad address",
            "0.0.0.0",
            "::",
            "127.0.0.53",
            "",
        ] {
            assert!(
                select("100.0.0.9", Some(invalid))
                    .unwrap_err()
                    .message
                    .contains(LISTEN)
            );
        }
        assert!(select("2001:db8::53", None).is_err());
    }

    #[test]
    fn selects_an_ipv6_address_on_the_ipv6_default_route() {
        let root = tempfile::tempdir().unwrap();
        let (fs, _, _) = fixture(root.path(), false, false);
        let zero = "0".repeat(32);
        fs::write(fs.system_path("/proc/net/ipv6_route"), format!(
            "{zero} 00 {zero} 00 {zero} ffffffff 00000001 00000000 00200200 lo\n\
             {zero} 00 {zero} 00 fe800000000000000000000000000001 00000100 00000001 00000000 00000003 wan6\n"
        )).unwrap();
        let mut interfaces = fixture_interfaces().unwrap();
        interfaces.extend([
            ("ens18".into(), "fd00::1".parse().unwrap()),
            ("wan6".into(), "fe80::53".parse().unwrap()),
            ("wan6".into(), "fd01::53".parse().unwrap()),
        ]);
        let address = listen::select(
            &fs,
            "2001:db8::53".parse().unwrap(),
            None,
            LISTEN,
            &interfaces,
        )
        .unwrap();
        assert_eq!(address.to_string(), "fd01::53");
    }
}
