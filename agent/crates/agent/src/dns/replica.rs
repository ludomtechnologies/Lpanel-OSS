use std::{
    collections::BTreeSet,
    io,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::dns::{self, Replica, SignatureRecord},
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{task::spawn_blocking, time::Instant};

use super::*;

const FENCES: &str = "/etc/powerdns/lpanel/replicas";
const LEASE_SECONDS: u64 = 1800;
const SIGNATURE_MARGIN: u64 = 600;
const EXPORT_KEY: &str = "/etc/powerdns/lpanel/keys/cluster-transfer.key";
// Allow the full primary zone plus up to 464 DNSSEC lines of less than 700
// bytes each, including signatures from both active ZSKs during rollover.
const MAX_REPLICA_ZONE_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Fence {
    node_id: String,
    generation: u64,
    checksum: Option<Vec<u8>>,
    keys: Vec<String>,
    #[serde(default)]
    lease_until: Option<u64>,
    #[serde(default)]
    signature_expires_at: Option<u32>,
}

fn clock() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(io::Error::other)
}

#[derive(Serialize)]
struct Receipt {
    generation: u64,
    serial: Option<u32>,
    dnskeys: Vec<String>,
    signing_ds: Option<String>,
    signature_expires_at: Option<u32>,
    lease_until: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApplyMode {
    Dispatch,
    Expire,
    ExpireOffline,
}

enum Preflight {
    None,
    Existing,
    New,
}

#[derive(Clone)]
pub struct DnsReplicaService {
    fs: FsRoot,
    runner: Arc<dyn CommandRunner>,
    recovery: crate::config_txn::RecoveryHealth,
    node_id: String,
    enabled: bool,
}

impl DnsReplicaService {
    pub fn from_env() -> io::Result<Option<Self>> {
        let enabled = std::env::var("LPANEL_NODE_DNS_ENABLED").as_deref() == Ok("true");
        let fs = FsRoot::from_env()?;
        if !enabled && !fs.system_path(FENCES).exists() {
            return Ok(None);
        }
        Ok(Some(Self {
            fs,
            runner: Arc::new(crate::command::RealRunner),
            recovery: Default::default(),
            node_id: std::env::var("LPANEL_NODE_ID").map_err(io::Error::other)?,
            enabled,
        }))
    }

    pub async fn recover(&self) {
        loop {
            let deadline = Instant::now() + std::time::Duration::from_secs(30);
            match ConfigGuard::acquire(&self.fs, self.runner.as_ref(), deadline, &self.recovery)
                .await
            {
                Ok(_) => break,
                Err(error) => tracing::warn!(%error, "DNS replica recovery is pending"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    }

    pub async fn replicate(&self, params: &Map<String, Value>) -> Result<Value, ResponseError> {
        if !self.enabled {
            return Err(ResponseError::new(
                ErrorCode::NotFound,
                "DNS replica publication is disabled",
            ));
        }
        let replica = dns::replica(params)?;
        if replica.node_id != self.node_id {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "DNS replica targets a different node",
            ));
        }
        if replica.zone.is_some() {
            verify_expiry_supervision(self.runner.as_ref()).await?;
        }
        // A disconnected HTTP client cannot abort a write or its rollback.
        let service = self.clone();
        tokio::spawn(async move { service.apply_inner(replica, powerdns_group).await })
            .await
            .map_err(|error| config_error(error.into()))?
    }

    async fn apply_inner(
        &self,
        replica: Replica,
        service_group: fn() -> io::Result<u32>,
    ) -> Result<Value, ResponseError> {
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        let guard = ConfigGuard::acquire(&self.fs, self.runner.as_ref(), deadline, &self.recovery)
            .await
            .map_err(config_error)?;
        self.apply_locked(
            &guard,
            replica,
            service_group,
            ApplyMode::Dispatch,
            deadline,
        )
        .await
    }

    async fn apply_locked(
        &self,
        guard: &ConfigGuard,
        replica: Replica,
        service_group: fn() -> io::Result<u32>,
        mode: ApplyMode,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let domain = replica.domain.clone();
        let fs = self.fs.clone();
        let (txn, preflight, receipt) =
            spawn_blocking(move || prepare_replica(&fs, replica, service_group, mode))
                .await
                .map_err(|error| config_error(error.into()))?
                .map_err(|error| config_error(zone_error(&domain, error)))?;
        if matches!(preflight, Preflight::Existing) {
            ping(self.runner.as_ref(), deadline).await?;
        }
        if matches!(preflight, Preflight::New) {
            check_live_inventory(self.runner.as_ref(), &domain, deadline).await?;
            verify_soa(self.runner.as_ref(), &domain, None, deadline)
                .await
                .map_err(|_| {
                    ResponseError::new(
                        ErrorCode::Conflict,
                        "DNS replica conflicts with existing local authority",
                    )
                })?;
        }
        txn.apply_locked(guard, self.runner.as_ref(), deadline, &self.recovery)
            .await
            .map_err(config_error)?;
        Ok(json!(receipt))
    }

    /// The independent systemd timer runs this while PowerDNS is serving.
    /// Its startup guard uses offline mode before PowerDNS opens listeners.
    pub async fn expire_from_env(offline: bool) -> Result<(), ResponseError> {
        let fs = FsRoot::from_env().map_err(|error| config_error(zone_error("replicas", error)))?;
        let service = Self {
            fs,
            runner: Arc::new(crate::command::RealRunner),
            recovery: Default::default(),
            node_id: String::new(),
            enabled: false,
        };
        service.expire_inner(offline, powerdns_group).await
    }

    async fn expire_inner(
        &self,
        offline: bool,
        service_group: fn() -> io::Result<u32>,
    ) -> Result<(), ResponseError> {
        let deadline = Instant::now() + Duration::from_secs(35);
        let active = daemon_active(self.runner.as_ref(), deadline).await?;
        if offline && active {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "PowerDNS is already active",
            ));
        }
        if !offline && !active {
            return Ok(());
        }
        let expiry_error = |error| config_error(zone_error("replicas", error));
        let guard = loop {
            // The updater shares the same lock. Avoid disrupting PowerDNS
            // when there are no expired copies or unfinished writes to check.
            if !offline
                && expired_snapshots(&self.fs)
                    .map_err(expiry_error)?
                    .is_empty()
                && self.fs.journals().map_err(expiry_error)?.is_empty()
            {
                return Ok(());
            }
            match ConfigGuard::acquire(&self.fs, self.runner.as_ref(), deadline, &self.recovery)
                .await
            {
                Ok(guard) => break guard,
                Err(ConfigError::ActivationInProgress) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(error) => return Err(config_error(error)),
            }
        };
        // Rescan after acquiring the lock and replaying any unfinished work.
        for replica in expired_snapshots(&self.fs).map_err(expiry_error)? {
            let domain = replica.domain.clone();
            self.apply_locked(
                &guard,
                replica,
                service_group,
                if offline {
                    ApplyMode::ExpireOffline
                } else {
                    ApplyMode::Expire
                },
                deadline,
            )
            .await?;
            tracing::warn!(%domain, "DNS replica serving lease expired");
        }
        Ok(())
    }
}

fn expired_snapshots(fs: &FsRoot) -> io::Result<Vec<Replica>> {
    let now = clock()?;
    let dir = Path::new(FENCES);
    check_access(&fs.trusted_directory(dir)?, agent_owner().gid, 0o700)?;
    let mut expired = Vec::new();
    for entry in std::fs::read_dir(fs.system_path(FENCES))? {
        let name = entry?.file_name();
        let Some(domain) = name.to_str().filter(|name| is_fence(&dir.join(name))) else {
            continue;
        };
        if let Some(fence) = read_fence(fs, domain)?
            && fence.checksum.is_some()
            && fence.lease_until.is_none_or(|until| now >= until)
        {
            expired.push(Replica {
                domain: domain.to_owned(),
                node_id: fence.node_id,
                generation: fence.generation,
                zone: None,
                lease_until: None,
                signatures: Vec::new(),
            });
        }
    }
    Ok(expired)
}

async fn verify_expiry_supervision(runner: &dyn CommandRunner) -> Result<(), ResponseError> {
    const TIMER: &str = "lpanel-dns-expiry.timer";
    let deadline = Instant::now() + CLI_TIMEOUT;
    let dependencies = Command::new("/usr/bin/systemctl", CLI_TIMEOUT).args([
        "show",
        "--property=BindsTo",
        "--value",
        "--",
        "pdns.service",
    ]);
    let output = run_before_deadline(
        runner,
        &dependencies,
        "PowerDNS lease supervision",
        deadline,
    )
    .await
    .map_err(config_error)?;
    if !String::from_utf8_lossy(&output.stdout)
        .split_ascii_whitespace()
        .any(|unit| unit == TIMER)
    {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "PowerDNS is missing its Lpanel serving lease drop-in",
        ));
    }
    let timer =
        Command::new("/usr/bin/systemctl", CLI_TIMEOUT).args(["is-active", "--quiet", "--", TIMER]);
    run_before_deadline(runner, &timer, "DNS replica expiry timer", deadline)
        .await
        .map_err(config_error)?;
    Ok(())
}

async fn daemon_active(
    runner: &dyn CommandRunner,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    let command = Command::new("/usr/bin/systemctl", CLI_TIMEOUT).args([
        "show",
        "--property=ActiveState",
        "--value",
        "--",
        "pdns.service",
    ]);
    let output = run_before_deadline(runner, &command, "PowerDNS service state", deadline)
        .await
        .map_err(config_error)?;
    match String::from_utf8_lossy(&output.stdout).trim() {
        "active" | "reloading" => Ok(true),
        "inactive" | "failed" | "activating" | "deactivating" => Ok(false),
        _ => Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "Unknown PowerDNS service state",
        )),
    }
}

async fn ping(runner: &dyn CommandRunner, deadline: Instant) -> Result<(), ResponseError> {
    let output = run_before_deadline(
        runner,
        &Command::new(CONTROL, CLI_TIMEOUT).args(["ping"]),
        "PowerDNS replica preflight",
        deadline,
    )
    .await
    .map_err(config_error)?;
    if !String::from_utf8_lossy(&output.stdout)
        .trim()
        .eq_ignore_ascii_case("pong")
    {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "PowerDNS control socket did not respond",
        ));
    }
    Ok(())
}

async fn check_live_inventory(
    runner: &dyn CommandRunner,
    domain: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let command = Command::new(CONTROL, CLI_TIMEOUT)
        .args(["list-zones"])
        .stdout_limit(dns::MAX_REPLICA_BYTES)
        .stop_after_stdout_limit();
    let output = run_before_deadline(runner, &command, "PowerDNS zone inventory", deadline)
        .await
        .map_err(config_error)?;
    let inventory = (output.stdout.len() < dns::MAX_REPLICA_BYTES)
        .then(|| std::str::from_utf8(&output.stdout).ok())
        .flatten()
        .and_then(|text| inventory_overlaps(text, domain));
    match inventory {
        Some(false) => Ok(()),
        Some(true) => Err(ResponseError::new(
            ErrorCode::Conflict,
            "DNS replica conflicts with existing local authority",
        )),
        None => Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "PowerDNS did not return a complete zone inventory",
        )),
    }
}

fn inventory_overlaps(output: &str, domain: &str) -> Option<bool> {
    let mut lines = output.lines();
    let count = lines
        .next_back()?
        .strip_prefix("All zonecount: ")?
        .parse::<usize>()
        .ok()?;
    if lines.clone().count() != count {
        return None;
    }
    let mut conflict = false;
    for name in lines {
        if name == "." {
            conflict = true;
            continue;
        }
        // PowerDNS emits absolute names. Single-label zones are valid here.
        // Fail closed on escaped names whose label boundaries we cannot compare.
        let name = name.strip_suffix('.')?;
        if name.len() > 253
            || !name.split('.').enumerate().all(|(index, label)| {
                (index == 0 && label == "*")
                    || ((1..=63).contains(&label.len())
                        && label.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                        }))
            })
        {
            return None;
        }
        conflict |= overlaps(&name.to_ascii_lowercase(), domain);
    }
    Some(conflict)
}

fn read_fence(fs: &FsRoot, domain: &str) -> io::Result<Option<Fence>> {
    let dir = Path::new(FENCES);
    check_access(&fs.trusted_directory(dir)?, agent_owner().gid, 0o700)?;
    let path = dir.join(domain);
    match fs.open_trusted_file(&path, 0o077) {
        Ok(file) => {
            check_access(&file, agent_owner().gid, 0o600)?;
            serde_json::from_reader(file.take(4096))
                .map(Some)
                .map_err(io::Error::other)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn checksum(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

fn read_zone_file(file: File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(MAX_REPLICA_ZONE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REPLICA_ZONE_BYTES {
        return Err(io::Error::other("DNS replica exceeds zone file limit"));
    }
    Ok(bytes)
}

fn collision() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "replica conflicts with an existing DNS zone or generation",
    )
}

pub(crate) fn is_fence(path: &Path) -> bool {
    path.parent() == Some(Path::new(FENCES))
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| dns::zone_domain(name).is_ok())
}

fn stage_fence(txn: &mut ConfigTxn, domain: &str, fence: &Fence) -> io::Result<()> {
    txn.stage(
        Path::new(FENCES).join(domain),
        serde_json::to_vec(fence)?,
        0o600,
        agent_owner(),
    )
}

fn prepare_replica(
    fs: &FsRoot,
    replica: Replica,
    service_group: fn() -> io::Result<u32>,
    mode: ApplyMode,
) -> io::Result<(ConfigTxn, Preflight, Receipt)> {
    let domain = &replica.domain;
    let old = read_fence(fs, domain)?;
    if old
        .as_ref()
        .is_some_and(|state| state.generation > replica.generation)
    {
        return Err(collision());
    }
    let mut txn = ConfigTxn::new(fs.clone());
    let mut receipt = Receipt {
        generation: replica.generation,
        serial: replica.zone.as_ref().map(|(_, serial)| *serial),
        dnskeys: Vec::new(),
        signing_ds: None,
        signature_expires_at: None,
        lease_until: None,
    };
    if replica.zone.is_none() && old.as_ref().is_none_or(|state| state.checksum.is_none()) {
        // No committed replica belongs to Lpanel. Fence delayed publications
        // while leaving any independently managed authority intact.
        stage_fence(
            &mut txn,
            domain,
            &Fence {
                node_id: replica.node_id,
                generation: replica.generation,
                checksum: None,
                keys: Vec::new(),
                lease_until: None,
                signature_expires_at: None,
            },
        )?;
        return Ok((txn, Preflight::None, receipt));
    }
    let gid = service_group()?;
    for path in [DIRECTORY, ZONES] {
        check_access(&fs.trusted_directory(Path::new(path))?, gid, DIRECTORY_MODE)?;
    }
    let mut names = registry_names(fs, gid)?;
    let mut registry_file = private_file(fs, Path::new(REGISTRY), gid)?;
    let mut current_registry = String::new();
    registry_file.read_to_string(&mut current_registry)?;
    if !(current_registry == registry(&names)
        || (names.is_empty() && current_registry.trim().is_empty()))
        || names
            .iter()
            .any(|name| name != domain && overlaps(name, domain))
    {
        return Err(collision());
    }
    let existing = names.contains(domain);
    let path = zone_path(domain);
    let old_digest = if existing {
        Some(checksum(&read_zone_file(private_file(fs, &path, gid)?)?))
    } else {
        None
    };
    if old.as_ref().and_then(|state| state.checksum.as_ref()) != old_digest.as_ref()
        || old
            .as_ref()
            .is_some_and(|state| existing && state.node_id != replica.node_id)
    {
        return Err(collision());
    }
    signing::check_replica_metadata(fs, domain, !existing)?;
    let (body, keys) = if let Some((zone, serial)) = replica.zone {
        let (extra, keys) = render_signatures(domain, &replica.signatures)?;
        let public = public_keys(&keys)?;
        receipt.dnskeys = public.iter().map(signing::PublicKey::rollover_id).collect();
        receipt.dnskeys.sort_unstable();
        receipt.signing_ds = public.first().map(|key| key.ds(domain));
        receipt.signature_expires_at = signature_expiry(&replica.signatures)?;
        let now = clock()?;
        let requested = replica
            .lease_until
            .ok_or_else(|| io::Error::other("missing replica lease"))?;
        let until = requested.min(receipt.signature_expires_at.map_or(u64::MAX, |expiry| {
            u64::from(expiry).saturating_sub(SIGNATURE_MARGIN)
        }));
        if until <= now || requested > now + LEASE_SECONDS + 60 {
            return Err(io::Error::other("invalid or expired DNS replica lease"));
        }
        receipt.lease_until = Some(until);
        let text = format!("; serial {serial}\n{}{extra}", render(&zone, serial));
        if text.len() as u64 > MAX_REPLICA_ZONE_BYTES {
            return Err(io::Error::other("DNS replica exceeds zone file limit"));
        }
        (Some(text), keys)
    } else {
        (None, Vec::new())
    };
    let new = Fence {
        node_id: replica.node_id,
        generation: replica.generation,
        checksum: body.as_ref().map(|body| checksum(body.as_bytes())),
        keys,
        lease_until: receipt.lease_until,
        signature_expires_at: receipt.signature_expires_at,
    };
    if mode == ApplyMode::Dispatch
        && old.as_ref().is_some_and(|state| {
            state.generation == new.generation
                && (old_digest != new.checksum || state.lease_until != new.lease_until)
        })
    {
        return Err(collision());
    }
    let owner = Owner {
        gid,
        ..agent_owner()
    };
    match body {
        Some(body) if new.checksum != old_digest => txn.stage(&path, body, FILE_MODE, owner)?,
        None if existing => txn.stage_removal(&path)?,
        _ => {}
    }
    if existing != new.checksum.is_some() {
        if new.checksum.is_some() {
            names.insert(domain.clone());
        } else {
            names.remove(domain);
        }
        txn.stage(REGISTRY, registry(&names), FILE_MODE, owner)?;
    }
    stage_fence(&mut txn, domain, &new)?;
    txn.test(whole_set_check(CLI_TIMEOUT));
    let (preflight, marker) = match mode {
        ApplyMode::ExpireOffline => (Preflight::None, "replica-offline"),
        _ if existing => (Preflight::Existing, "replica"),
        _ => (Preflight::New, "replica"),
    };
    txn.reload(Command::new(CONTROL, CLI_TIMEOUT).args(["rediscover", domain, marker]));
    Ok((txn, preflight, receipt))
}

fn public_keys(values: &[String]) -> io::Result<Vec<signing::PublicKey>> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let invalid = || io::Error::other("invalid DNS replica public key set");
    let mut keys = Vec::new();
    let mut flags = Vec::new();
    let mut distinct = BTreeSet::new();
    for value in values {
        let wire: [u8; 68] = HEXLOWER_PERMISSIVE
            .decode(value.as_bytes())
            .map_err(|_| invalid())?
            .try_into()
            .map_err(|_| invalid())?;
        if wire[2..4] != [3, 13] || !distinct.insert(wire) {
            return Err(invalid());
        }
        flags.push(u16::from_be_bytes([wire[0], wire[1]]));
        keys.push(signing::PublicKey::from_wire(wire));
    }
    if !matches!(flags.as_slice(), [257, 256] | [257, 256, 256]) {
        return Err(invalid());
    }
    Ok(keys)
}

pub(super) struct SigningSnapshot {
    pub keys: Vec<signing::PublicKey>,
    pub signature_expires_at: Option<u32>,
}

pub(super) async fn sync_presigned(
    fs: &FsRoot,
    domain: &str,
    deadline: Instant,
) -> Result<SigningSnapshot, ConfigError> {
    let fs = fs.clone();
    let name = domain.to_owned();
    spawn_blocking(move || {
        crate::config_txn::check_deadline(deadline)?;
        let result = (|| {
            let fence = read_fence(&fs, &name)?;
            let keys = public_keys(fence.as_ref().map_or(&[], |state| state.keys.as_slice()))?;
            signing::set_presigned(&fs, &name, !keys.is_empty())?;
            Ok(SigningSnapshot {
                keys,
                signature_expires_at: fence.and_then(|state| state.signature_expires_at),
            })
        })();
        result.map_err(|error| zone_error(&name, error))
    })
    .await
    .map_err(ConfigError::from)?
}

pub(super) async fn verify_nameservers(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    domain: &str,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let fqdn = format!("{domain}.");
    let ns = |text: &str| -> BTreeSet<String> {
        text.lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_ascii_whitespace().collect();
                match fields.as_slice() {
                    [name, _, "IN", "NS", target] if name.eq_ignore_ascii_case(&fqdn) => {
                        Some(target.to_ascii_lowercase())
                    }
                    _ => None,
                }
            })
            .collect()
    };
    let contents = fs
        .open_trusted_file(&zone_path(domain), 0o022)
        .and_then(read_zone_file)
        .map_err(|error| zone_error(domain, error))?;
    let fence = read_fence(fs, domain).map_err(|error| zone_error(domain, error))?;
    if fence.and_then(|state| state.checksum) != Some(checksum(&contents)) {
        return Err(zone_error(
            domain,
            io::Error::other("DNS replica does not match its fence"),
        ));
    }
    let candidate = std::str::from_utf8(&contents)
        .map_err(|error| zone_error(domain, io::Error::other(error)))?;
    let command = Command::new("/usr/bin/dig", CLI_TIMEOUT).args([
        "-r",
        "@127.0.0.1",
        &fqdn,
        "NS",
        "+tcp",
        "+norecurse",
        "+tries=1",
        "+time=2",
        "+noall",
        "+comments",
        "+answer",
    ]);
    let output = run_before_deadline(
        runner,
        &command,
        "PowerDNS authoritative NS query",
        deadline,
    )
    .await?;
    let served = String::from_utf8_lossy(&output.stdout);
    let expected = ns(candidate);
    if expected.is_empty() || !authoritative_noerror(&served) || ns(&served) != expected {
        return Err(zone_error(
            domain,
            io::Error::other("PowerDNS authoritative NS does not match the DNS replica"),
        ));
    }
    Ok(())
}

fn signing_type(kind: u16) -> Option<&'static str> {
    Some(match kind {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        47 => "NSEC",
        48 => "DNSKEY",
        257 => "CAA",
        _ => return None,
    })
}

fn render_signatures(
    domain: &str,
    records: &[SignatureRecord],
) -> io::Result<(String, Vec<String>)> {
    let invalid = || io::Error::other("invalid DNS replica signature record");
    let signing_owner = signing::wire_owner(domain);
    let mut keys = Vec::new();
    let mut lines = BTreeSet::new();
    for record in records {
        let raw = HEXLOWER_PERMISSIVE
            .decode(record.hex.as_bytes())
            .map_err(|_| invalid())?;
        let mut line = format!("{} {} IN ", record.owner, record.ttl);
        match record.kind {
            48 if raw.len() == 68 => {
                let flags = u16::from_be_bytes([raw[0], raw[1]]);
                let _ = write!(line, "DNSKEY {flags} 3 13 {}", BASE64.encode(&raw[4..]));
                keys.push((flags, record.hex.clone()));
            }
            46 if raw.len() == 18 + signing_owner.len() + 64
                && raw[2] == 13
                && raw[18..18 + signing_owner.len()].eq_ignore_ascii_case(&signing_owner) =>
            {
                let covered =
                    signing_type(u16::from_be_bytes([raw[0], raw[1]])).ok_or_else(invalid)?;
                let ttl = u32::from_be_bytes(raw[4..8].try_into().map_err(|_| invalid())?);
                let expires = u32::from_be_bytes(raw[8..12].try_into().map_err(|_| invalid())?);
                let begins = u32::from_be_bytes(raw[12..16].try_into().map_err(|_| invalid())?);
                let tag = u16::from_be_bytes([raw[16], raw[17]]);
                let stamp = |seconds| {
                    let dt = time::OffsetDateTime::from_unix_timestamp(i64::from(seconds))
                        .map_err(|_| invalid())?;
                    dt.format(time::macros::format_description!(
                        "[year][month][day][hour][minute][second]"
                    ))
                    .map_err(|_| invalid())
                };
                let _ = write!(
                    line,
                    "RRSIG {covered} 13 {} {ttl} {} {} {tag} {domain}. {}",
                    raw[3],
                    stamp(expires)?,
                    stamp(begins)?,
                    BASE64.encode(&raw[raw.len() - 64..])
                );
            }
            _ => return Err(invalid()),
        }
        if !lines.insert(line) {
            return Err(invalid());
        }
    }
    // The KSK is used first by the common verifier.
    keys.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let keys: Vec<_> = keys.into_iter().map(|(_, key)| key).collect();
    if !records.is_empty() && keys.is_empty() {
        return Err(invalid());
    }
    public_keys(&keys)?;
    let text = lines.into_iter().map(|line| line + "\n").collect();
    Ok((text, keys))
}

fn signature_expiry(records: &[SignatureRecord]) -> io::Result<Option<u32>> {
    let mut earliest = None;
    for record in records.iter().filter(|record| record.kind == 46) {
        let expiry = record
            .hex
            .get(16..24)
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .ok_or_else(|| io::Error::other("invalid DNS signature expiration"))?;
        earliest = Some(earliest.map_or(expiry, |previous: u32| previous.min(expiry)));
    }
    if earliest.is_none() && !records.is_empty() {
        return Err(io::Error::other("missing DNS replica signatures"));
    }
    Ok(earliest)
}

pub(crate) async fn export(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let (domain, serial) = dns::replica_export(params)?;
    if !signing::cluster_export_enabled() {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "DNSSEC replica export is disabled",
        ));
    }
    let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    ops.fs
        .open_trusted_file(Path::new(EXPORT_KEY), 0o077)
        .and_then(|file| check_access(&file, agent_owner().gid, 0o600))
        .map_err(|error| config_error(zone_error(&domain, error)))?;
    if expected_serial(&ops.fs, &domain).map_err(config_error)? != Some(serial) {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "DNS replica source serial changed",
        ));
    }
    let output = run_before_deadline(
        ops.runner.as_ref(),
        &Command::new("/usr/bin/dig", CLI_TIMEOUT)
            .args(["-r", "-k"])
            .args([ops.fs.system_path(EXPORT_KEY)])
            .args([
                "@127.0.0.1",
                &format!("{domain}."),
                "AXFR",
                "+tries=1",
                "+time=4",
                "+noall",
                "+answer",
                "+unknownformat",
                "+noonesoa",
                "+stats",
            ])
            .stdout_limit(dns::MAX_REPLICA_BYTES)
            .stop_after_stdout_limit(),
        "PowerDNS local signed snapshot",
        deadline,
    )
    .await
    .map_err(config_error)?;
    let records = (output.stdout.len() < dns::MAX_REPLICA_BYTES && output.stderr.is_empty())
        .then(|| std::str::from_utf8(&output.stdout).ok())
        .flatten()
        .and_then(|text| axfr_signatures(text, &domain, serial))
        .ok_or_else(|| {
            ResponseError::new(
                ErrorCode::CommandFailed,
                "PowerDNS did not return a complete signed DNS snapshot",
            )
        })?;
    let (_, public) = render_signatures(&domain, &records)
        .map_err(|error| config_error(zone_error(&domain, error)))?;
    signing::verify_export_keys(&ops.fs, &domain, &public)
        .map_err(|error| config_error(zone_error(&domain, error)))?;
    Ok(json!(records))
}

fn axfr_signatures(output: &str, domain: &str, serial: u32) -> Option<Vec<SignatureRecord>> {
    let mut lines = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let footer = lines.next_back()?.strip_prefix(";; XFR size: ")?;
    let (count, _) = footer.split_once(" records (")?;
    let count = count.parse::<usize>().ok()?;
    // With +noall +answer +stats, comments before a successful footer should
    // only be dig's statistics. Any transfer or TSIG diagnostic fails closed.
    if lines.clone().any(|line| {
        line.starts_with(';')
            && ![";; Query time:", ";; SERVER:", ";; WHEN:"]
                .iter()
                .any(|prefix| line.starts_with(prefix))
    }) {
        return None;
    }
    let parse = |line: &str| -> Option<SignatureRecord> {
        let mut fields = line.split_ascii_whitespace();
        let owner = dns::replica_owner(fields.next()?, domain)?;
        let ttl = fields.next()?.parse().ok()?;
        if fields.next()? != "CLASS1" {
            return None;
        }
        let kind = fields.next()?.strip_prefix("TYPE")?.parse().ok()?;
        if fields.next()? != r"\#" {
            return None;
        }
        let len = fields.next()?.parse::<usize>().ok()?;
        let hex: String = fields.collect();
        if hex.len() != len.checked_mul(2)? || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        Some(SignatureRecord {
            owner,
            ttl,
            kind,
            hex,
        })
    };
    let mut lines = lines.filter(|line| !line.starts_with(';'));
    if lines.clone().count() != count {
        return None;
    }
    let begin = parse(lines.next()?)?;
    let end = parse(lines.next_back()?)?;
    if begin.kind != 6
        || end.kind != 6
        || begin.owner != format!("{domain}.")
        || begin.owner != end.owner
        || begin.hex != end.hex
    {
        return None;
    }
    let soa = HEXLOWER_PERMISSIVE.decode(begin.hex.as_bytes()).ok()?;
    // The serial is followed by refresh, retry, expire and negative TTL.
    let offset = soa.len().checked_sub(20)?;
    if soa.get(offset..offset + 4)? != serial.to_be_bytes() {
        return None;
    }
    let mut records = Vec::new();
    for line in lines {
        let record = parse(line)?;
        match record.kind {
            46 | 48 => records.push(record),
            6 => return None,
            _ => {}
        }
    }
    if !records.iter().any(|record| record.kind == 48) {
        return None;
    }
    Some(records)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        process::Output,
        time::{SystemTime, UNIX_EPOCH},
    };

    use data_encoding::HEXLOWER;
    use nix::unistd::{Gid, chown};
    use rusqlite::Connection;

    use super::*;
    use crate::dns::tests::{
        DOMAIN, LOADED, REDISCOVERED, fixture, params, records, result, service_gid, soa,
    };

    const NODE: &str = "nd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REFUSED: &str = ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n";
    const EMPTY_INVENTORY: &str = "All zonecount: 0\n";

    fn snapshot(generation: u64, serial: Option<u32>) -> Replica {
        let mut input = params(serial.map_or(Value::Null, |_| records("192.0.2.5")));
        input.insert("node_id".into(), json!(NODE));
        input.insert("generation".into(), json!(generation));
        input.insert("serial".into(), json!(serial));
        input.insert(
            "lease_until".into(),
            json!(serial.map(|_| u64::from(clock()) + LEASE_SECONDS)),
        );
        dns::replica(&input).unwrap()
    }

    fn soa_wire(serial: u32) -> String {
        let mut rdata = signing::wire_owner("ns1.dns.example.net");
        rdata.extend(signing::wire_owner(&format!("hostmaster.{DOMAIN}")));
        for part in [serial, 3600, 600, 1_209_600, 300] {
            rdata.extend(part.to_be_bytes());
        }
        wire_record(DOMAIN, 6, &rdata)
    }

    fn wire_record(owner: &str, kind: u16, data: &[u8]) -> String {
        format!(
            "{owner}. 300 CLASS1 TYPE{kind} \\# {} {}\n",
            data.len(),
            HEXLOWER.encode(data)
        )
    }

    fn dnskey(flags: u16) -> Vec<u8> {
        let mut key = vec![0x19; 68];
        key[..2].copy_from_slice(&flags.to_be_bytes());
        key[2..4].copy_from_slice(&[3, 13]);
        key
    }

    fn unsigned_dnskey_answer(serial: u32) -> io::Result<Output> {
        result(
            &format!(
                ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa; QUERY: 1\n;; AUTHORITY SECTION:\n{}",
                soa_wire(serial)
            ),
            0,
        )
    }

    fn nameserver_answer() -> io::Result<Output> {
        result(
            &format!(
                ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\n;; flags: qr aa; QUERY: 1\n{DOMAIN}. 300 IN NS ns1.dns.example.net.\n"
            ),
            0,
        )
    }

    fn served_snapshot(serial: u32) -> [io::Result<Output>; 5] {
        [
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(serial),
            nameserver_answer(),
        ]
    }

    fn signed_fixture(serial: u32, validity: (u32, u32)) -> (Vec<SignatureRecord>, [String; 3]) {
        let responses = signing::tests::replica_signed_responses(serial, validity);
        let records: BTreeSet<_> = responses
            .iter()
            .flat_map(|answer| answer.lines())
            .filter(|line| line.contains("\tTYPE46\t") || line.contains("\tTYPE48\t"))
            .collect();
        let soa = soa_wire(serial);
        let axfr = format!(
            "{soa}{}\n{soa};; XFR size: {} records (messages 2, bytes 1000)\n",
            records
                .iter()
                .copied()
                .collect::<Vec<_>>()
                .join("\n")
                .replace("CUSTOMER.example.", "customer.example."),
            records.len() + 2,
        );
        (axfr_signatures(&axfr, DOMAIN, serial).unwrap(), responses)
    }

    fn clock() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32
    }

    fn storage(ops: Operations) -> DnsReplicaService {
        fs::create_dir(ops.fs.system_path(FENCES)).unwrap();
        fs::set_permissions(
            ops.fs.system_path(FENCES),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let db = ops.fs.system_path(DIRECTORY).join("dnssec.sqlite3");
        Connection::open(&db)
            .unwrap()
            .execute_batch(
                "CREATE TABLE cryptokeys (domain TEXT);
             CREATE TABLE domainmetadata (domain TEXT, kind TEXT, content TEXT);",
            )
            .unwrap();
        if agent_owner().gid != service_gid() {
            chown(&db, None, Some(Gid::from_raw(service_gid()))).unwrap();
        }
        fs::set_permissions(db, fs::Permissions::from_mode(FILE_MODE)).unwrap();
        DnsReplicaService {
            fs: ops.fs,
            runner: ops.runner,
            recovery: ops.recovery,
            node_id: NODE.to_owned(),
            enabled: true,
        }
    }

    #[tokio::test]
    async fn verifies_snapshot_and_withdrawal_and_fences_late_requests() {
        let (_root, ops, runner) = fixture([
            result(
                "other.example.\nnotcustomer.example.\nAll zonecount: 2\n",
                0,
            ),
            result(REFUSED, 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(57),
            nameserver_answer(),
            unsigned_dnskey_answer(57),
            result("pong", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result("0", 0),
            result(REFUSED, 0),
        ]);
        let service = storage(ops);
        let publish = snapshot(10, Some(57));
        let lease_until = publish.lease_until;
        assert_eq!(
            service
                .apply_inner(publish, || Ok(service_gid()))
                .await
                .unwrap(),
            json!({"generation": 10, "serial": 57, "dnskeys": [], "signing_ds": null,
                "signature_expires_at": null, "lease_until": lease_until})
        );
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), Some(57));
        assert!(matches!(
            service
                .apply_inner(snapshot(10, Some(58)), || Ok(service_gid()))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        ));
        assert_eq!(
            service
                .apply_inner(snapshot(11, None), || Ok(service_gid()))
                .await
                .unwrap(),
            json!({"generation": 11, "serial": null, "dnskeys": [], "signing_ds": null, "signature_expires_at": null, "lease_until": null})
        );
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), None);
        assert!(matches!(
            service
                .apply_inner(snapshot(10, Some(57)), || Ok(service_gid()))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        ));
        assert_eq!(runner.calls().len(), 14);
        assert!(service.fs.journals().unwrap().is_empty());
    }

    #[tokio::test]
    async fn authority_conflict_and_bad_candidate_leave_the_registry_intact() {
        let (_root, ops, runner) = fixture([
            result(EMPTY_INVENTORY, 0),
            soa(9),
            result(EMPTY_INVENTORY, 0),
            result(REFUSED, 0),
            result("invalid zone set", 1),
            result(REDISCOVERED, 0),
            result("0", 0),
            result(REFUSED, 0),
        ]);
        let service = storage(ops);
        assert!(matches!(
            service
                .apply_inner(snapshot(10, Some(57)), || Ok(service_gid()))
                .await
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        ));
        assert!(matches!(
            service
                .apply_inner(snapshot(10, Some(57)), || Ok(service_gid()))
                .await
                .unwrap_err()
                .code,
            ErrorCode::ConfigTestFailed
        ));
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), None);
        assert!(read_fence(&service.fs, DOMAIN).unwrap().is_none());
        assert!(service.fs.journals().unwrap().is_empty());
        assert_eq!(runner.calls().len(), 8);
    }

    #[tokio::test]
    async fn rejects_live_overlaps_and_incomplete_inventories_before_any_write() {
        for (inventory, status, expected) in [
            ("EXAMPLE.\nAll zonecount: 1\n", 0, ErrorCode::Conflict),
            (
                "child.customer.example.\nAll zonecount: 1\n",
                0,
                ErrorCode::Conflict,
            ),
            (
                "customer.example.\nAll zonecount: 1\n",
                0,
                ErrorCode::Conflict,
            ),
            (".\nAll zonecount: 1\n", 0, ErrorCode::Conflict),
            (
                "other.example.\nAll zonecount: 2\n",
                0,
                ErrorCode::CommandFailed,
            ),
            ("other.example.\n", 0, ErrorCode::CommandFailed),
            ("Unknown command\n", 0, ErrorCode::CommandFailed),
            (
                "malformed zone.\nAll zonecount: 1\n",
                0,
                ErrorCode::CommandFailed,
            ),
            (EMPTY_INVENTORY, 1, ErrorCode::CommandFailed),
        ] {
            let (_root, ops, runner) = fixture([result(inventory, status)]);
            let service = storage(ops);
            assert_eq!(
                service
                    .apply_inner(snapshot(10, Some(57)), || Ok(service_gid()))
                    .await
                    .unwrap_err()
                    .code
                    .as_str(),
                expected.as_str(),
                "{inventory}",
            );
            assert_eq!(runner.calls().len(), 1);
            assert_eq!(runner.calls()[0].args, ["list-zones"]);
            assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), None);
            assert!(read_fence(&service.fs, DOMAIN).unwrap().is_none());
            assert!(service.fs.journals().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn withdraws_rejected_publication_without_touching_local_authority() {
        for metadata_conflict in [false, true] {
            let (_root, ops, runner) = fixture([result(EMPTY_INVENTORY, 0), soa(9)]);
            let service = storage(ops);
            let db =
                Connection::open(service.fs.system_path(DIRECTORY).join("dnssec.sqlite3")).unwrap();
            if metadata_conflict {
                db.execute(
                    "INSERT INTO domainmetadata VALUES (?1, 'PRESIGNED', '1')",
                    [DOMAIN],
                )
                .unwrap();
            }
            let group = || Ok(service_gid());
            assert!(matches!(
                service
                    .apply_inner(snapshot(10, Some(57)), group)
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::Conflict
            ));
            assert!(read_fence(&service.fs, DOMAIN).unwrap().is_none());
            let commands = runner.calls().len();
            for generation in [11, 11, 12] {
                assert_eq!(
                    service
                        .apply_inner(snapshot(generation, None), group)
                        .await
                        .unwrap(),
                    json!({"generation": generation, "serial": null, "dnskeys": [], "signing_ds": null, "signature_expires_at": null, "lease_until": null})
                );
            }
            assert_eq!(
                read_fence(&service.fs, DOMAIN).unwrap().unwrap().generation,
                12
            );
            for (generation, serial) in [(10, Some(57)), (12, Some(57)), (11, None)] {
                assert!(matches!(
                    service
                        .apply_inner(snapshot(generation, serial), group)
                        .await
                        .unwrap_err()
                        .code,
                    ErrorCode::Conflict
                ));
            }
            // A newer publication must still check local authority after fencing.
            if metadata_conflict {
                assert!(matches!(
                    service
                        .apply_inner(snapshot(13, Some(57)), group)
                        .await
                        .unwrap_err()
                        .code,
                    ErrorCode::Conflict
                ));
            }
            assert_eq!(runner.calls().len(), commands);
            assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), None);
            assert_eq!(
                fs::read_to_string(service.fs.system_path(REGISTRY)).unwrap(),
                registry(&BTreeSet::new())
            );
            let presigned = db
                .query_row(
                    "SELECT count(*) FROM domainmetadata WHERE domain = ?1 AND kind = 'PRESIGNED'",
                    [DOMAIN],
                    |row| row.get::<_, u32>(0),
                )
                .unwrap();
            assert_eq!(presigned, u32::from(metadata_conflict));
            assert!(service.fs.journals().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn validates_signed_candidate_with_presigned_metadata_and_restores_it_on_failure() {
        use std::{future::Future, pin::Pin};

        use crate::command::test_support::FakeRunner;

        struct PresignedValidator {
            db: PathBuf,
            script: Arc<FakeRunner>,
        }

        impl CommandRunner for PresignedValidator {
            fn run<'a>(
                &'a self,
                command: &'a Command,
            ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
                Box::pin(async move {
                    if is_validator(command) {
                        assert_eq!(presigned_count(&self.db), 1);
                    }
                    self.script.run(command).await
                })
            }
        }

        fn presigned_count(db: &Path) -> u32 {
            Connection::open(db)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM domainmetadata WHERE kind = 'PRESIGNED'",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        }

        let (_root, ops, runner) = fixture([
            result(EMPTY_INVENTORY, 0),
            result(REFUSED, 0),
            result("invalid signed candidate", 1),
            result(REDISCOVERED, 0),
            result("0", 0),
            result(REFUSED, 0),
        ]);
        let mut service = storage(ops);
        let db = service.fs.system_path(DIRECTORY).join("dnssec.sqlite3");
        service.runner = Arc::new(PresignedValidator {
            db: db.clone(),
            script: runner,
        });
        let mut signed = snapshot(10, Some(57));
        let now = clock();
        signed.signatures = signed_fixture(57, (now - 600, now + 3600)).0;
        assert!(matches!(
            service
                .apply_inner(signed, || Ok(service_gid()))
                .await
                .unwrap_err()
                .code,
            ErrorCode::ConfigTestFailed
        ));
        assert_eq!(presigned_count(&db), 0);
        assert!(read_fence(&service.fs, DOMAIN).unwrap().is_none());
        assert!(service.fs.journals().unwrap().is_empty());
    }

    #[tokio::test]
    async fn mismatched_live_nameservers_restore_the_previous_snapshot_and_generation() {
        let (_root, ops, _) = fixture([
            result(EMPTY_INVENTORY, 0),
            result(REFUSED, 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(57),
            nameserver_answer(),
            unsigned_dnskey_answer(57),
            result("pong", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(58),
            result(REFUSED, 0),
            result(REDISCOVERED, 0),
            result(LOADED, 0),
            result("0", 0),
            soa(57),
            nameserver_answer(),
            unsigned_dnskey_answer(57),
        ]);
        let service = storage(ops);
        service
            .apply_inner(snapshot(10, Some(57)), || Ok(service_gid()))
            .await
            .unwrap();
        assert!(
            service
                .apply_inner(snapshot(11, Some(58)), || Ok(service_gid()))
                .await
                .is_err()
        );
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), Some(57));
        assert_eq!(
            read_fence(&service.fs, DOMAIN).unwrap().unwrap().generation,
            10
        );
        assert!(service.fs.journals().unwrap().is_empty());
    }

    #[tokio::test]
    async fn expired_signed_lease_withdraws_locally_and_requires_a_new_generation() {
        let now = clock();
        let (signatures, _) = signed_fixture(57, (now - 600, now + 300));
        let (_root, ops, runner) = fixture([
            result("active", 0),
            result("pong", 0),
            result("checked", 0),
            result(REDISCOVERED, 0),
            result("0", 0),
            result(REFUSED, 0),
        ]);
        let service = storage(ops);
        let mut candidate = snapshot(10, Some(57));
        candidate.signatures = signatures.clone();
        let error = service
            .apply_inner(candidate, || Ok(service_gid()))
            .await
            .unwrap_err();
        assert!(
            error.message.contains("expired DNS replica lease"),
            "{error:?}"
        );

        let (extra, keys) = render_signatures(DOMAIN, &signatures).unwrap();
        let (zone, serial) = snapshot(10, Some(57)).zone.unwrap();
        let saved = format!("; serial {serial}\n{}{extra}", render(&zone, serial));
        seed_snapshot(&service, saved.as_bytes(), keys, Some(u64::from(now) - 1));

        service
            .expire_inner(false, || Ok(service_gid()))
            .await
            .unwrap();
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), None);
        let fence = read_fence(&service.fs, DOMAIN).unwrap().unwrap();
        assert_eq!(fence.generation, 10);
        assert!(fence.checksum.is_none());
        let obsolete = service
            .apply_inner(snapshot(10, Some(57)), || Ok(service_gid()))
            .await;
        assert!(matches!(obsolete.unwrap_err().code, ErrorCode::Conflict));
        assert_eq!(runner.calls().len(), 6);
        assert!(service.fs.journals().unwrap().is_empty());
    }

    fn seed_snapshot(
        service: &DnsReplicaService,
        body: &[u8],
        keys: Vec<String>,
        lease_until: Option<u64>,
    ) {
        let fence = Fence {
            node_id: NODE.to_owned(),
            generation: 10,
            checksum: Some(checksum(body)),
            signature_expires_at: None,
            keys,
            lease_until,
        };
        let owner = Owner {
            gid: service_gid(),
            ..agent_owner()
        };
        service
            .fs
            .write_atomic(zone_path(DOMAIN), body, FILE_MODE, owner)
            .unwrap();
        service
            .fs
            .write_atomic(
                REGISTRY,
                registry(&BTreeSet::from([DOMAIN.to_owned()])).as_bytes(),
                FILE_MODE,
                owner,
            )
            .unwrap();
        service
            .fs
            .write_atomic(
                Path::new(FENCES).join(DOMAIN),
                &serde_json::to_vec(&fence).unwrap(),
                0o600,
                agent_owner(),
            )
            .unwrap();
        signing::set_presigned(&service.fs, DOMAIN, !fence.keys.is_empty()).unwrap();
    }

    #[tokio::test]
    async fn publication_requires_running_expiry_supervision() {
        let (_root, ops, runner) = fixture([
            result("unrelated.timer", 0),
            result("lpanel-dns-expiry.timer", 0),
            result("inactive", 3),
        ]);
        let service = storage(ops);
        let mut input = params(records("192.0.2.5"));
        input.insert("node_id".into(), json!(NODE));
        input.insert("generation".into(), json!(10));
        input.insert("serial".into(), json!(57));
        input.insert(
            "lease_until".into(),
            json!(u64::from(clock()) + LEASE_SECONDS),
        );
        assert!(
            service
                .replicate(&input)
                .await
                .unwrap_err()
                .message
                .contains("drop-in")
        );
        assert!(service.replicate(&input).await.is_err());
        assert_eq!(runner.calls().len(), 3);
        assert!(read_fence(&service.fs, DOMAIN).unwrap().is_none());
    }

    #[tokio::test]
    async fn stopped_daemon_rejects_updates_and_withdrawals_without_mutation() {
        let (_root, ops, runner) = fixture([result("not running", 1), result("not running", 1)]);
        let service = storage(ops);
        let (zone, serial) = snapshot(10, Some(57)).zone.unwrap();
        let saved = format!("; serial {serial}\n{}", render(&zone, serial));
        seed_snapshot(
            &service,
            saved.as_bytes(),
            Vec::new(),
            Some(u64::from(clock()) + 600),
        );
        for serial in [Some(58), None] {
            assert!(
                service
                    .apply_inner(snapshot(11, serial), || Ok(service_gid()))
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            runner
                .calls()
                .iter()
                .map(|command| command.args.clone())
                .collect::<Vec<_>>(),
            vec![vec!["ping"], vec!["ping"]]
        );
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), Some(57));
        assert_eq!(
            read_fence(&service.fs, DOMAIN).unwrap().unwrap().generation,
            10
        );
        assert!(service.fs.journals().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rollback_while_daemon_is_stopped_never_starts_it() {
        let (_root, ops, runner) = fixture([
            result("pong", 0),
            result("checked", 0),
            result("socket unreachable", 1),
            result("socket unreachable", 1),
            result("inactive", 0),
        ]);
        let service = storage(ops);
        let (zone, serial) = snapshot(10, Some(57)).zone.unwrap();
        let saved = format!("; serial {serial}\n{}", render(&zone, serial));
        seed_snapshot(
            &service,
            saved.as_bytes(),
            Vec::new(),
            Some(u64::from(clock()) + 600),
        );
        assert!(
            service
                .apply_inner(snapshot(11, None), || Ok(service_gid()))
                .await
                .is_err()
        );
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), Some(57));
        assert_eq!(
            read_fence(&service.fs, DOMAIN).unwrap().unwrap().generation,
            10
        );
        assert_eq!(runner.calls().len(), 5);
        assert!(
            runner
                .calls()
                .iter()
                .all(|command| !command.args.iter().any(|arg| arg == "start"))
        );
        assert!(service.fs.journals().unwrap().is_empty());
    }

    #[tokio::test]
    async fn healthy_leases_do_not_interrupt_release_activation() {
        let (_root, ops, runner) = fixture([result("active", 0)]);
        let service = storage(ops);
        let (zone, serial) = snapshot(10, Some(57)).zone.unwrap();
        let body = format!("; serial {serial}\n{}", render(&zone, serial));
        seed_snapshot(
            &service,
            body.as_bytes(),
            Vec::new(),
            Some(u64::from(clock()) + 600),
        );
        let _activation = service.fs.lock_configuration().unwrap();
        service
            .expire_inner(false, || Ok(service_gid()))
            .await
            .unwrap();
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), Some(57));
        assert_eq!(runner.calls().len(), 1);
    }

    #[tokio::test]
    async fn cold_start_removes_legacy_unleased_zones_without_live_apply() {
        let (_root, ops, runner) = fixture([result("activating", 0), result("checked", 0)]);
        let service = storage(ops);
        let (zone, serial) = snapshot(10, Some(57)).zone.unwrap();
        let saved = format!("; serial {serial}\n{}", render(&zone, serial));
        seed_snapshot(&service, saved.as_bytes(), Vec::new(), None);
        service
            .expire_inner(true, || Ok(service_gid()))
            .await
            .unwrap();
        assert_eq!(expected_serial(&service.fs, DOMAIN).unwrap(), None);
        assert_eq!(runner.calls().len(), 2);
        assert!(service.fs.journals().unwrap().is_empty());
    }

    #[tokio::test]
    async fn applies_and_refreshes_maximum_txt_records_with_double_signatures() {
        let now = clock();
        let validity = (now.wrapping_sub(600), now.wrapping_add(3600));
        let (mut signatures, first_answers) = signed_fixture(57, validity);
        let (mut next_signatures, next_answers) = signed_fixture(58, validity);
        let mut records = Vec::new();
        for index in 0..dns::MAX_RECORDS {
            let relative = format!(
                "{index:02}{}.{}.{}.{}",
                "a".repeat(61),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(44)
            );
            records.push(
                json!({"name": relative, "type": "TXT", "ttl": 300, "value": "é".repeat(510)}),
            );
            // Exercise the rendered size of both ZSKs signing TXT and NSEC at every owner.
            for kind in [16, 47] {
                for key_tag in [100u16, 200] {
                    let mut wire = vec![0, kind, 13, 6];
                    for value in [300u32, validity.1, validity.0] {
                        wire.extend(value.to_be_bytes());
                    }
                    wire.extend(key_tag.to_be_bytes());
                    wire.extend(signing::wire_owner(DOMAIN));
                    wire.extend([0x33; 64]);
                    let record = SignatureRecord {
                        owner: format!("{relative}.{DOMAIN}."),
                        ttl: 300,
                        kind: 46,
                        hex: HEXLOWER.encode(&wire),
                    };
                    signatures.push(record.clone());
                    next_signatures.push(record);
                }
            }
        }
        let mut input = params(json!(records));
        input.insert("node_id".into(), json!(NODE));
        let (_root, ops, _) = fixture(
            [
                result(EMPTY_INVENTORY, 0),
                result(REFUSED, 0),
                result("checked", 0),
            ]
            .into_iter()
            .chain(served_snapshot(57))
            .chain(first_answers.map(|answer| result(&answer, 0)))
            .chain([result("pong", 0), result("checked", 0)])
            .chain(served_snapshot(58))
            .chain(next_answers.map(|answer| result(&answer, 0))),
        );
        let service = storage(ops);
        for (generation, serial, signatures) in [(10, 57, signatures), (11, 58, next_signatures)] {
            input.insert("generation".into(), json!(generation));
            input.insert("serial".into(), json!(serial));
            input.insert("lease_until".into(), json!(u64::from(now) + LEASE_SECONDS));
            input.insert("signatures".into(), json!(signatures));
            assert!(serde_json::to_vec(&input).unwrap().len() < dns::MAX_REPLICA_BYTES);
            let candidate = dns::replica(&input).unwrap();
            let (zone, _) = candidate.zone.as_ref().unwrap();
            assert!((render(zone, serial).len() as u64) < MAX_ZONE_BYTES);
            let receipt = service
                .apply_inner(candidate, || Ok(service_gid()))
                .await
                .unwrap();
            assert_eq!(receipt["generation"], generation);
            assert_eq!(receipt["serial"], serial);
            assert_eq!(receipt["dnskeys"].as_array().unwrap().len(), 3);
            assert_eq!(receipt["signature_expires_at"], validity.1);
            assert_eq!(receipt["lease_until"], u64::from(now) + LEASE_SECONDS);
            let size = fs::metadata(service.fs.system_path(ZONES).join(DOMAIN))
                .unwrap()
                .len();
            assert!(size > MAX_ZONE_BYTES);
            assert!(size <= MAX_REPLICA_ZONE_BYTES);
        }
        assert!(service.fs.journals().unwrap().is_empty());
    }

    #[test]
    fn signed_export_requires_matching_soa_framing_and_renders_only_dnssec_records() {
        let ksk = wire_record(DOMAIN, 48, &dnskey(257));
        let zsk = wire_record(DOMAIN, 48, &dnskey(256));
        let soa = soa_wire(8);
        let mut sig = vec![0; 18];
        sig[..3].copy_from_slice(&[0, 6, 13]);
        sig[3] = 2;
        sig.extend(signing::wire_owner(DOMAIN));
        sig.extend([0x33; 64]);
        let rrsig = wire_record(DOMAIN, 46, &sig);
        let valid =
            format!("{soa}{ksk}{zsk}{rrsig}{soa};; XFR size: 5 records (messages 2, bytes 1000)\n");
        let signatures = axfr_signatures(&valid, DOMAIN, 8).unwrap();
        assert_eq!(signatures.len(), 3);
        let (rendered, keys) = render_signatures(DOMAIN, &signatures).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(rendered.contains("DNSKEY 257 3 13"));
        assert!(rendered.contains("RRSIG SOA 13 2"));
        assert!(!rendered.contains(" IN SOA "));
        assert!(axfr_signatures(&valid, DOMAIN, 7).is_none());
        assert!(axfr_signatures(&valid.replace("5 records", "6 records"), DOMAIN, 8).is_none());
        assert!(
            axfr_signatures(
                &valid.replace(";; XFR size:", "; Transfer failed.\n;; XFR size:"),
                DOMAIN,
                8
            )
            .is_none()
        );
        assert!(axfr_signatures(&format!("{soa}{ksk}{zsk}{rrsig}"), DOMAIN, 8).is_none());
        assert!(
            axfr_signatures(
                &valid.replace("customer.example.", "other.example."),
                DOMAIN,
                8
            )
            .is_none()
        );
    }
}
