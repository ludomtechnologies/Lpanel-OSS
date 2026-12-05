use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use data_encoding::{BASE64, HEXUPPER};
use lpanel_proto::validate::dns::Dnssec;
use p256::{SecretKey, elliptic_curve::sec1::ToEncodedPoint};
use ring::digest::{SHA256, digest};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::{task::spawn_blocking, time::Instant};
use zeroize::{Zeroize, Zeroizing};

use super::{
    CLI_TIMEOUT, CONTROL, DIRECTORY, DIRECTORY_MODE, FILE_MODE, UTIL, check_access, zone_error,
};
use crate::{
    command::{Command, CommandRunner},
    config_txn::{ConfigError, ConfigTxn, check_deadline, run_before_deadline},
    fs_root::{FsRoot, directory_path},
    site::agent_owner,
};

mod rrsets;

const KEYS: &str = "/etc/powerdns/lpanel/keys";
const DATABASE: &str = "dnssec.sqlite3";
const TRANSFER_KEY_NAME: &str = "lpanel-dns-export";
const ZSK: u16 = 256;
const KSK: u16 = 257;
const ALGORITHM: u8 = 13;
const MAX_TTL: u32 = 86_400;
const OVERLAP: u64 = 2 * MAX_TTL as u64;
const ROTATION: u64 = 90 * MAX_TTL as u64;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Key {
    flags: u16,
    isc: String,
}

impl Drop for Key {
    fn drop(&mut self) {
        self.isc.zeroize();
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    // Stable KSK, current ZSK, then the replacement ZSK during overlap.
    keys: Vec<Key>,
    next_at: u64,
}

#[derive(Serialize)]
pub(super) struct Receipt {
    ds: String,
    next_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    rollover_id: Option<String>,
}

pub(super) struct Change {
    pub(super) state: Option<State>,
    pub(super) changed: bool,
    export: bool,
}

fn path(domain: &str) -> PathBuf {
    Path::new(KEYS).join(domain)
}

fn read_state(fs: &FsRoot, domain: &str) -> io::Result<Option<State>> {
    let file = match fs.open_trusted_file(&path(domain), 0o177) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    check_key_directory(fs)?;
    check_access(&file, agent_owner().gid, 0o600)?;
    let mut input = Zeroizing::new(Vec::new());
    file.take(4097).read_to_end(&mut input)?;
    if input.len() > 4096 {
        return Err(io::Error::other("DNSSEC key state exceeds its size limit"));
    }
    let state: State =
        serde_json::from_slice(&input).map_err(|_| io::Error::other("invalid DNSSEC key state"))?;
    let flags: Vec<_> = state.keys.iter().map(|key| key.flags).collect();
    if !matches!(flags.as_slice(), [KSK, ZSK] | [KSK, ZSK, ZSK]) {
        return Err(io::Error::other("invalid DNSSEC signing key set"));
    }
    state.public_keys()?;
    Ok(Some(state))
}

fn check_key_directory(fs: &FsRoot) -> io::Result<()> {
    let directory = fs.trusted_directory(Path::new(KEYS))?;
    check_access(&directory, agent_owner().gid, 0o700).map_err(|_| {
        io::Error::other("DNSSEC key directory requires root:root, mode 0700 and no ACLs")
    })
}

fn database(fs: &FsRoot) -> io::Result<Connection> {
    use std::os::unix::fs::MetadataExt as _;

    let directory = fs.trusted_directory(Path::new(DIRECTORY))?;
    let gid = directory.metadata()?.gid();
    check_access(&directory, gid, DIRECTORY_MODE)?;
    check_access(
        &FsRoot::open_trusted_file_at(&directory, DATABASE.as_ref(), 0o022)?,
        gid,
        FILE_MODE,
    )?;
    // SQLite rejects symlinks anywhere in an OPEN_NOFOLLOW path, including the
    // /proc/self/fd link to the directory already checked by FsRoot.
    let path = directory_path(&directory).canonicalize()?.join(DATABASE);
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(database_error)?;
    connection
        .busy_timeout(Duration::from_secs(1))
        .map_err(database_error)?;
    let mode: String = connection
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(database_error)?;
    if mode != "delete" {
        return Err(io::Error::other(
            "PowerDNS DNSSEC storage requires DELETE journal mode",
        ));
    }
    connection
        .execute_batch(
            "PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF;",
        )
        .map_err(database_error)?;
    Ok(connection)
}

fn database_error(_: rusqlite::Error) -> io::Error {
    io::Error::other("could not access PowerDNS DNSSEC metadata")
}

async fn generate(
    runner: &dyn CommandRunner,
    domain: &str,
    flags: u16,
    deadline: Instant,
) -> Result<Key, ConfigError> {
    let role = if flags == KSK { "ksk" } else { "zsk" };
    let command = Command::new(UTIL, CLI_TIMEOUT).args(["generate-zone-key", role, "ecdsa256"]);
    let output = run_before_deadline(runner, &command, "PowerDNS key generation", deadline)
        .await
        .map_err(|_| zone_error(domain, io::Error::other("PowerDNS key generation failed")))?;
    let output = Zeroizing::new(output.stdout);
    let isc = std::str::from_utf8(&output)
        .ok()
        .and_then(|output| output.split_once('\n'))
        .filter(|(line, _)| {
            line.trim_end()
                .strip_prefix("Flags: ")
                .and_then(|v| v.parse().ok())
                == Some(flags)
        })
        .map(|(_, body)| body.trim())
        .ok_or_else(|| zone_error(domain, io::Error::other("invalid PowerDNS key output")))?;
    let key = Key {
        flags,
        isc: isc.to_owned(),
    };
    key.public_key()
        .map_err(|error| zone_error(domain, error))?;
    Ok(key)
}

pub(super) async fn prepare(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    domain: &str,
    request: Option<Dnssec>,
    withdrawing: bool,
    deadline: Instant,
) -> Result<Change, ConfigError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| zone_error(domain, io::Error::other("invalid DNSSEC system clock")))?
        .as_secs();
    let enable = matches!(request, Some(Dnssec::Enable {}));
    let mut state = {
        let fs = fs.clone();
        let name = domain.to_owned();
        spawn_blocking(move || {
            check_deadline(deadline)?;
            let state = read_state(&fs, &name).map_err(|error| zone_error(&name, error))?;
            if state.is_none() && enable {
                check_unmanaged_keys(&fs, &name).map_err(|error| zone_error(&name, error))?;
            }
            Ok::<_, ConfigError>(state)
        })
        .await??
    };
    let disable = matches!(request, Some(Dnssec::Disable { after }) if now >= after);
    let complete_rollover = matches!(request, Some(Dnssec::CompleteRollover { .. }));
    if complete_rollover && state.is_none() {
        return Err(zone_error(
            domain,
            io::Error::other("missing DNSSEC signing state for rollover"),
        ));
    }
    if withdrawing && (state.is_some() && !disable || enable || complete_rollover) {
        return Err(zone_error(
            domain,
            io::Error::other("DNSSEC DS withdrawal is required before removing the zone"),
        ));
    }

    let changed = match (request, &mut state) {
        (Some(Dnssec::Enable {}), None) => {
            state = Some(State {
                keys: vec![
                    generate(runner, domain, KSK, deadline).await?,
                    generate(runner, domain, ZSK, deadline).await?,
                ],
                next_at: now + ROTATION,
            });
            true
        }
        (Some(Dnssec::Enable {}), Some(state)) if state.keys.len() == 2 && now >= state.next_at => {
            state
                .keys
                .push(generate(runner, domain, ZSK, deadline).await?);
            state.next_at = now + OVERLAP;
            true
        }
        (Some(Dnssec::CompleteRollover { rollover_id }), Some(state))
            if state.keys.len() == 3 && now >= state.next_at =>
        {
            let replacement = state.keys[2]
                .public_key()
                .map_err(|error| zone_error(domain, error))?;
            // A stale dispatch may follow a successful apply whose receipt was lost.
            if replacement.rollover_id() == rollover_id {
                state.keys.remove(1);
                state.next_at = now + ROTATION;
                true
            } else {
                false
            }
        }
        (_, Some(_)) if disable => {
            state = None;
            true
        }
        _ => false,
    };
    if let Some(state) = &state {
        state
            .public_keys()
            .map_err(|error| zone_error(domain, error))?;
    }
    let export = state.is_some() && cluster_export_enabled();
    Ok(Change {
        state,
        changed,
        export,
    })
}

fn check_unmanaged_keys(fs: &FsRoot, domain: &str) -> io::Result<()> {
    check_key_directory(fs)?;
    let existing: bool = database(fs)?
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM cryptokeys WHERE domain = ?1 COLLATE NOCASE)",
            [domain],
            |row| row.get(0),
        )
        .map_err(database_error)?;
    if existing {
        return Err(io::Error::other("zone already has unmanaged PowerDNS keys"));
    }
    Ok(())
}

impl Change {
    pub(super) fn stage(&self, txn: &mut ConfigTxn, domain: &str) -> io::Result<()> {
        if !self.changed {
            return Ok(());
        }
        if let Some(state) = &self.state {
            txn.stage(
                path(domain),
                serde_json::to_vec(state)?,
                0o600,
                agent_owner(),
            )
        } else {
            txn.stage_removal(path(domain))
        }
    }

    pub(super) fn reload(&self, fs: &FsRoot, domain: &str) -> io::Result<Command> {
        let command = Command::new(CONTROL, CLI_TIMEOUT).args(["rediscover", domain]);
        if !self.managed() {
            return Ok(command);
        }
        let previous = export_allowed(&database(fs)?, domain)?;
        Ok(command.args(["dnssec", export_arg(previous), export_arg(self.export)]))
    }

    pub(super) fn managed(&self) -> bool {
        self.changed || self.state.is_some()
    }

    pub(super) fn receipt(&self, domain: &str) -> Result<Option<Receipt>, ConfigError> {
        self.state
            .as_ref()
            .map(|state| {
                let keys = state
                    .public_keys()
                    .map_err(|error| zone_error(domain, error))?;
                Ok(Receipt {
                    ds: keys[0].ds(domain),
                    next_at: state.next_at,
                    rollover_id: keys.get(2).map(PublicKey::rollover_id),
                })
            })
            .transpose()
    }
}

pub(super) async fn sync(
    fs: &FsRoot,
    domain: &str,
    export: bool,
    deadline: Instant,
) -> Result<Option<State>, ConfigError> {
    let fs = fs.clone();
    let name = domain.to_owned();
    spawn_blocking(move || {
        check_deadline(deadline)?;
        let state = read_state(&fs, &name).map_err(|error| zone_error(&name, error))?;
        sync_keys(&fs, &name, state.as_ref(), export).map_err(|error| zone_error(&name, error))?;
        Ok(state)
    })
    .await
    .map_err(ConfigError::from)?
}

fn sync_keys(fs: &FsRoot, domain: &str, state: Option<&State>, export: bool) -> io::Result<()> {
    let mut db = database(fs)?;
    let transaction = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(database_error)?;
    let existing = {
        let mut select = transaction.prepare(
            "SELECT flags, content, active, published FROM cryptokeys WHERE domain = ?1 ORDER BY id",
        ).map_err(database_error)?;
        let mut rows = select.query([domain]).map_err(database_error)?;
        let mut matched = 0;
        let keys = state.map_or(&[][..], |state| state.keys.as_slice());
        loop {
            let Some(row) = rows.next().map_err(database_error)? else {
                break matched == keys.len();
            };
            let flags: u16 = row.get(0).map_err(database_error)?;
            let content: Zeroizing<String> = Zeroizing::new(row.get(1).map_err(database_error)?);
            let active: bool = row.get(2).map_err(database_error)?;
            let published: bool = row.get(3).map_err(database_error)?;
            if keys.get(matched).is_none_or(|key| {
                key.flags != flags || key.isc != *content || !active || !published
            }) {
                break false;
            }
            matched += 1;
        }
    };
    if !existing {
        transaction
            .execute("DELETE FROM cryptokeys WHERE domain = ?1", [domain])
            .map_err(database_error)?;
        if let Some(state) = state {
            for key in &state.keys {
                transaction.execute(
                    "INSERT INTO cryptokeys(domain, flags, active, published, content) VALUES (?1, ?2, 1, 1, ?3)",
                    params![domain, key.flags, key.isc],
                ).map_err(database_error)?;
            }
        }
    }
    set_export_allowed(&transaction, domain, export)?;
    transaction.commit().map_err(database_error)
}

fn export_arg(enabled: bool) -> &'static str {
    if enabled { "export-on" } else { "export-off" }
}

fn export_allowed(db: &Connection, domain: &str) -> io::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM domainmetadata
         WHERE domain = ?1 COLLATE NOCASE AND kind = 'TSIG-ALLOW-AXFR' AND content = ?2)",
        params![domain, TRANSFER_KEY_NAME],
        |row| row.get(0),
    )
    .map_err(database_error)
}

fn set_export_allowed(
    transaction: &Transaction<'_>,
    domain: &str,
    enabled: bool,
) -> io::Result<()> {
    if export_allowed(transaction, domain)? == enabled {
        return Ok(());
    }
    let statement = if enabled {
        "INSERT INTO domainmetadata (domain, kind, content) VALUES (?1, 'TSIG-ALLOW-AXFR', ?2)"
    } else {
        "DELETE FROM domainmetadata
         WHERE domain = ?1 COLLATE NOCASE AND kind = 'TSIG-ALLOW-AXFR' AND content = ?2"
    };
    transaction
        .execute(statement, params![domain, TRANSFER_KEY_NAME])
        .map_err(database_error)?;
    Ok(())
}

pub(super) fn cluster_export_enabled() -> bool {
    std::env::var("LPANEL_DNS_CLUSTER_SIGNED").as_deref() == Ok("true")
}

pub(super) fn check_replica_metadata(fs: &FsRoot, domain: &str, new: bool) -> io::Result<()> {
    let conflicting: bool = database(fs)?
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM cryptokeys WHERE domain = ?1 COLLATE NOCASE)
                OR EXISTS(SELECT 1 FROM domainmetadata WHERE domain = ?1 COLLATE NOCASE
                    AND (kind != 'PRESIGNED' OR ?2))",
            params![domain, new],
            |row| row.get(0),
        )
        .map_err(database_error)?;
    if conflicting {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "DNS replica conflicts with local zone metadata",
        ));
    }
    Ok(())
}

pub(super) fn set_presigned(fs: &FsRoot, domain: &str, enabled: bool) -> io::Result<()> {
    let mut db = database(fs)?;
    let txn = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(database_error)?;
    let has_keys: bool = txn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM cryptokeys WHERE domain = ?1 COLLATE NOCASE)",
            [domain],
            |row| row.get(0),
        )
        .map_err(database_error)?;
    if has_keys {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "DNS replica conflicts with local signing keys",
        ));
    }
    let existing: (u32, u32) = txn
        .query_row(
            "SELECT count(*), count(CASE WHEN content = '1' THEN 1 END) FROM domainmetadata
            WHERE domain = ?1 AND kind = 'PRESIGNED'",
            [domain],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(database_error)?;
    if existing == if enabled { (1, 1) } else { (0, 0) } {
        return Ok(());
    }
    txn.execute(
        "DELETE FROM domainmetadata WHERE domain = ?1 AND kind = 'PRESIGNED'",
        [domain],
    )
    .map_err(database_error)?;
    if enabled {
        txn.execute(
            "INSERT INTO domainmetadata (domain, kind, content) VALUES (?1, 'PRESIGNED', '1')",
            [domain],
        )
        .map_err(database_error)?;
    }
    txn.commit().map_err(database_error)
}

pub(super) struct PublicKey {
    tag: u16,
    wire: [u8; 68],
}

impl Key {
    fn public_key(&self) -> io::Result<PublicKey> {
        let invalid = || io::Error::other("invalid PowerDNS ECDSA P-256 key");
        let mut lines = self.isc.lines();
        if !matches!(
            lines.next(),
            Some("Private-key-format: v1.2" | "Private-key-format: v1.3")
        ) || lines
            .next()
            .and_then(|line| line.strip_prefix("Algorithm: "))
            .and_then(|line| line.split_ascii_whitespace().next())
            != Some("13")
        {
            return Err(invalid());
        }
        let raw = Zeroizing::new(
            BASE64
                .decode(
                    lines
                        .next()
                        .and_then(|line| line.strip_prefix("PrivateKey: "))
                        .ok_or_else(invalid)?
                        .as_bytes(),
                )
                .map_err(|_| invalid())?,
        );
        if lines.next().is_some() || raw.len() != 32 {
            return Err(invalid());
        }
        let secret = SecretKey::from_slice(&raw).map_err(|_| invalid())?;
        let point = secret.public_key().to_encoded_point(false);
        let mut wire = [0; 68];
        wire[..2].copy_from_slice(&self.flags.to_be_bytes());
        wire[2..4].copy_from_slice(&[3, ALGORITHM]);
        wire[4..].copy_from_slice(&point.as_bytes()[1..]);
        Ok(PublicKey::from_wire(wire))
    }
}

impl PublicKey {
    pub(super) fn from_wire(wire: [u8; 68]) -> Self {
        let (words, _) = wire.as_chunks::<2>();
        let sum: u32 = words
            .iter()
            .map(|word| u32::from(u16::from_be_bytes(*word)))
            .sum();
        Self {
            tag: (sum + (sum >> 16)) as u16,
            wire,
        }
    }

    pub(super) fn ds(&self, domain: &str) -> String {
        let mut input = wire_owner(domain);
        input.extend_from_slice(&self.wire);
        format!(
            "{domain}. IN DS {} {ALGORITHM} 2 {}",
            self.tag,
            HEXUPPER.encode(digest(&SHA256, &input).as_ref())
        )
    }

    pub(super) fn rollover_id(&self) -> String {
        data_encoding::HEXLOWER.encode(digest(&SHA256, &self.wire).as_ref())
    }
}

pub(super) fn wire_owner(domain: &str) -> Vec<u8> {
    let mut owner = Vec::new();
    for label in domain.split('.') {
        owner.push(label.len() as u8);
        owner.extend_from_slice(label.as_bytes());
    }
    owner.push(0);
    owner
}

impl State {
    fn public_keys(&self) -> io::Result<Vec<PublicKey>> {
        let mut keys: Vec<PublicKey> = Vec::new();
        for key in &self.keys {
            let public = key.public_key()?;
            if keys.iter().any(|other| other.tag == public.tag) {
                return Err(io::Error::other("DNSSEC key tags collide"));
            }
            keys.push(public);
        }
        Ok(keys)
    }
}

pub(super) fn verify_export_keys(fs: &FsRoot, domain: &str, exported: &[String]) -> io::Result<()> {
    let Some(state) = read_state(fs, domain)? else {
        return Err(io::Error::other("no managed signing keys for DNS snapshot"));
    };
    let mut expected: Vec<_> = state
        .public_keys()?
        .iter()
        .map(|key| data_encoding::HEXLOWER.encode(&key.wire))
        .collect();
    let mut received: Vec<_> = exported
        .iter()
        .map(|key| key.to_ascii_lowercase())
        .collect();
    expected.sort_unstable();
    received.sort_unstable();
    if expected != received {
        return Err(io::Error::other(
            "DNS snapshot keys do not match the panel's signing keys",
        ));
    }
    Ok(())
}

pub(super) async fn verify(
    runner: &dyn CommandRunner,
    domain: &str,
    state: Option<&State>,
    serial: u32,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let keys = state
        .map(State::public_keys)
        .transpose()
        .map_err(|error| zone_error(domain, error))?
        .unwrap_or_default();
    verify_public(runner, domain, keys, serial, false, None, deadline).await
}

pub(super) async fn verify_public(
    runner: &dyn CommandRunner,
    domain: &str,
    keys: Vec<PublicKey>,
    serial: u32,
    recovering: bool,
    minimum_expiry: Option<u32>,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let fqdn = format!("{domain}.");
    let checks = if keys.is_empty() {
        &[rrsets::Probe::Dnskey][..]
    } else {
        &[
            rrsets::Probe::Dnskey,
            rrsets::Probe::Soa,
            rrsets::Probe::Denial,
        ]
    };
    for &probe in checks {
        let query = Command::new("/usr/bin/dig", CLI_TIMEOUT).args([
            "-r",
            "@127.0.0.1",
            &fqdn,
            probe.query(),
            "+tcp",
            "+norecurse",
            "+dnssec",
            "+tries=1",
            "+time=2",
            "+noall",
            "+comments",
            "+answer",
            "+authority",
            "+unknownformat",
        ]);
        let result = run_before_deadline(
            runner,
            &query,
            "PowerDNS authoritative DNSSEC query",
            deadline,
        )
        .await?;
        // Rollback reloads the backed-up snapshot. Check its signatures
        // cryptographically even if their validity windows have elapsed.
        let current_time = if recovering {
            None
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| zone_error(domain, io::Error::other("invalid DNSSEC system clock")))?;
            Some(now.as_secs() as u32)
        };
        if !std::str::from_utf8(&result.stdout).is_ok_and(|response| {
            rrsets::verify(response, domain, &keys, probe, serial, current_time)
                .is_some_and(|expires| minimum_expiry.is_none_or(|minimum| expires >= minimum))
        }) {
            return Err(zone_error(
                domain,
                io::Error::other(
                    "PowerDNS authoritative DNSSEC answer did not match the intended signing state",
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests;
