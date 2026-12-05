use std::{
    fs,
    future::Future,
    os::unix::fs::{MetadataExt, PermissionsExt},
    pin::Pin,
    process::Output,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use nix::unistd::{Gid, chown};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use serde_json::{Value, json};

use super::*;
use crate::{
    command::test_support::FakeRunner,
    config_txn::{ConfigGuard, recover},
    dns::{
        expected_serial,
        tests::{
            DOMAIN, LOADED, REDISCOVERED, apply_zone, fixture, params, records, result,
            service_gid, soa,
        },
    },
};

const HEADER: &str =
    ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr aa; QUERY: 1\n";

// Deterministic P-256 scalars are used only as test fixtures.
fn key(flags: u16, scalar: u8) -> Key {
    let mut bytes = [0; 32];
    bytes[31] = scalar;
    Key {
        flags,
        isc: format!(
            "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}",
            BASE64.encode(&bytes)
        ),
    }
}

fn generated(flags: u16, scalar: u8) -> io::Result<Output> {
    result(
        &format!("Flags: {flags}\n{}\n\n", key(flags, scalar).isc),
        0,
    )
}

const OWNER_WIRE: &[u8] = b"\x08customer\x07example\0";
const SOA_WIRE_NAMES: &[u8] =
    b"\x03ns1\x03dns\x07example\x03net\0\x0ahostmaster\x08customer\x07example\0";
const DENIAL_WIRE: &[u8] = b"\x03WWW\x08customer\x07example\0\x00\x07\x62\x00\x00\x00\x00\x03\x80";
const ANSWER: &str = ";; ANSWER SECTION:\n";
const AUTHORITY: &str = ";; AUTHORITY SECTION:\n";

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32
}

fn wire_record(kind: u16, ttl: u32, rdata: &[u8]) -> String {
    // dig +unknownformat emits CLASS/TYPE numbers and can split the hex.
    let hex = HEXUPPER.encode(rdata);
    let hex = hex
        .as_bytes()
        .chunks(56)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "CUSTOMER.example.\t{ttl}\tCLASS1\tTYPE{kind}\t\\# {} {hex}\n",
        rdata.len()
    )
}

fn soa_wire(serial: u32) -> Vec<u8> {
    let mut wire = SOA_WIRE_NAMES.to_vec();
    for value in [serial, 3600, 600, 1_209_600, 300] {
        wire.extend_from_slice(&value.to_be_bytes());
    }
    wire
}

fn unsigned_dnskey_answer(serial: u32) -> io::Result<Output> {
    result(
        &format!(
            "{HEADER}{AUTHORITY}{}",
            wire_record(6, 300, &soa_wire(serial))
        ),
        0,
    )
}

fn signed_rrset(
    kind: u16,
    rdatas: &[&[u8]],
    keys: &[Key],
    (starts, expires): (u32, u32),
) -> String {
    let rng = SystemRandom::new();
    let mut order = rdatas.to_vec();
    order.sort_unstable();
    let mut response: String = rdatas
        .iter()
        .rev()
        .map(|rdata| {
            let mut shown = rdata.to_vec();
            if kind == 6 {
                shown[..SOA_WIRE_NAMES.len()].make_ascii_uppercase();
            }
            wire_record(kind, 290, &shown)
        })
        .collect();

    for key in keys {
        let public = key.public_key().unwrap();
        let raw = BASE64
            .decode(key.isc.rsplit_once(": ").unwrap().1.as_bytes())
            .unwrap();
        let point = [&[4], &public.wire[4..]].concat();
        let signer = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &raw,
            &point,
            &rng,
        )
        .unwrap();
        let mut header = kind.to_be_bytes().to_vec();
        header.extend_from_slice(&[13, 2, 0, 0, 1, 44]);
        header.extend_from_slice(&expires.to_be_bytes());
        header.extend_from_slice(&starts.to_be_bytes());
        header.extend_from_slice(&public.tag.to_be_bytes());

        let mut message = [&header, OWNER_WIRE].concat();
        for data in &order {
            message.extend_from_slice(OWNER_WIRE);
            message.extend_from_slice(&kind.to_be_bytes());
            message.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
            message.extend_from_slice(&(data.len() as u16).to_be_bytes());
            message.extend_from_slice(data);
        }
        let signature = signer.sign(&rng, &message).unwrap();
        header.extend_from_slice(&OWNER_WIRE.to_ascii_uppercase());
        header.extend_from_slice(signature.as_ref());
        response.push_str(&wire_record(46, 290, &header));
    }

    response
}

fn signed_responses(serial: u32, signing_keys: &[Key], validity: (u32, u32)) -> [String; 3] {
    let keys: Vec<_> = signing_keys
        .iter()
        .map(|key| key.public_key().unwrap())
        .collect();
    let dnskeys: Vec<_> = keys.iter().map(|key| key.wire.as_slice()).collect();
    let soa = signed_rrset(6, &[&soa_wire(serial)], &signing_keys[1..], validity);
    [
        format!(
            "{HEADER}{ANSWER}{}",
            signed_rrset(48, &dnskeys, &signing_keys[..1], validity)
        ),
        format!("{HEADER}{ANSWER}{soa}"),
        format!(
            "{HEADER}{AUTHORITY}{soa}{}",
            signed_rrset(47, &[DENIAL_WIRE], &signing_keys[1..], validity)
        ),
    ]
}

fn signed_answers(serial: u32, keys: &[Key]) -> [io::Result<Output>; 3] {
    let now = now();
    signed_responses(serial, keys, (now.wrapping_sub(600), now.wrapping_add(600)))
        .map(|response| result(&response, 0))
}

pub(in crate::dns) fn replica_signed_responses(serial: u32, validity: (u32, u32)) -> [String; 3] {
    signed_responses(serial, &[key(KSK, 1), key(ZSK, 2), key(ZSK, 3)], validity)
}

fn corrupt_signature(response: &str) -> String {
    // Change only the last nibble of the last RRSIG. Leave its tag and size intact.
    let response = response.trim_end();
    let (prefix, last) = response.split_at(response.len() - 1);
    format!("{prefix}{}\n", if last == "0" { "1" } else { "0" })
}

#[test]
fn verifies_each_rrset_and_rejects_corrupt_stale_or_future_signatures() {
    use rrsets::Probe;

    // A validity window that crosses the 32-bit DNSSEC timestamp wrap.
    let now = 100;
    let signing_keys = [key(KSK, 1), key(ZSK, 2), key(ZSK, 3)];
    let keys: Vec<_> = signing_keys
        .iter()
        .map(|key| key.public_key().unwrap())
        .collect();
    let valid = signed_responses(42, &signing_keys, (u32::MAX - 200, 300));
    let expired = signed_responses(42, &signing_keys, (1, 99));
    let future = signed_responses(42, &signing_keys, (101, 700));
    for (index, probe) in [Probe::Dnskey, Probe::Soa, Probe::Denial]
        .into_iter()
        .enumerate()
    {
        let verify =
            |response, time| rrsets::verify(response, DOMAIN, &keys, probe, 42, time).is_some();
        let corrupt = corrupt_signature(&valid[index]);
        assert!(verify(&valid[index], Some(now)), "valid {}", probe.query());
        assert!(!verify(&corrupt, Some(now)), "corrupt {}", probe.query());
        assert!(
            !verify(&expired[index], Some(now)),
            "expired {}",
            probe.query()
        );
        assert!(
            !verify(&future[index], Some(now)),
            "future {}",
            probe.query()
        );
        assert!(verify(&expired[index], None), "restored {}", probe.query());
        assert!(
            !verify(&corrupt, None),
            "corrupt restoration {}",
            probe.query()
        );
    }
    let soa_with_changed_retry = valid[1].replacen("00000258", "00000259", 1);
    assert_ne!(soa_with_changed_retry, valid[1]);
    assert!(
        rrsets::verify(
            &soa_with_changed_retry,
            DOMAIN,
            &keys,
            Probe::Soa,
            42,
            Some(now)
        )
        .is_none()
    );

    let next_name_with_changed_case = valid[2].replacen("03575757", "03775757", 1);
    assert_ne!(next_name_with_changed_case, valid[2]);
    assert!(
        rrsets::verify(
            &next_name_with_changed_case,
            DOMAIN,
            &keys,
            Probe::Denial,
            42,
            Some(now)
        )
        .is_none()
    );
    let denial_in_answer = valid[2].replace(AUTHORITY, ANSWER);
    assert!(
        rrsets::verify(
            &denial_in_answer,
            DOMAIN,
            &keys,
            Probe::Denial,
            42,
            Some(now)
        )
        .is_none()
    );
}

fn apply_answers(serial: u32) -> [io::Result<Output>; 5] {
    [
        result("checked", 0),
        result(REDISCOVERED, 0),
        result(LOADED, 0),
        result("0", 0),
        soa(serial),
    ]
}

fn prepare_storage(fs_root: &FsRoot) {
    let keys = fs_root.system_path(KEYS);
    fs::create_dir(&keys).unwrap();
    fs::set_permissions(keys, fs::Permissions::from_mode(0o700)).unwrap();
    let database = fs_root.system_path(DIRECTORY).join(DATABASE);
    let db = Connection::open(&database).unwrap();
    db.execute_batch(
        "CREATE TABLE cryptokeys (id INTEGER PRIMARY KEY, domain VARCHAR(255) COLLATE NOCASE,
           flags INTEGER NOT NULL, active BOOL, published BOOL DEFAULT 1, content TEXT);
         CREATE TABLE domainmetadata (domain TEXT, kind TEXT, content TEXT);
         INSERT INTO cryptokeys (domain, flags, active, content) VALUES ('unrelated.example', 257, 1, 'other');",
    ).unwrap();
    if agent_owner().gid != service_gid() {
        chown(&database, None, Some(Gid::from_raw(service_gid()))).unwrap();
    }
    fs::set_permissions(database, fs::Permissions::from_mode(FILE_MODE)).unwrap();
}

fn key_count(fs_root: &FsRoot, domain: &str) -> u32 {
    database(fs_root)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM cryptokeys WHERE domain = ?1",
            [domain],
            |row| row.get(0),
        )
        .unwrap()
}

fn make_rollover_due(fs_root: &FsRoot) {
    let mut state = read_state(fs_root, DOMAIN).unwrap().unwrap();
    state.next_at = 1;
    let bytes = serde_json::to_vec(&state).unwrap();
    fs_root
        .write_atomic(path(DOMAIN), &bytes, 0o600, agent_owner())
        .unwrap();
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[tokio::test]
async fn signs_rolls_over_the_zsk_and_waits_for_ds_withdrawal() {
    let (_root, ops, runner) = fixture(
        [
            result("PONG", 0),
            result("PONG", 0),
            generated(KSK, 1),
            generated(ZSK, 2),
        ]
        .into_iter()
        .chain(apply_answers(1))
        .chain(signed_answers(1, &[key(KSK, 1), key(ZSK, 2)]))
        .chain([result("PONG", 0), generated(ZSK, 3)])
        .chain(apply_answers(2))
        .chain(signed_answers(2, &[key(KSK, 1), key(ZSK, 2), key(ZSK, 3)]))
        .chain((0..3).flat_map(|_| {
            [result("PONG", 0)]
                .into_iter()
                .chain(apply_answers(2))
                .chain(signed_answers(2, &[key(KSK, 1), key(ZSK, 2), key(ZSK, 3)]))
        }))
        .chain([result("PONG", 0)])
        .chain(apply_answers(3))
        .chain(signed_answers(3, &[key(KSK, 1), key(ZSK, 3)]))
        .chain([result("PONG", 0), result("PONG", 0)])
        .chain(apply_answers(3))
        .chain(signed_answers(3, &[key(KSK, 1), key(ZSK, 3)]))
        .chain([result("PONG", 0)])
        .chain(apply_answers(4))
        .chain([unsigned_dnskey_answer(4)]),
    );
    prepare_storage(&ops.fs);
    let mut request = params(records("192.0.2.10"));
    request.insert(
        "dnssec".into(),
        json!({"action": "complete_rollover", "rollover_id": "0".repeat(64)}),
    );
    assert!(
        apply_zone(&ops, &request, deadline())
            .await
            .unwrap_err()
            .message
            .contains("missing DNSSEC signing state")
    );
    request.insert("dnssec".into(), json!({"action":"enable"}));

    let enabled = apply_zone(&ops, &request, deadline()).await.unwrap();
    assert_eq!(enabled["serial"], 1);
    assert_eq!(
        enabled["dnssec"]["ds"],
        "customer.example. IN DS 27578 13 2 AEDFD262A718BF11021416A72949D128D679F01F6EB558888827A0752712BD73"
    );
    assert_eq!(key_count(&ops.fs, DOMAIN), 2);
    assert_eq!(
        ops.fs
            .open_trusted_file(&path(DOMAIN), 0o177)
            .unwrap()
            .metadata()
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    assert!(enabled["dnssec"]["next_at"].as_u64().unwrap() > ROTATION);

    make_rollover_due(&ops.fs);
    let overlap = apply_zone(&ops, &request, deadline()).await.unwrap();
    assert_eq!(overlap["serial"], 2);
    assert_eq!(overlap["dnssec"]["ds"], enabled["dnssec"]["ds"]);
    assert_eq!(key_count(&ops.fs, DOMAIN), 3);

    let completion = json!({
        "action": "complete_rollover",
        "rollover_id": overlap["dnssec"]["rollover_id"].as_str().unwrap(),
    });
    request.insert("dnssec".into(), completion.clone());
    assert_eq!(
        apply_zone(&ops, &request, deadline()).await.unwrap(),
        overlap
    );

    make_rollover_due(&ops.fs);
    for action in [
        json!({"action": "enable"}),
        json!({"action": "complete_rollover", "rollover_id": "0".repeat(64)}),
    ] {
        request.insert("dnssec".into(), action);
        let still_dual = apply_zone(&ops, &request, deadline()).await.unwrap();
        assert_eq!(still_dual["serial"], 2);
        assert_eq!(
            still_dual["dnssec"]["rollover_id"],
            overlap["dnssec"]["rollover_id"]
        );
        assert_eq!(key_count(&ops.fs, DOMAIN), 3);
    }
    request.insert("dnssec".into(), completion);
    let rotated = apply_zone(&ops, &request, deadline()).await.unwrap();
    assert_eq!(rotated["serial"], 3);
    assert_eq!(rotated["dnssec"]["ds"], enabled["dnssec"]["ds"]);
    assert!(rotated["dnssec"].get("rollover_id").is_none());
    assert!(
        rotated["dnssec"]["next_at"].as_u64().unwrap()
            > overlap["dnssec"]["next_at"].as_u64().unwrap()
    );

    let wait_until = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + OVERLAP;
    let mut withdrawal = params(Value::Null);
    withdrawal.insert(
        "dnssec".into(),
        json!({"action":"disable","after":wait_until}),
    );
    assert!(
        apply_zone(&ops, &withdrawal, deadline())
            .await
            .unwrap_err()
            .message
            .contains("DS withdrawal")
    );
    request.insert(
        "dnssec".into(),
        json!({"action":"disable","after":wait_until}),
    );
    let waiting = apply_zone(&ops, &request, deadline()).await.unwrap();
    assert_eq!(waiting, rotated);
    assert_eq!(key_count(&ops.fs, DOMAIN), 2);

    request.insert("dnssec".into(), json!({"action":"disable","after":1}));
    let disabled = apply_zone(&ops, &request, deadline()).await.unwrap();
    assert_eq!(disabled, json!({"serial":4}));
    assert_eq!(key_count(&ops.fs, DOMAIN), 0);
    assert!(read_state(&ops.fs, DOMAIN).unwrap().is_none());
    assert_eq!(key_count(&ops.fs, "unrelated.example"), 1);
    assert_eq!(
        runner
            .calls()
            .iter()
            .filter(|call| call
                .args
                .first()
                .is_some_and(|arg| arg == "generate-zone-key"))
            .count(),
        3
    );
}

#[tokio::test]
async fn failed_live_verification_restores_the_zone_and_metadata() {
    let now = now();
    let [dnskey, _, _] = signed_responses(
        2,
        &[key(KSK, 1), key(ZSK, 2)],
        (now.wrapping_sub(60), now.wrapping_add(60)),
    );
    let (_root, ops, _) = fixture(
        [result("PONG", 0)]
            .into_iter()
            .chain(apply_answers(1))
            .chain([result("PONG", 0), generated(KSK, 1), generated(ZSK, 2)])
            .chain(apply_answers(2))
            .chain([result(&corrupt_signature(&dnskey), 0)])
            .chain(apply_answers(1).into_iter().skip(1))
            .chain([unsigned_dnskey_answer(1)]),
    );
    prepare_storage(&ops.fs);
    let mut request = params(records("192.0.2.10"));
    assert!(apply_zone(&ops, &request, deadline()).await.is_ok());
    request.insert("dnssec".into(), json!({"action":"enable"}));

    let failure = apply_zone(&ops, &request, deadline()).await.unwrap_err();
    assert!(failure.message.contains("DNSSEC answer"), "{failure:?}");
    assert_eq!(expected_serial(&ops.fs, DOMAIN).unwrap(), Some(1));
    assert_eq!(key_count(&ops.fs, DOMAIN), 0);
    assert!(read_state(&ops.fs, DOMAIN).unwrap().is_none());
    assert!(ops.fs.journals().unwrap().is_empty());
}

struct ExportPermissionProbe {
    fs: FsRoot,
    previous: bool,
    purges: AtomicUsize,
    commands: FakeRunner,
}

impl CommandRunner for ExportPermissionProbe {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command.args.first().is_some_and(|arg| arg == "purge") {
                let rollback = self.purges.fetch_add(1, Ordering::Relaxed) == 1;
                assert_eq!(
                    export_allowed(&database(&self.fs)?, DOMAIN)?,
                    self.previous == rollback
                );
            }
            self.commands.run(command).await
        })
    }
}

#[tokio::test]
async fn failed_signed_apply_restores_the_previous_export_permission() {
    for previous in [false, true] {
        let (_root, ops, _) = fixture(
            [result("PONG", 0), generated(KSK, 1), generated(ZSK, 2)]
                .into_iter()
                .chain(apply_answers(1))
                .chain(signed_answers(1, &[key(KSK, 1), key(ZSK, 2)])),
        );
        prepare_storage(&ops.fs);
        let mut request = params(records("192.0.2.10"));
        request.insert("dnssec".into(), json!({"action":"enable"}));
        apply_zone(&ops, &request, deadline()).await.unwrap();
        {
            let mut db = database(&ops.fs).unwrap();
            let transaction = db.transaction().unwrap();
            set_export_allowed(&transaction, DOMAIN, previous).unwrap();
            transaction
                .execute(
                    "INSERT INTO domainmetadata VALUES (?1, 'TSIG-ALLOW-AXFR', 'operator-key')",
                    [DOMAIN],
                )
                .unwrap();
            transaction.commit().unwrap();
        }

        let runner = ExportPermissionProbe {
            fs: ops.fs.clone(),
            previous,
            purges: AtomicUsize::new(0),
            commands: FakeRunner::new(
                apply_answers(99)
                    .into_iter()
                    .chain(apply_answers(1).into_iter().skip(1))
                    .chain(signed_answers(1, &[key(KSK, 1), key(ZSK, 2)])),
            ),
        };
        let deadline = deadline();
        let guard = ConfigGuard::acquire(&ops.fs, &runner, deadline, &ops.recovery)
            .await
            .unwrap();
        let signing = Change {
            state: read_state(&ops.fs, DOMAIN).unwrap(),
            changed: false,
            export: !previous,
        };
        let (_, zone, _) =
            lpanel_proto::validate::dns::params(&params(records("192.0.2.11"))).unwrap();
        let txn = crate::dns::prepare(&ops.fs, DOMAIN, zone, service_gid(), Some(&signing))
            .unwrap()
            .unwrap();
        assert!(
            txn.apply_locked(&guard, &runner, deadline, &ops.recovery)
                .await
                .is_err()
        );
        assert_eq!(runner.purges.load(Ordering::Relaxed), 2);
        assert_eq!(expected_serial(&ops.fs, DOMAIN).unwrap(), Some(1));
        assert_eq!(key_count(&ops.fs, DOMAIN), 2);
        let db = database(&ops.fs).unwrap();
        assert_eq!(export_allowed(&db, DOMAIN).unwrap(), previous);
        assert!(
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM domainmetadata
             WHERE domain = ?1 AND kind = 'TSIG-ALLOW-AXFR' AND content = 'operator-key')",
                [DOMAIN],
                |row| row.get::<_, bool>(0),
            )
            .unwrap()
        );
        assert!(ops.fs.journals().unwrap().is_empty());
    }
}

fn leave_hot_journal(db_path: &Path) {
    let journal = db_path.with_file_name(format!("{DATABASE}-journal"));
    let mut connection = Connection::open(db_path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE ballast (bytes BLOB);
         INSERT INTO ballast SELECT randomblob(262144);
         PRAGMA cache_size=1;",
        )
        .unwrap();
    let transaction = connection.transaction().unwrap();
    transaction
        .execute_batch(
            "UPDATE cryptokeys SET active = 0;
         UPDATE ballast SET bytes = randomblob(262144);",
        )
        .unwrap();
    // Cache spill writes dirty pages and a usable rollback journal before
    // commit. Recreate that on-disk image without killing a test process.
    let interrupted_db = fs::read(db_path).unwrap();
    let interrupted_journal = fs::read(&journal).unwrap();
    transaction.rollback().unwrap();
    drop(connection);
    fs::write(db_path, interrupted_db).unwrap();
    fs::write(journal, interrupted_journal).unwrap();
}

struct RecoveryRunner {
    db_path: PathBuf,
    commands: FakeRunner,
}

impl CommandRunner for RecoveryRunner {
    fn run<'a>(
        &'a self,
        command: &'a Command,
    ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
        Box::pin(async move {
            if command.args == ["rediscover"] || command.args == ["start", "--", "pdns.service"] {
                // Observe the database as a daemon that cannot recover a hot
                // journal. The root writer must already have reconciled it.
                assert_eq!(read_only_key_count(&self.db_path, DOMAIN).unwrap(), 0);
                let db =
                    Connection::open_with_flags(&self.db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                        .unwrap();
                assert!(!export_allowed(&db, DOMAIN).unwrap());
            }
            self.commands.run(command).await
        })
    }
}

fn read_only_key_count(db_path: &Path, domain: &str) -> rusqlite::Result<u32> {
    Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?.query_row(
        "SELECT count(*) FROM cryptokeys WHERE domain = ?1",
        [domain],
        |row| row.get(0),
    )
}

#[tokio::test]
async fn startup_reconciles_hot_metadata_before_restarting_powerdns() {
    let (_root, ops, _) = fixture(
        [result("PONG", 0)]
            .into_iter()
            .chain(apply_answers(1))
            .chain([result("PONG", 0), generated(KSK, 1), generated(ZSK, 2)])
            .chain(apply_answers(2))
            .chain([
                unsigned_dnskey_answer(2),
                result("PowerDNS socket unavailable", 1),
                result("PowerDNS start failed", 1),
            ]),
    );
    prepare_storage(&ops.fs);
    let mut request = params(records("192.0.2.10"));
    apply_zone(&ops, &request, deadline()).await.unwrap();
    request.insert("dnssec".into(), json!({"action":"enable"}));
    apply_zone(&ops, &request, deadline()).await.unwrap_err();
    assert_eq!(ops.fs.journals().unwrap().len(), 1);

    // Model interruption during a candidate key update while the Lpanel
    // journal still has the previous unsigned zone for recovery.
    let candidate = State {
        keys: vec![key(KSK, 1), key(ZSK, 2)],
        next_at: 1,
    };
    sync_keys(&ops.fs, DOMAIN, Some(&candidate), true).unwrap();
    let db_path = ops.fs.system_path(DIRECTORY).join(DATABASE);
    leave_hot_journal(&db_path);
    assert_eq!(
        read_only_key_count(&db_path, DOMAIN)
            .unwrap_err()
            .sqlite_error()
            .unwrap()
            .extended_code,
        rusqlite::ffi::SQLITE_READONLY_ROLLBACK,
    );

    let runner = Arc::new(RecoveryRunner {
        db_path,
        commands: FakeRunner::new(
            [result("PowerDNS socket unavailable", 1), result("", 0)]
                .into_iter()
                .chain(apply_answers(1).into_iter().skip(1))
                .chain([unsigned_dnskey_answer(1)]),
        ),
    });
    let report = recover(ops.fs.clone(), runner.clone()).await;
    assert!(report.service_errors.is_empty(), "{report:?}");
    let calls = runner.commands.calls();
    assert_eq!(calls[0].args, ["rediscover"]);
    assert_eq!(calls[1].program, "/usr/bin/systemctl");
    assert_eq!(calls[1].args, ["start", "--", "pdns.service"]);
    assert_eq!(calls[2].args, ["rediscover"]);
    assert_eq!(expected_serial(&ops.fs, DOMAIN).unwrap(), Some(1));
    assert_eq!(
        read_only_key_count(&runner.db_path, "unrelated.example").unwrap(),
        1
    );
    assert!(ops.fs.journals().unwrap().is_empty());
}
