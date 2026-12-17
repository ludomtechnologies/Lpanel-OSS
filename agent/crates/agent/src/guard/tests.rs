use std::{
    fs::FileTimes,
    num::NonZeroU64,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    sync::Arc,
};

use lpanel_proto::validate::GuardListKind;
use nix::unistd::{getegid, geteuid};

use super::*;
use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth, dispatch_with_context};

pub(super) const FIXTURE: &[u8] = b"GIF89a inert <?php marker";
const DETECT_ONLY_FIXTURE: &[u8] = b"<?php /* Inert Guard test token: system($_GET['example']) */";
const SCAN_ID: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn capture_detects_a_waiting_writer_without_signaling_the_agent() {
    use std::{fs::File, os::unix::fs::OpenOptionsExt, thread};

    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/writer.php");
    fs::write(&path, FIXTURE).unwrap();
    let dir = File::open(path.parent().unwrap()).unwrap();
    let name = path.file_name().unwrap();
    let file = files::fingerprint(&dir, name).unwrap();
    let lease = files::capture_preflight(&dir, name, file, Instant::now() + Duration::from_secs(1))
        .unwrap();
    let retry = path.clone();
    let error = thread::spawn(move || {
        File::options()
            .write(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(retry)
            .unwrap_err()
    })
    .join()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(lease.check().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    drop(lease);
    assert!(File::options().write(true).open(path).is_ok());
}

pub(super) struct Fixture {
    root: tempfile::TempDir,
    pub(super) ops: Operations,
    owner: Owner,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let owner = Owner {
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
        };
        fs::create_dir(root.path().join("etc")).unwrap();
        fs::write(root.path().join("etc/passwd"), "").unwrap();
        let state = Path::new("/var/lib/lpanel-agent/accounts");
        fs.private_directory(state).unwrap();
        for user in ["alice", "bobby"] {
            fs::create_dir_all(root.path().join("home").join(user).join("public")).unwrap();
            fs.write_atomic(
                state.join(format!("{user}.json")),
                &serde_json::to_vec(&json!({
                    "disk_mb": null,
                    "state": { "phase": "ready", "owner": owner, "suspended": false, "quota_enforced": false },
                })).unwrap(),
                0o600,
                owner,
            ).unwrap();
        }
        let ops = Operations::new(fs, Arc::new(FakeRunner::new([])), RecoveryHealth::default());
        Self { root, ops, owner }
    }

    pub(super) fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path)
    }

    pub(super) async fn call(&self, op: &str, mut params: Value) -> Value {
        if let Some(fields) = params.as_object_mut()
            && op != "guard.audit"
            && !fields.contains_key("account_id")
            && let Some(user) = fields.get("user").and_then(Value::as_str)
        {
            fields.insert(
                "account_id".into(),
                json!(if user == "bobby" { 2 } else { 1 }),
            );
        }
        let request =
            serde_json::to_vec(&json!({"id":"guard-test", "op": op, "params": params})).unwrap();
        let reply = dispatch_with_context(
            &request,
            Instant::now() + Duration::from_secs(10),
            &self.ops,
        )
        .await;
        serde_json::to_value(reply).unwrap()
    }

    pub(super) async fn scan(&self, user: &str, quarantine: &[&str]) -> Value {
        let mut start = true;
        let scan_id = store::new_id().unwrap();
        loop {
            let response = self
                .call(
                    "guard.scan",
                    json!({"user":user,"scan_id":scan_id,"quarantine":quarantine,"start":start}),
                )
                .await;
            assert_eq!(response["ok"], true, "{response}");
            start = false;
            if response["result"]["complete"] == true {
                return response["result"].clone();
            }
        }
    }

    pub(super) fn store(&self) -> Store<'_> {
        let home = files::home(&self.ops.fs, "alice", self.owner).unwrap();
        Store::account(&self.ops.fs, "alice", NonZeroU64::new(1).unwrap(), &home).unwrap()
    }

    fn store_path(&self) -> PathBuf {
        self.root
            .path()
            .join(self.store().path().strip_prefix("/").unwrap())
    }

    pub(super) async fn findings(&self, user: &str) -> Value {
        let response = self.call("guard.list", json!({"user":user})).await;
        assert_eq!(response["ok"], true, "{response}");
        response["result"]["items"].clone()
    }

    fn stage_capture(&self, store: &Store<'_>, finding: &mut Finding, path: &Path) -> PathBuf {
        finding.source_parent =
            Some(files::identity(&File::open(path.parent().unwrap()).unwrap()).unwrap());
        finding.status = Status::Capturing;
        store.save(finding).unwrap();
        let private = self.store_path();
        fs::write(private.join(format!("{}.payload", finding.id)), FIXTURE).unwrap();
        private.join(format!("{}.captured", finding.id))
    }
}

#[tokio::test]
async fn automatic_quarantine_finding_uses_the_previous_release_format() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/rollback.php");
    fs::write(&path, FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    let store = fixture.store();
    let [finding] = store.records().unwrap().try_into().unwrap();
    let persisted: Value = serde_json::from_slice(
        &fs::read(fixture.store_path().join(format!("{}.json", finding.id))).unwrap(),
    )
    .unwrap();
    let fields: HashSet<&str> = persisted
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        HashSet::from([
            "acl_verified",
            "changed_at",
            "detected_at",
            "detections",
            "file",
            "id",
            "relative",
            "severity",
            "sha256",
            "source_parent",
            "status",
        ])
    );
    assert_eq!(persisted["status"], "quarantined");
    store.allow(&finding, GuardListKind::Path).unwrap();
    let restored = fixture
        .call("guard.restore", json!({"user": "alice", "id": finding.id}))
        .await;
    assert_eq!(restored["result"]["status"], "restored", "{restored}");
    assert_eq!(fs::read(path).unwrap(), FIXTURE);
}

#[tokio::test]
async fn automatic_quarantine_requires_a_writable_audit_queue() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/unrecorded.php");
    fs::write(&path, FIXTURE).unwrap();
    let audit = fixture.path("var/lib/lpanel-agent/guard-quarantine-audit");
    fs::write(&audit, b"unavailable queue").unwrap();

    let report = fixture.scan("alice", &["medium"]).await;
    assert_eq!(report["errors"], 1);
    assert_eq!(fs::read(&path).unwrap(), FIXTURE);
    assert_eq!(fixture.findings("alice").await[0]["status"], "detected");

    fs::remove_file(audit).unwrap();
    fixture.scan("alice", &["medium"]).await;
    assert!(!path.exists());
    let pending = fixture.call("guard.audit", json!({})).await;
    assert_eq!(
        pending["result"]["event"]["path"],
        "/home/alice/public/unrecorded.php"
    );
}

#[tokio::test]
async fn audit_acknowledgment_finishes_an_interrupted_capture_decision() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/interrupted.php");
    fs::write(&path, FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    let store = fixture.store();
    let [mut finding] = store.records().unwrap().try_into().unwrap();

    // Recreate the filesystem state after the audit commits but before the
    // finding state and removal of the verified original are published.
    let captured = fixture
        .store_path()
        .join(format!("{}.captured", finding.id));
    fs::write(&captured, FIXTURE).unwrap();
    finding.acl_verified = false;
    finding.status = Status::Conflict;
    store.save(&finding).unwrap();
    // Receipts from earlier releases are stored directly under the queue root.
    let queue = fixture.path("var/lib/lpanel-agent/guard-quarantine-audit");
    let filename = format!("{}.json", finding.id);
    fs::rename(queue.join("alice").join(&filename), queue.join(&filename)).unwrap();

    // There is no current home or incarnation to resolve when delivering this event.
    fs::rename(fixture.path("home/alice"), fixture.path("archived-home")).unwrap();
    let event = fixture.call("guard.audit", json!({})).await;
    assert_eq!(event["result"]["event"]["id"], finding.id);
    let ack = fixture
        .call("guard.audit", json!({"ack": finding.id}))
        .await;
    assert_eq!(ack["ok"], true, "{ack}");
    let recovered = store.read(&finding.id).unwrap();
    assert_eq!(recovered.status, Status::Quarantined);
    assert_eq!(store.read_payload(&recovered).unwrap(), FIXTURE);
    assert!(!captured.exists());
    let empty = fixture.call("guard.audit", json!({})).await;
    assert_eq!(empty["result"]["event"], Value::Null);
}

#[tokio::test]
async fn quarantine_audit_rotates_past_a_busy_account() {
    let fixture = Fixture::new();
    for user in ["alice", "bobby"] {
        fs::write(
            fixture.path(&format!("home/{user}/public/busy.php")),
            FIXTURE,
        )
        .unwrap();
        fixture.scan(user, &["medium"]).await;
    }
    let alice_lock = fixture
        .ops
        .try_lock_account_database("alice")
        .unwrap()
        .unwrap();

    let alice = fixture.call("guard.audit", json!({})).await;
    let alice = &alice["result"]["event"];
    assert_eq!(alice["user"], "alice");
    let alice_ack = json!({"user": "alice", "ack": alice["id"]});
    let ack = fixture.call("guard.audit", alice_ack.clone()).await;
    assert_eq!(ack["error"]["code"], "conflict", "{ack}");

    let bobby = fixture.call("guard.audit", json!({})).await;
    let bobby = &bobby["result"]["event"];
    assert_eq!(bobby["user"], "bobby");
    let ack = fixture
        .call("guard.audit", json!({"ack": bobby["id"]}))
        .await;
    assert_eq!(ack["ok"], true, "{ack}");

    drop(alice_lock);
    let retry = fixture.call("guard.audit", json!({})).await;
    assert_eq!(&retry["result"]["event"], alice);
    let ack = fixture.call("guard.audit", alice_ack).await;
    assert_eq!(ack["ok"], true, "{ack}");
    assert_eq!(
        fixture.call("guard.audit", json!({})).await["result"]["event"],
        Value::Null
    );
}

#[tokio::test]
async fn audit_queue_capacity_only_defers_quarantine_for_the_full_account() {
    let fixture = Fixture::new();
    let scope = "/var/lib/lpanel-agent/guard-quarantine-audit/alice";
    fixture
        .ops
        .fs
        .durable_private_directory(Path::new(scope))
        .unwrap();
    let queue = fixture.path(scope.trim_start_matches('/'));
    for number in 0..store::MAX_ACCOUNT_AUDITS {
        fs::write(queue.join(format!("{number:032x}.json")), b"{}\n").unwrap();
    }
    let alice = fixture.path("home/alice/public/retained.php");
    let bobby = fixture.path("home/bobby/public/quarantined.php");
    for path in [&alice, &bobby] {
        fs::write(path, FIXTURE).unwrap();
    }

    let report = fixture.scan("alice", &["medium"]).await;
    assert_eq!(report["errors"], 1);
    assert!(alice.exists());
    let report = fixture.scan("bobby", &["medium"]).await;
    assert_eq!(report["errors"], 0);
    assert!(!bobby.exists());
    assert_eq!(
        fs::read_dir(queue).unwrap().count(),
        store::MAX_ACCOUNT_AUDITS
    );
}

#[tokio::test]
async fn account_requests_bypass_retention_lock_and_guard_saturation_leaves_other_ops_available() {
    let fixture = Arc::new(Fixture::new());
    let retention = fixture.ops.guard.prune.lock().await;
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(2),
            fixture.call("guard.list", json!({"user":"bobby"}))
        )
        .await
        .unwrap()["ok"],
        true
    );
    tokio::time::timeout(Duration::from_secs(2), fixture.scan("bobby", &[]))
        .await
        .unwrap();
    drop(retention);

    let account = fixture
        .ops
        .lock_account_database("alice", Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let requests: Vec<_> = (0..fixture.ops.guard_slots.available_permits())
        .map(|_| {
            let fixture = fixture.clone();
            tokio::spawn(async move { fixture.call("guard.list", json!({"user":"alice"})).await })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.ops.guard_slots.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        fixture.call("guard.list", json!({"user":"alice"})).await["error"]["code"],
        "conflict"
    );
    assert_eq!(fixture.call("system.ping", json!({})).await["ok"], true);
    drop(account);
    for request in requests {
        assert_eq!(request.await.unwrap()["ok"], true);
    }
}

#[tokio::test]
async fn a_leased_file_is_skipped_while_another_account_quarantines() {
    use nix::{errno::Errno, libc};
    use std::os::fd::AsRawFd;

    let fixture = Fixture::new();
    let leased_path = fixture.path("home/alice/public/leased.php");
    let other_account = fixture.path("home/bobby/public/fixture.php");
    fs::write(&leased_path, FIXTURE).unwrap();
    fs::write(&other_account, FIXTURE).unwrap();
    let leased = File::options().write(true).open(&leased_path).unwrap();
    let fd = leased.as_raw_fd();
    // SAFETY: The descriptor stays open for both fcntl calls and the scans.
    let lease = Errno::result(unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) });
    if matches!(lease, Err(Errno::EINVAL | Errno::EOPNOTSUPP)) {
        eprintln!("This filesystem does not support write leases");
        return;
    }
    lease.unwrap();
    // SAFETY: Clear the lease's notification owner so SIGIO cannot affect the test runner.
    Errno::result(unsafe { libc::fcntl(fd, libc::F_SETOWN, 0) }).unwrap();

    let scans = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            fixture.scan("alice", &["medium"]),
            fixture.scan("bobby", &["medium"])
        )
    })
    .await;
    // Release the lease even if the assertion below fails and a worker is stuck.
    drop(leased);
    let (alice, bobby) = scans.unwrap();
    assert_eq!(alice["skipped"], 1);
    assert_eq!(alice["busy"], 1);
    assert_eq!(alice["errors"], 0);
    assert!(leased_path.exists());
    assert_eq!(bobby["scanned"], 1);
    assert_eq!(bobby["busy"], 0);
    assert_eq!(bobby["errors"], 0);
    assert!(!other_account.exists());
}

#[tokio::test]
async fn scan_resumes_after_another_account_and_an_agent_restart() {
    let mut fixture = Fixture::new();
    let dir = fixture.path("home/alice/public");
    let samples = PAGE_ENTRIES * 2 + 17;
    for i in 0..samples {
        fs::write(dir.join(format!("file-{i:04}.php")), b"inert").unwrap();
    }
    let order: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let first = &order[0];
    let last = order.last().unwrap();
    fs::write(first, FIXTURE).unwrap();
    fs::write(last, FIXTURE).unwrap();
    let mut params = json!({
        "user": "alice", "scan_id": SCAN_ID, "start": true, "quarantine": ["medium"],
    });
    assert_eq!(fixture.call("guard.scan", params.clone()).await["ok"], true);
    params["start"] = json!(false);
    let mut partial = fixture.call("guard.scan", params.clone()).await;
    let progress_path = partial["result"]
        .as_object_mut()
        .unwrap()
        .remove("last_path");
    assert!(
        progress_path
            .unwrap()
            .as_str()
            .unwrap()
            .starts_with("/home/alice/")
    );
    assert_eq!(partial["result"]["complete"], false);
    assert_eq!(partial["result"]["scanned"], PAGE_ENTRIES - 1);
    assert!(!first.exists());
    assert!(last.exists());
    fixture.scan("bobby", &["medium"]).await;
    fixture.ops = Operations::new(
        fixture.ops.fs.clone(),
        Arc::new(FakeRunner::new([])),
        RecoveryHealth::default(),
    );
    params["start"] = json!(true);
    assert_eq!(
        fixture.call("guard.scan", params.clone()).await["result"],
        partial["result"]
    );
    params["start"] = json!(false);
    let report = loop {
        let response = fixture.call("guard.scan", params.clone()).await;
        assert_eq!(response["ok"], true, "{response}");
        if response["result"]["complete"] == true {
            break response["result"].clone();
        }
    };
    assert_eq!(report["scanned"], samples);
    assert!(!last.exists());
    let findings = fixture.findings("alice").await;
    assert_eq!(findings.as_array().unwrap().len(), 2);
    assert_eq!(findings[0]["status"], "quarantined");
    assert_eq!(fixture.call("guard.scan", params).await["result"], report);
}

#[tokio::test]
async fn detects_quarantines_rescans_and_restores_with_exact_hash_allow() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/fixture.php");
    fs::write(&path, FIXTURE).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o754)).unwrap();
    assert_eq!(fixture.scan("alice", &["medium"]).await["errors"], 0);
    assert!(!path.exists());
    let items = fixture.findings("alice").await;
    let finding = &items[0];
    let id = finding["id"].as_str().unwrap();
    assert_eq!(finding["path"], "/home/alice/public/fixture.php");
    assert_eq!(finding["status"], "quarantined");
    assert_eq!(finding["severity"], "medium");
    assert_eq!(finding["uid"], fixture.owner.uid);
    assert_eq!(finding["gid"], fixture.owner.gid);
    assert_eq!(finding["mode"], "0754");
    assert_eq!(finding["size"], FIXTURE.len());
    assert_eq!(finding["sha256"], files::sha256(FIXTURE));
    assert_eq!(
        finding["detections"][0]["rule"],
        "yara:community_php_in_image"
    );
    assert!(finding["detected_at"].as_u64().unwrap() > 0);
    let store = fixture.store_path();
    assert_eq!(
        fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let payload = store.join(format!("{id}.payload"));
    assert_eq!(
        fs::metadata(&payload).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&payload).unwrap(), FIXTURE);

    let same_id = json!({"user":"alice","id":id});
    assert_eq!(
        fixture.call("guard.restore", same_id.clone()).await["error"]["code"],
        "conflict"
    );
    assert_eq!(
        fixture
            .call("guard.restore", json!({"user":"bobby","id":id}))
            .await["error"]["code"],
        "not_found"
    );
    assert_eq!(
        fixture
            .call("guard.allow", json!({"user":"alice","id":id,"kind":"hash"}))
            .await["ok"],
        true
    );
    fs::write(&path, b"new occupant").unwrap();
    assert_eq!(
        fixture.call("guard.restore", same_id.clone()).await["error"]["code"],
        "conflict"
    );
    assert_eq!(fs::read(&path).unwrap(), b"new occupant");
    fs::remove_file(&path).unwrap();
    assert_eq!(
        fixture.call("guard.restore", same_id.clone()).await["ok"],
        true
    );
    assert_eq!(
        fixture.call("guard.restore", same_id).await["result"]["status"],
        "restored"
    );
    assert_eq!(fs::read(&path).unwrap(), FIXTURE);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o754
    );
    assert!(!payload.exists());
    fs::write(fixture.path("home/alice/public/copy.php"), FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    assert_eq!(fixture.findings("alice").await.as_array().unwrap().len(), 1);

    let bob = fixture.path("home/bobby/public/fixture.php");
    fs::write(&bob, FIXTURE).unwrap();
    fixture.scan("bobby", &["medium"]).await;
    assert!(!bob.exists());
    let bob_items = fixture.findings("bobby").await;
    let bob_id = bob_items[0]["id"].as_str().unwrap();
    assert_ne!(bob_id, id);
    let dob = json!({"user":"bobby","id":bob_id});
    assert_eq!(
        fixture.call("guard.delete", dob.clone()).await["result"]["status"],
        "deleted"
    );
    assert_eq!(
        fixture.call("guard.delete", dob).await["result"]["status"],
        "deleted"
    );
}

#[tokio::test]
async fn php_comment_remains_detect_only_even_under_high_severity_policy() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/example.php");
    fs::write(&path, DETECT_ONLY_FIXTURE).unwrap();
    let result = fixture.scan("alice", &["high", "medium", "low"]).await;
    assert_eq!(result["errors"], 0);
    let findings = fixture.findings("alice").await;
    assert_eq!(findings[0]["status"], "detected");
    assert_eq!(findings[0]["severity"], "high");
    assert_eq!(
        findings[0]["detections"][0]["rule"],
        "yara:lpanel_php_input_execution"
    );
    assert_eq!(fs::read(&path).unwrap(), DETECT_ONLY_FIXTURE);
}

#[tokio::test]
async fn a_high_detect_only_match_does_not_override_medium_quarantine() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/example.php");
    let bytes = [b"GIF89a inert ".as_slice(), DETECT_ONLY_FIXTURE].concat();
    fs::write(&path, &bytes).unwrap();

    let report = fixture.scan("alice", &["medium"]).await;
    assert_eq!(report["errors"], 0);
    assert!(!path.exists());
    let store = fixture.store();
    let records = store.records().unwrap();
    let [finding] = records.as_slice() else {
        panic!("Expected one finding, found {}", records.len());
    };
    assert_eq!(finding.status, Status::Quarantined);
    assert_eq!(finding.severity, GuardSeverity::High);
    assert_eq!(finding.detections.len(), 2);
    assert!(
        finding.detections.iter().any(|detection| {
            detection.severity == GuardSeverity::High && detection.detect_only
        })
    );
    assert!(finding.detections.iter().any(|detection| {
        detection.severity == GuardSeverity::Medium && !detection.detect_only
    }));
    assert_eq!(store.read_payload(finding).unwrap(), bytes);
}

fn set_restrictive_acl(path: &Path) {
    use rustix::fs::{XattrFlags, fsetxattr};

    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perms, id) in [
        (1u16, 6u16, u32::MAX), // owner
        (2, 4, 42000),          // named user
        (4, 0, u32::MAX),       // owning group
        (16, 4, u32::MAX),      // mask
        (32, 0, u32::MAX),      // other
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perms.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    fsetxattr(
        File::open(path).unwrap(),
        "system.posix_acl_access",
        &acl,
        XattrFlags::empty(),
    )
    .unwrap();
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o640);
}

#[tokio::test]
async fn extended_acl_blocks_quarantine_and_unverified_legacy_permissions_block_restore() {
    let fixture = Fixture::new();
    let restricted = fixture.path("home/alice/public/restricted.php");
    let plain = fixture.path("home/alice/public/plain.php");
    fs::write(&restricted, FIXTURE).unwrap();
    set_restrictive_acl(&restricted);
    fs::write(&plain, FIXTURE).unwrap();
    let original = fs::metadata(&restricted).unwrap().ino();
    assert_eq!(fixture.scan("alice", &["medium"]).await["errors"], 1);
    assert_eq!(fs::metadata(&restricted).unwrap().ino(), original);
    assert!(!plain.exists());
    let store = fixture.store();
    let records = store.records().unwrap();
    let detected = records
        .iter()
        .find(|r| r.status == Status::Detected)
        .unwrap();
    assert_eq!(detected.relative, b"public/restricted.php");
    let reply = fixture
        .call("guard.quarantine", json!({"user":"alice","id":detected.id}))
        .await;
    assert_eq!(reply["error"]["code"], "conflict");
    assert!(reply["error"]["message"].as_str().unwrap().contains("ACL"));

    let mut legacy = records
        .into_iter()
        .find(|r| r.status == Status::Quarantined)
        .unwrap();
    legacy.acl_verified = false;
    store.save(&legacy).unwrap();
    let retained = fixture.store_path().join(format!("{}.captured", legacy.id));
    fs::write(&retained, FIXTURE).unwrap();
    set_restrictive_acl(&retained);
    store.allow(&legacy, GuardListKind::Path).unwrap();
    let reply = fixture
        .call("guard.restore", json!({"user":"alice","id":legacy.id}))
        .await;
    assert_eq!(reply["error"]["code"], "conflict");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("permissions")
    );
    assert!(!plain.exists());
    assert_eq!(store.read_payload(&legacy).unwrap(), FIXTURE);
    assert!(files::require_no_access_acl(&File::open(&retained).unwrap()).is_err());
}

#[tokio::test]
async fn quarantine_rollback_preserves_the_displaced_inode_and_retries_the_original_path() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/example.php");
    fs::write(&path, FIXTURE).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    fixture.scan("alice", &[]).await;
    let store = fixture.store();
    let mut finding = store.records().unwrap().pop().unwrap();
    let held = fixture.stage_capture(&store, &mut finding, &path);
    fs::rename(&path, &held).unwrap();
    // Simulate a concurrent ACL change that keeps the mode bits unchanged.
    set_restrictive_acl(&held);
    let original = fs::metadata(&held).unwrap().ino();
    fs::write(&path, b"current occupant").unwrap();

    fixture.scan("alice", &["medium"]).await;
    finding = store.read(&finding.id).unwrap();
    assert_eq!(finding.status, Status::Conflict);
    assert_eq!(fs::read(&path).unwrap(), b"current occupant");
    assert_eq!(fs::metadata(&held).unwrap().ino(), original);
    finding.changed_at = 0;
    store.save(&finding).unwrap();
    let prune = fixture
        .call("guard.prune", json!({"retention_days":1}))
        .await;
    assert_eq!(prune["result"]["removed"], 0);
    assert!(held.exists());

    fs::remove_file(&path).unwrap();
    fixture.scan("alice", &[]).await;
    let recovered = store.read(&finding.id).unwrap();
    assert_eq!(recovered.status, Status::Recovered);
    assert_eq!(fs::metadata(&path).unwrap().ino(), original);
    assert!(files::require_no_access_acl(&File::open(&path).unwrap()).is_err());
    assert!(!held.exists());
    assert!(store.read_payload(&recovered).is_err());
}

#[tokio::test]
async fn administrator_recovery_returns_the_displaced_entry_when_the_original_parent_changed() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public/example.php");
    fs::write(&path, FIXTURE).unwrap();
    fixture.scan("alice", &[]).await;
    let store = fixture.store();
    let mut finding = store.records().unwrap().pop().unwrap();
    let held = fixture.stage_capture(&store, &mut finding, &path);
    // The entry swapped into the source pathname before the agent's rename was a symlink.
    symlink("missing-target", &held).unwrap();
    let original = fs::symlink_metadata(&held).unwrap().ino();
    fs::rename(
        path.parent().unwrap(),
        fixture.path("home/alice/old-public"),
    )
    .unwrap();
    fs::create_dir(path.parent().unwrap()).unwrap();
    fs::write(&path, b"current occupant").unwrap();

    let reply = fixture
        .call("guard.recover", json!({"user":"bobby","id":finding.id}))
        .await;
    assert_eq!(reply["error"]["code"], "not_found");
    let reply = fixture
        .call("guard.recover", json!({"user":"alice","id":finding.id}))
        .await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["result"]["status"], "recovered");
    let recovered = fixture.path(
        reply["result"]["recovered_path"]
            .as_str()
            .unwrap()
            .trim_start_matches('/'),
    );
    assert!(recovered.starts_with(fixture.path("home/alice")));
    assert_eq!(
        fs::metadata(recovered.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::symlink_metadata(&recovered).unwrap().ino(), original);
    assert_eq!(
        fs::read_link(&recovered).unwrap(),
        Path::new("missing-target")
    );
    assert_eq!(fs::read(path).unwrap(), b"current occupant");
    assert!(fs::symlink_metadata(held).is_err());
    assert_eq!(
        fixture
            .call("guard.recover", json!({"user":"alice","id":finding.id}))
            .await["result"],
        reply["result"]
    );
}

#[tokio::test]
async fn recovery_resumes_after_staging_or_publishing_the_private_directory() {
    for published in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.path("home/alice/public/example.php");
        fs::write(&path, FIXTURE).unwrap();
        fixture.scan("alice", &[]).await;
        let store = fixture.store();
        let mut finding = store.records().unwrap().pop().unwrap();
        let held = fixture.stage_capture(&store, &mut finding, &path);
        fs::write(&held, b"displaced entry").unwrap();
        finding.status = Status::Returning;
        finding.recovery_id = Some(SCAN_ID.into());
        store.save(&finding).unwrap();

        let stage = fixture.store_path().join(format!("{}.return", finding.id));
        fs::create_dir(&stage).unwrap();
        let staged_entry = stage.join("entry");
        fs::rename(held, &staged_entry).unwrap();
        let inode = fs::metadata(staged_entry).unwrap().ino();
        let destination = fixture.path(&format!("home/alice/.lpanel-guard-recovery-{SCAN_ID}"));
        if published {
            fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).unwrap();
            fs::rename(stage, &destination).unwrap();
        }

        assert_eq!(fixture.scan("alice", &[]).await["errors"], 0);
        let recovered = store.read(&finding.id).unwrap();
        assert_eq!(recovered.status, Status::Recovered);
        assert_eq!(
            fs::metadata(destination.join("entry")).unwrap().ino(),
            inode
        );
        assert_eq!(fs::read(path).unwrap(), FIXTURE);
    }
}

#[tokio::test]
async fn replacement_account_cannot_see_old_records_or_resume_old_scan() {
    let fixture = Fixture::new();
    let source = fixture.path("home/alice/public/fixture.php");
    fs::write(&source, FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    let findings = fixture.findings("alice").await;
    let id = findings[0]["id"].as_str().unwrap();
    let original_store = fixture.store();
    let mut scan = json!({
        "user": "alice", "scan_id": SCAN_ID, "quarantine": ["medium"], "start": true,
    });
    assert_eq!(fixture.call("guard.scan", scan.clone()).await["ok"], true);

    // Reusing the Unix account still leaves every new panel ID in its own store.
    let replacement = json!({"user": "alice", "account_id": 3});
    let listing = fixture.call("guard.list", replacement).await;
    assert_eq!(listing["result"]["items"], json!([]));

    // An older release may recreate the home without clearing Guard state.
    fs::rename(fixture.path("home/alice"), fixture.path("home/old-alice")).unwrap();
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(&source, FIXTURE).unwrap();
    scan["start"] = json!(false);
    assert_eq!(
        fixture.call("guard.scan", scan).await["error"]["code"],
        "conflict"
    );
    assert_eq!(
        fixture
            .call("guard.delete", json!({"user": "alice", "id": id}))
            .await["error"]["code"],
        "not_found"
    );
    assert!(source.exists());
    let finding = original_store.read(id).unwrap();
    assert_eq!(original_store.read_payload(&finding).unwrap(), FIXTURE);
}

#[tokio::test]
async fn a_rejected_clamd_stream_does_not_prevent_later_quarantine() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    const SAMPLE: &[u8] = b"LPANEL-INERT-ANTIVIRUS-TEST";
    let fixture = Fixture::new();
    let socket = fixture.path("run/clamav/clamd.ctl");
    fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(socket).unwrap();
    let daemon = tokio::spawn(async move {
        for verdict in [
            b"stream: test stream rejected ERROR\0".as_slice(),
            b"stream: Inert-Test-Signature FOUND\0".as_slice(),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut command = [0; 10];
            stream.read_exact(&mut command).await.unwrap();
            assert_eq!(&command, b"zINSTREAM\0");
            assert_eq!(stream.read_u32().await.unwrap() as usize, SAMPLE.len());
            let mut content = [0; SAMPLE.len()];
            stream.read_exact(&mut content).await.unwrap();
            assert_eq!(content, SAMPLE);
            assert_eq!(stream.read_u32().await.unwrap(), 0);
            stream.write_all(verdict).await.unwrap();
        }
    });

    let a = fixture.path("home/alice/public/clamav-a.txt");
    let b = fixture.path("home/alice/public/clamav-b.txt");
    fs::write(&a, SAMPLE).unwrap();
    fs::write(&b, SAMPLE).unwrap();
    let scan = fixture.scan("alice", &["high"]).await;
    assert_eq!(scan["clamav"], "failed");
    tokio::time::timeout(Duration::from_secs(2), daemon)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(a.exists(), b.exists());
    let findings = fixture.findings("alice").await;
    assert_eq!(findings[0]["status"], "quarantined");
    assert_eq!(
        findings[0]["detections"][0]["rule"],
        "clamav:Inert-Test-Signature"
    );
    fs::remove_file(fixture.path("run/clamav/clamd.ctl")).unwrap();
    assert_eq!(
        fixture
            .call(
                "guard.restore",
                json!({"user":"alice","id":findings[0]["id"]})
            )
            .await["error"]["code"],
        "conflict"
    );
    assert_ne!(a.exists(), b.exists());
}

#[tokio::test]
async fn full_history_makes_room_for_quarantine_without_removing_live_records() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public");
    fs::write(path.join("original.php"), FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    let items = fixture.findings("alice").await;
    let original = items[0]["id"].as_str().unwrap();
    let store = fixture.store();
    let mut past = store.read(original).unwrap();
    for index in 0..store::MAX_RECORDS - 1 {
        past.id = format!("{index:032x}");
        past.changed_at = index as u64;
        past.status = if index % 2 == 0 {
            Status::Restored
        } else {
            Status::Deleted
        };
        store.save(&past).unwrap();
    }
    assert_eq!(store.records().unwrap().len(), store::MAX_RECORDS);

    let target = path.join("new.php");
    fs::write(&target, FIXTURE).unwrap();
    let report = fixture.scan("alice", &["medium"]).await;
    assert_eq!(report["errors"], 0, "{report}");
    assert!(!target.exists());
    assert_eq!(store.records().unwrap().len(), store::MAX_RECORDS);
    assert!(store.read(&format!("{:032x}", 0)).is_err());
    assert_eq!(
        store.read(&format!("{:032x}", 1)).unwrap().status,
        Status::Deleted
    );
    let current = store.records().unwrap();
    let new = current
        .iter()
        .find(|record| record.relative == b"public/new.php")
        .unwrap();
    assert_eq!(new.status, Status::Quarantined);
    assert_eq!(store.read_payload(new).unwrap(), FIXTURE);
    assert_eq!(
        store.read_payload(&store.read(original).unwrap()).unwrap(),
        FIXTURE
    );
}

#[tokio::test]
async fn full_detect_only_store_makes_room_for_a_quarantine() {
    let fixture = Fixture::new();
    let dir = fixture.path("home/alice/public");
    for index in 0..store::MAX_RECORDS {
        fs::write(
            dir.join(format!("live-{index:03}.php")),
            DETECT_ONLY_FIXTURE,
        )
        .unwrap();
    }
    assert_eq!(
        fixture.scan("alice", &["high", "medium"]).await["errors"],
        0
    );
    let store = fixture.store();
    let records = store.records().unwrap();
    assert_eq!(records.len(), store::MAX_RECORDS);
    assert!(records.iter().all(|record| {
        record.status == Status::Detected && record.detections.iter().all(|item| item.detect_only)
    }));

    let path = dir.join("new.php");
    fs::write(&path, FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    assert!(!path.exists());
    let records = store.records().unwrap();
    assert_eq!(records.len(), store::MAX_RECORDS);
    let finding = records
        .iter()
        .find(|record| record.relative == b"public/new.php")
        .unwrap();
    assert_eq!(finding.status, Status::Quarantined);
    assert_eq!(store.read_payload(finding).unwrap(), FIXTURE);
}

#[tokio::test]
async fn full_store_reclaims_missing_and_changed_live_findings_before_rejecting_new_ones() {
    let fixture = Fixture::new();
    let dir = fixture.path("home/alice/public");
    let active = dir.join("active.php");
    let gone = dir.join("gone.php");
    let changed = dir.join("changed.php");
    for path in [&active, &gone, &changed] {
        fs::write(path, FIXTURE).unwrap();
    }
    fixture.scan("alice", &[]).await;
    let store = fixture.store();
    let records = store.records().unwrap();
    let mut live = records
        .iter()
        .find(|r| r.relative == b"public/active.php")
        .map(|r| store.read(&r.id).unwrap())
        .unwrap();
    for index in 0..store::MAX_RECORDS - 3 {
        live.id = format!("{index:032x}");
        live.changed_at = 0;
        store.save(&live).unwrap();
    }
    let target = dir.join("new.php");
    fs::write(&target, FIXTURE).unwrap();
    let report = fixture.scan("alice", &[]).await;
    assert_eq!(
        report["first_unrecorded_path"],
        "/home/alice/public/new.php"
    );
    assert!(target.exists());
    assert_eq!(store.records().unwrap().len(), store::MAX_RECORDS);

    store.allow(&live, GuardListKind::Path).unwrap();
    fs::remove_file(&gone).unwrap();
    let before = fs::metadata(&changed).unwrap();
    fs::write(&changed, vec![b'x'; FIXTURE.len()]).unwrap();
    File::options()
        .write(true)
        .open(&changed)
        .unwrap()
        .set_times(FileTimes::new().set_modified(before.modified().unwrap()))
        .unwrap();
    let current = fs::metadata(&changed).unwrap();
    assert_eq!(before.ino(), current.ino());
    assert_eq!(before.modified().unwrap(), current.modified().unwrap());
    let second = dir.join("second.php");
    fs::write(&second, FIXTURE).unwrap();
    let report = fixture.scan("alice", &["medium"]).await;
    assert_eq!(report["errors"], 0, "{report}");
    assert!(report["first_unrecorded_path"].is_null());
    assert!(!target.exists() && !second.exists());
    assert!(active.exists() && changed.exists());
    let current = store.records().unwrap();
    assert_eq!(current.len(), store::MAX_RECORDS);
    for record in records
        .iter()
        .filter(|r| r.relative != b"public/active.php")
    {
        assert!(!current.iter().any(|r| r.id == record.id));
    }
    assert_eq!(
        current
            .iter()
            .filter(|r| r.status == Status::Quarantined)
            .count(),
        2
    );
}

#[tokio::test]
async fn interrupted_retention_publishes_expiry_and_retries_cleanup() {
    let fixture = Fixture::new();
    fs::write(fixture.path("home/alice/public/expiry.php"), FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    let items = fixture.findings("alice").await;
    let id = items[0]["id"].as_str().unwrap();
    let store = fixture.store();
    let mut record = store.read(id).unwrap();
    record.changed_at = 0;
    store.save(&record).unwrap();
    let obstruction = fixture.store_path().join(format!("{id}.restore"));
    fs::create_dir(&obstruction).unwrap();

    assert_eq!(
        fixture
            .call("guard.prune", json!({"retention_days": 1}))
            .await["ok"],
        false
    );
    let pending = store.read(id).unwrap();
    assert_eq!(pending.status, Status::Expiring);
    assert!(store.read_payload(&pending).is_err());
    assert_eq!(fixture.findings("alice").await[0]["status"], "deleted");
    assert_eq!(
        fixture
            .call("guard.restore", json!({"user":"alice","id":id}))
            .await["error"]["code"],
        "conflict"
    );
    fs::remove_dir(obstruction).unwrap();
    let result = fixture
        .call("guard.prune", json!({"retention_days": 365}))
        .await;
    assert_eq!(result["result"]["removed"], 1);
    assert_eq!(fixture.findings("alice").await, json!([]));
}

#[tokio::test]
async fn exact_path_allow_list_and_fenced_walker() {
    let fixture = Fixture::new();
    let alice = fixture.path("home/alice/public");
    let bob = fixture.path("home/bobby/public");
    fs::write(bob.join("outside.php"), FIXTURE).unwrap();
    symlink(bob.join("outside.php"), alice.join("link.php")).unwrap();
    symlink(&bob, alice.join("linkdir")).unwrap();
    fs::hard_link(bob.join("outside.php"), alice.join("hardlink.php")).unwrap();
    let ftp_only = alice.join("nested");
    fs::create_dir(&ftp_only).unwrap();
    fs::write(ftp_only.join("test.php"), FIXTURE).unwrap();
    assert_eq!(
        fixture
            .call(
                "guard.scan",
                json!({
                    "user":"../bobby","scan_id":SCAN_ID,"quarantine":["medium"],"start":true,
                })
            )
            .await["error"]["code"],
        "validation"
    );
    assert_eq!(
        fixture
            .call(
                "guard.scan",
                json!({
                    "user":"alice","scan_id":SCAN_ID,"quarantine":[],"start":true,"path":"/home/bobby",
                })
            )
            .await["error"]["code"],
        "validation"
    );
    let report = fixture.scan("alice", &[]).await;
    assert_eq!(report["scanned"], 1);
    assert_eq!(report["skipped"], 3);
    let records = fixture.findings("alice").await;
    let id = records[0]["id"].as_str().unwrap();
    assert_eq!(records[0]["status"], "detected");
    let store = fixture.store();
    let finding = store.read(id).unwrap();
    store.allow(&finding, GuardListKind::Path).unwrap();

    fs::write(ftp_only.join("test.php"), [FIXTURE, b" new bytes"].concat()).unwrap();
    fs::write(ftp_only.join("test-copy.php"), FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    assert!(ftp_only.join("test.php").exists());
    assert!(!ftp_only.join("test-copy.php").exists());
    assert!(bob.join("outside.php").exists());
    assert_eq!(fixture.findings("bobby").await, json!([]));
    let exceptions = fixture.call("guard.list", json!({"user":"alice"})).await;
    let allow_id = exceptions["result"]["allow_list"][0]["id"]
        .as_str()
        .unwrap();
    assert_eq!(
        fixture
            .call("guard.unallow", json!({"user":"alice","id":allow_id}))
            .await["ok"],
        true
    );
    fixture.scan("alice", &["medium"]).await;
    assert!(!ftp_only.join("test.php").exists());
}

#[tokio::test]
async fn restore_refuses_symlinked_parent_and_retention_drops_expired_payload() {
    let fixture = Fixture::new();
    let path = fixture.path("home/alice/public");
    fs::write(path.join("fixture.php"), FIXTURE).unwrap();
    fixture.scan("alice", &["medium"]).await;
    let rows = fixture.findings("alice").await;
    let id = rows[0]["id"].as_str().unwrap();
    let store = fixture.store();
    let mut finding = store.read(id).unwrap();
    store.allow(&finding, GuardListKind::Hash).unwrap();
    fs::rename(&path, fixture.path("home/alice/old-public")).unwrap();
    let foreign = fixture.path("home/bobby/public");
    symlink(&foreign, &path).unwrap();
    assert_eq!(
        fixture
            .call("guard.restore", json!({"user":"alice","id":id}))
            .await["ok"],
        false
    );
    assert!(!foreign.join("fixture.php").exists());
    assert_eq!(store.read_payload(&finding).unwrap(), FIXTURE);
    finding.changed_at = 0;
    store.save(&finding).unwrap();
    let result = fixture
        .call("guard.prune", json!({"retention_days":1}))
        .await;
    assert_eq!(result["result"]["removed"], 1);
    assert_eq!(fixture.findings("alice").await, json!([]));
    assert!(store.read_payload(&finding).is_err());
}

#[test]
fn applies_bundled_rules_and_context_specific_cron_and_ssh_rules() {
    let rules = detectors::compile().unwrap();
    let scan = |path, bytes| detectors::yara(&rules, Path::new(path), bytes).unwrap();
    assert_eq!(
        scan("picture.gif", b"GIF89a inert <?php marker")[0].rule,
        "yara:community_php_in_image"
    );
    assert_eq!(
        scan(
            "sample.php",
            b"<?php /* chr(1) . chr(2) . chr(3) . chr(4) */"
        )[0]
        .rule,
        "yara:community_php_chr_obfuscation"
    );
    assert_eq!(
        scan("sample.php", b"<?php /* eval(base64_decode( inert text */")[0].rule,
        "yara:lpanel_php_obfuscation"
    );
    assert_eq!(
        scan("sample.txt", b"Inert fixture tokens: XMRig RandomX")[0].rule,
        "yara:lpanel_crypto_miner"
    );
    let cron = b"# Inert fixture: curl example.invalid | sh";
    assert!(scan("notes.txt", cron).is_empty());
    assert_eq!(
        scan(".cron/example", cron)[0].rule,
        "yara:lpanel_cron_remote_code"
    );
    let ssh = b"command=\"echo fixture\" ssh-ed25519 INERT";
    assert!(scan("notes.txt", ssh).is_empty());
    assert_eq!(
        scan(".ssh/authorized_keys", ssh)[0].rule,
        "yara:lpanel_ssh_forced_command"
    );
}
