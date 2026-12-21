use std::{
    io::Cursor,
    os::unix::{fs::symlink, process::ExitStatusExt},
    sync::Arc,
};

use nix::unistd::{getegid, geteuid};
use tokio::sync::oneshot;

use super::*;
use crate::command::test_support::FakeRunner;

const ID: &str = "64ef1459562c47ac90a0a1ae35bd3d1c";
const SQL: &[u8] = b"CREATE TABLE saved (id INT);\nINSERT INTO saved VALUES (1);\n";

fn owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

fn store(path: &Path) -> Store {
    fs::create_dir_all(path.join("var/lib")).unwrap();
    Store::open(&FsRoot::new(path).unwrap(), owner().gid).unwrap()
}

fn database() -> BackupDatabase {
    BackupDatabase {
        id: 188,
        name: "alice_blog".into(),
        db_user: "alice_blog".into(),
        engine: DatabaseEngine::Mariadb,
    }
}

fn publish_test_archive(
    fs: &FsRoot,
    store: &Store,
    manifest: Manifest,
    files: File,
    dumps: Vec<File>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    publish(
        Store(store.0.try_clone().unwrap()),
        manifest,
        files,
        dumps,
        owner().gid,
        deadline,
        |file, verify_deadline| archive_result(file, 16 * 1024 * 1024, fs, verify_deadline),
    )
}

fn input(owner: Owner) -> BackupCreate {
    BackupCreate {
        user: "alice".into(),
        account_uid: owner.uid,
        account_id: 91,
        archive: ID.into(),
        plan_id: 3,
        base_archive: None,
        snapshot_site: None,
        disk_mb: 16,
        sites: vec![],
        databases: vec![],
    }
}

fn success() -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(0),
        stdout: vec![],
        stderr: vec![],
    }
}

fn seed_account(root: &Path, fs: &FsRoot, user: &str, tenant: Owner) {
    for dir in ["etc", "home", "proc/self"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    for (path, line, mode) in [
        (
            "/etc/passwd",
            format!(
                "{user}:x:{}:{}:Lpanel hosting account:/home/{user}:/usr/sbin/nologin\n",
                tenant.uid, tenant.gid
            ),
            0o644,
        ),
        ("/etc/group", format!("{user}:x:{}:\n", tenant.gid), 0o644),
        (
            "/etc/shadow",
            format!("{user}:!:20000:0:99999:7:::\n"),
            0o600,
        ),
    ] {
        let mut records = std::fs::read(fs.system_path(path)).unwrap_or_default();
        records.extend(line.as_bytes());
        fs.write_atomic(path, &records, mode, owner()).unwrap();
    }
    fs.private_directory(Path::new("/var/lib/lpanel-agent/accounts"))
        .unwrap();
    fs.write_atomic(
        format!("/var/lib/lpanel-agent/accounts/{user}.json"),
        json!({"disk_mb": null, "state": {"phase": "ready", "owner": tenant, "suspended": false, "quota_enforced": false}}).to_string().as_bytes(),
        0o600,
        owner(),
    ).unwrap();
    fs.create_account_home(user, tenant, tenant.gid).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn another_accounts_rpc_completes_during_publish_and_retry_verification() {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let tenant = if geteuid().is_root() {
        Owner {
            uid: 23001,
            gid: 23001,
        }
    } else {
        owner()
    };
    seed_account(root.path(), &fs, "alice", tenant);
    let other = if geteuid().is_root() {
        Owner {
            uid: 23002,
            gid: 23002,
        }
    } else {
        tenant
    };
    seed_account(root.path(), &fs, "bob", other);
    let runner = Arc::new(FakeRunner::new([Ok(success())]));
    let ops = Operations::new(fs, runner.clone(), Default::default());
    for restart in [false, true] {
        let (started, observed) = oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let gate = Arc::new(std::sync::Mutex::new(Some((started, wait))));
        let verify = move |file: &File, limit, fs: &FsRoot, deadline| {
            let (started, wait) = gate.lock().unwrap().take().unwrap();
            let begin = std::time::Instant::now();
            started.send(begin).unwrap();
            // Stop waiting on a regression so the test reports a failure.
            wait.recv_timeout(Duration::from_secs(2))
                .expect("independent RPC stalled");
            archive_result(file, limit, fs, deadline)
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let probe = async {
            let start = observed.await.unwrap();
            let reply = crate::dispatch_with_context(
                br#"{"id":"probe","op":"backup.identity","params":{"user":"bob"}}"#,
                deadline,
                &ops,
            )
            .await;
            release.send(()).unwrap();
            assert!(start.elapsed() < Duration::from_secs(1));
            assert!(reply.ok, "{reply:?}");
        };
        let (result, ()) = tokio::join!(
            create(&ops, input(tenant), owner().gid, deadline, verify),
            probe
        );
        assert!(result.is_ok(), "retry={restart}: {result:?}");
        assert_eq!(runner.calls().len(), 1);
    }
}

pub(crate) async fn restore_files_with_stub_worker(fs: &FsRoot) {
    let (tenant, _) = account::ready_account(fs, "alice").unwrap();
    fs.ensure_public_directory(Path::new("/proc/self")).unwrap();
    fs.write_atomic("/proc/self/mountinfo", b"", 0o644, owner())
        .unwrap();
    let runner = Arc::new(FakeRunner::new([
        Ok(success()),
        Ok(success()),
        Ok(success()),
    ]));
    let ops = Operations::new(fs.clone(), runner.clone(), Default::default());
    let deadline = Instant::now() + Duration::from_secs(10);
    create(&ops, input(tenant), owner().gid, deadline, archive_result)
        .await
        .unwrap();
    restore(
        &ops,
        BackupRestore {
            user: "alice".into(),
            account_uid: tenant.uid,
            account_id: 91,
            archive: ID.into(),
            database: None,
            password: None,
        },
        owner(),
        deadline,
    )
    .await
    .unwrap();
    let calls = runner.calls();
    assert_eq!(calls.len(), 3);
    assert!(calls[1].args.iter().any(|arg| arg == "prepare-files"));
    assert!(calls[2].args.iter().any(|arg| arg == "publish-files"));
}

#[test]
fn account_archive_round_trip_with_a_stub_database_dump() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let destination = root.path().join("destination");
    fs::create_dir_all(source.join("web")).unwrap();
    fs::create_dir_all(destination.join("web")).unwrap();
    fs::write(source.join("web/index.php"), b"original").unwrap();
    fs::write(source.join(".env"), b"account configuration").unwrap();
    let outside = root.path().join("outside");
    fs::write(&outside, b"outside the account").unwrap();
    symlink(&outside, source.join("outside-link")).unwrap();
    fs::hard_link(&outside, destination.join(".env")).unwrap();

    let store = store(root.path());
    let files = tempfile::tempfile_in(store.path()).unwrap();
    let home = files::open_home(&source).unwrap();
    files::archive(&home, &files).unwrap();
    let mut files = files;
    files.rewind().unwrap();
    let mut stub_dump = tempfile::tempfile_in(store.path()).unwrap();
    stub_dump.write_all(SQL).unwrap();
    stub_dump.rewind().unwrap();
    let mut unsupported_dump = tempfile::tempfile_in(store.path()).unwrap();
    unsupported_dump.write_all(b"DELIMITER ;;\nCREATE EVENT daily ON SCHEDULE EVERY 1 DAY DO SELECT 1 ;;\nDELIMITER ;\n").unwrap();
    unsupported_dump.rewind().unwrap();
    let manifest = Manifest {
        version: 1,
        owner: owner(),
        suspended: false,
        failed_databases: BTreeSet::new(),
        site_fingerprint: None,
        account: BackupCreate {
            user: "alice".into(),
            account_uid: owner().uid,
            account_id: 91,
            archive: ID.into(),
            plan_id: 3,
            base_archive: None,
            snapshot_site: None,
            disk_mb: 16,
            sites: vec![validate::BackupSite {
                domain: "alice.example.net".into(),
                aliases: vec!["www.alice.example.net".into()],
                pointers: vec!["parked.example.net".into()],
                php_version: "8.3".into(),
                ssl_enabled: true,
            }],
            databases: vec![
                database(),
                BackupDatabase {
                    id: 190,
                    name: "alice_events".into(),
                    db_user: "alice_events".into(),
                    engine: DatabaseEngine::Mariadb,
                },
            ],
        },
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = publish_test_archive(
        &FsRoot::new(root.path()).unwrap(),
        &store,
        manifest,
        files,
        vec![stub_dump, unsupported_dump],
        deadline,
    )
    .unwrap();
    assert_eq!(result["databases"][0]["id"], 188);
    assert!(result["databases"][0]["restore_unsupported_reason"].is_null());
    assert!(
        result["databases"][1]["restore_unsupported_reason"]
            .as_str()
            .unwrap()
            .contains("triggers, routines, events")
    );
    let store = self::store(root.path());
    let mut archive = open_tar(store.open_archive(91, ID).unwrap(), deadline).unwrap();
    let saved = read_manifest(&mut archive.entries().unwrap().raw(true)).unwrap();
    assert_eq!(saved.account.sites[0].pointers, ["parked.example.net"]);
    let select = |db| {
        extract(
            &store,
            store.open_archive(91, ID).unwrap(),
            (owner(), 91, ID, "alice"),
            db,
            deadline,
        )
        .unwrap()
    };
    let stage = root.path().join("stage");
    fs::create_dir(&stage).unwrap();
    let staged = files::open_home(&stage).unwrap();
    files::prepare(&staged, select(None), files::MAX_ENTRIES).unwrap();
    let web = fs::metadata(destination.join("web")).unwrap();
    fs::write(destination.join("web/concurrent-upload"), b"new data").unwrap();
    files::apply(&files::open_home(&destination).unwrap(), &staged).unwrap();
    assert_eq!(
        fs::metadata(destination.join("web")).unwrap().ino(),
        web.ino()
    );
    assert_eq!(
        fs::read(destination.join("web/concurrent-upload")).unwrap(),
        b"new data"
    );
    assert_eq!(
        fs::read(destination.join("web/index.php")).unwrap(),
        b"original"
    );
    assert_eq!(
        fs::read(destination.join(".env")).unwrap(),
        b"account configuration"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"outside the account");
    assert!(!destination.join("outside-link").exists());
    let mut sql = Vec::new();
    select(Some(&database())).read_to_end(&mut sql).unwrap();
    assert_eq!(sql, SQL);

    assert!(store.open_archive(92, ID).is_err());
    assert!(
        extract(
            &store,
            store.open_archive(91, ID).unwrap(),
            (owner(), 91, ID, "bob"),
            None,
            deadline,
        )
        .is_err()
    );
    assert!(
        extract(
            &store,
            store.open_archive(91, ID).unwrap(),
            (owner(), 91, ID, "alice"),
            Some(&BackupDatabase {
                id: 189,
                ..database()
            }),
            deadline,
        )
        .is_err()
    );
    let key = BackupKey {
        account_id: 91,
        archive: ID.into(),
    };
    store.delete(&key).unwrap();
    store.delete(&key).unwrap();
    assert!(store.open_archive(91, ID).is_err());
}

#[test]
fn incrementals_reference_the_full_backup_and_restore_each_selected_snapshot() {
    use ring::rand::{SecureRandom, SystemRandom};

    const FIRST: &str = "11111111111111111111111111111111";
    const SECOND: &str = "22222222222222222222222222222222";
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let fs = FsRoot::new(root.path()).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(source.join("web")).unwrap();
    let home = files::open_home(&source).unwrap();
    let mut unchanged = vec![0; 2 * 1024 * 1024];
    SystemRandom::new().fill(&mut unchanged).unwrap();
    // Exercise GNU long-name handling and byte paths as well as ordinary files.
    use std::os::unix::ffi::OsStrExt;
    let mut name = vec![b'x'; 120];
    name.push(0xff);
    let unchanged_path = Path::new(std::ffi::OsStr::from_bytes(&name));
    fs::write(source.join(unchanged_path), &unchanged).unwrap();
    fs::write(source.join("web/index"), b"base").unwrap();
    fs::write(source.join("removed"), b"before deletion").unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let create = |id: &str, base: Option<&str>, sql: &[u8]| {
        let mut account = input(owner());
        account.archive = id.into();
        account.base_archive = base.map(str::to_owned);
        account.databases.push(database());
        let files = tempfile::tempfile_in(store.path()).unwrap();
        files::archive(&home, &files).unwrap();
        let mut dump = tempfile::tempfile_in(store.path()).unwrap();
        dump.write_all(sql).unwrap();
        publish_test_archive(
            &fs,
            &store,
            Manifest {
                version: 1,
                owner: owner(),
                suspended: false,
                failed_databases: BTreeSet::new(),
                site_fingerprint: None,
                account,
            },
            files,
            vec![dump],
            deadline,
        )
        .unwrap()
    };
    let full = create(ID, None, SQL);
    assert!(full["base_archive"].is_null());

    fs::write(source.join("web/index"), b"edit").unwrap();
    fs::remove_file(source.join("removed")).unwrap();
    fs::write(source.join("first-only"), b"new").unwrap();
    fs::set_permissions(source.join(unchanged_path), Permissions::from_mode(0o600)).unwrap();
    let first = create(FIRST, Some(ID), b"SELECT 2;\n");
    assert_eq!(first["base_archive"], ID);
    assert!(first["size_bytes"].as_u64().unwrap() < full["size_bytes"].as_u64().unwrap() / 4);

    fs::write(source.join("web/index"), b"base").unwrap();
    fs::remove_file(source.join("first-only")).unwrap();
    let second = create(SECOND, Some(ID), b"SELECT 3;\n");
    assert_eq!(second["base_archive"], ID);
    let restore_snapshot = |id| {
        let target = tempfile::tempdir().unwrap();
        let resolved = extract(
            &store,
            store.locked_archive(91, id).unwrap(),
            (owner(), 91, id, "alice"),
            None,
            deadline,
        )
        .unwrap();
        files::prepare(
            &files::open_home(target.path()).unwrap(),
            resolved,
            files::MAX_ENTRIES,
        )
        .unwrap();
        assert_eq!(
            fs::read(target.path().join(unchanged_path)).unwrap(),
            unchanged
        );
        target
    };
    let at_full = restore_snapshot(ID);
    assert!(at_full.path().join("removed").exists());
    let at_first = restore_snapshot(FIRST);
    assert_eq!(
        fs::read(at_first.path().join("web/index")).unwrap(),
        b"edit"
    );
    assert!(!at_first.path().join("removed").exists());
    assert!(at_first.path().join("first-only").exists());
    assert_eq!(
        fs::metadata(at_first.path().join(unchanged_path))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    store
        .delete(&BackupKey {
            account_id: 91,
            archive: FIRST.into(),
        })
        .unwrap();
    assert_eq!(
        store.replacement_allowance(91, 1, deadline).unwrap(),
        1024 * 1024
    );
    let at_second = restore_snapshot(SECOND);
    assert_eq!(
        fs::read(at_second.path().join("web/index")).unwrap(),
        b"base"
    );
    assert!(!at_second.path().join("first-only").exists());
    assert!(!at_second.path().join("removed").exists());

    let open_second = || store.locked_archive(91, SECOND).unwrap();
    let mut selected = String::new();
    extract(
        &store,
        open_second(),
        (owner(), 91, SECOND, "alice"),
        Some(&database()),
        deadline,
    )
    .unwrap()
    .read_to_string(&mut selected)
    .unwrap();
    assert_eq!(selected, "SELECT 3;\n");

    store
        .delete(&BackupKey {
            account_id: 91,
            archive: ID.into(),
        })
        .unwrap();
    assert!(archive_result(&open_second(), MAX_PAYLOAD, &fs, deadline).is_err());
    // A structurally valid archive with the same identity but different base
    // contents cannot satisfy the selected point's SHA-256 references.
    fs::write(source.join(unchanged_path), vec![0; unchanged.len()]).unwrap();
    create(ID, None, SQL);
    assert!(archive_result(&open_second(), MAX_PAYLOAD, &fs, deadline).is_err());
    assert!(
        extract(
            &store,
            open_second(),
            (owner(), 91, SECOND, "alice"),
            None,
            deadline
        )
        .is_err()
    );
    // Incrementals can never serve as the base of another incremental.
    let fallback = create(FIRST, Some(SECOND), SQL);
    assert!(fallback["base_archive"].is_null());
}

#[tokio::test(start_paused = true)]
async fn incremental_verification_timeout_leaves_time_for_a_verified_full() {
    blocking(|| {
        const NEXT: &str = "11111111111111111111111111111111";
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let fs = FsRoot::new(root.path()).unwrap();
        let source = root.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("index"), b"snapshot").unwrap();
        let home = files::open_home(&source).unwrap();
        let archive_files = || {
            let files = tempfile::tempfile_in(store.path()).unwrap();
            files::archive(&home, &files).unwrap();
            files
        };
        let manifest = Manifest {
            version: 1,
            owner: owner(),
            suspended: false,
            failed_databases: BTreeSet::new(),
            site_fingerprint: None,
            account: input(owner()),
        };
        let start = Instant::now();
        let deadline = start + Duration::from_secs(10);
        publish_test_archive(&fs, &store, manifest, archive_files(), vec![], deadline).unwrap();

        let mut account = input(owner());
        account.archive = NEXT.into();
        account.base_archive = Some(ID.into());
        let mut verifications = Vec::new();
        let result = publish(
            Store(store.0.try_clone().unwrap()),
            Manifest {
                version: 1,
                owner: owner(),
                suspended: false,
                failed_databases: BTreeSet::new(),
                site_fingerprint: None,
                account,
            },
            archive_files(),
            vec![],
            owner().gid,
            deadline,
            |file, verify_deadline| {
                verifications.push(verify_deadline);
                if verifications.len() == 1 {
                    tokio::runtime::Handle::current()
                        .block_on(tokio::time::advance(Duration::from_secs(5)));
                }
                archive_result(file, MAX_PAYLOAD, &fs, verify_deadline)
            },
        )
        .unwrap();
        assert_eq!(verifications, [start + Duration::from_secs(5), deadline]);
        assert!(result["base_archive"].is_null());
        let saved = store.locked_archive(91, NEXT).unwrap();
        assert_eq!(
            archive_result(&saved, MAX_PAYLOAD, &fs, deadline).unwrap(),
            result
        );
        Ok(())
    })
    .await
    .unwrap();
}

#[test]
fn verification_enforces_the_stream_byte_limit_and_deadline() {
    let mut output = Vec::new();
    let error = BoundedReader(&b"abc"[..], 2)
        .read_to_end(&mut output)
        .unwrap_err();
    assert_eq!(output, b"ab");
    assert!(error.to_string().contains("decompressed size limit"));
    output.clear();
    BoundedReader(&b"abc"[..], 3)
        .read_to_end(&mut output)
        .unwrap();
    assert_eq!(output, b"abc");
    let error = DeadlineReader(&b"abc"[..], Instant::now())
        .read(&mut [0])
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn restore_does_not_follow_a_destination_directory_link() {
    let home = tempfile::tempdir().unwrap();
    let stage = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let sentinel = outside.path().join("page");
    fs::write(&sentinel, b"untouched").unwrap();
    symlink(outside.path(), home.path().join("web")).unwrap();

    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o4755);
    header.set_size(4);
    archive
        .append_data(&mut header, "web/page", Cursor::new(b"data"))
        .unwrap();
    let data = archive.into_inner().unwrap();
    let staged = files::open_home(stage.path()).unwrap();
    assert!(files::prepare(&staged, &data[..], files::MAX_ENTRIES).is_err());
    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_mode(0o700);
    header.set_size(0);
    archive
        .append_data(&mut header, "web", io::empty())
        .unwrap();
    let data = archive.into_inner().unwrap();
    files::prepare(&staged, &data[..], files::MAX_ENTRIES).unwrap();
    assert!(files::apply(&files::open_home(home.path()).unwrap(), &staged).is_err());
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
}

#[test]
fn a_truncated_gzip_stream_is_rejected_before_restore() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let files = tempfile::tempfile_in(store.path()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    publish_test_archive(
        &FsRoot::new(root.path()).unwrap(),
        &store,
        Manifest {
            version: 1,
            suspended: false,
            failed_databases: BTreeSet::new(),
            site_fingerprint: None,
            owner: owner(),
            account: BackupCreate {
                user: "alice".into(),
                account_uid: owner().uid,
                account_id: 91,
                archive: ID.into(),
                plan_id: 3,
                base_archive: None,
                snapshot_site: None,
                disk_mb: 16,
                sites: vec![],
                databases: vec![],
            },
        },
        files,
        vec![],
        deadline,
    )
    .unwrap();
    let archive = File::options()
        .read(true)
        .write(true)
        .open(store.path().join(Store::filename(91, ID)))
        .unwrap();
    archive
        .set_len(archive.metadata().unwrap().len() - 4)
        .unwrap();
    assert!(
        archive_result(
            &archive,
            16 * 1024 * 1024,
            &FsRoot::new(root.path()).unwrap(),
            deadline
        )
        .is_err()
    );

    let store = self::store(root.path());
    assert!(
        extract(
            &store,
            store.open_archive(91, ID).unwrap(),
            (owner(), 91, ID, "alice"),
            None,
            deadline,
        )
        .is_err()
    );
}

#[test]
fn failed_file_restore_keeps_live_files_and_success_repairs_the_web_group() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home/alice");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(root.path().join("proc/self")).unwrap();
    fs::write(root.path().join("proc/self/mountinfo"), "").unwrap();
    fs::set_permissions(&home, Permissions::from_mode(0o700)).unwrap();
    fs::write(home.join("old"), b"live state").unwrap();
    fs::write(home.join("unchanged"), b"unarchived").unwrap();
    let home_fd = files::open_home(&home).unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let gid = if geteuid().is_root() { 33 } else { owner().gid };

    let archive = |invalid| {
        let mut archive = tar::Builder::new(Vec::new());
        for (name, kind, data) in [
            ("old", tar::EntryType::Regular, &b"replacement"[..]),
            ("web", tar::EntryType::Directory, &b""[..]),
            ("web/page", tar::EntryType::Regular, &b"restored"[..]),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_mode(if kind.is_dir() { 0o700 } else { 0o644 });
            header.set_entry_type(kind);
            header.set_size(data.len() as u64);
            archive.append_data(&mut header, name, data).unwrap();
        }
        if invalid {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o600);
            header.set_size(0);
            header.set_entry_type(tar::EntryType::Fifo);
            archive
                .append_data(&mut header, "unsupported", io::empty())
                .unwrap();
        }
        archive.into_inner().unwrap()
    };
    let stage = |workspace: &homes::Workspace, invalid| {
        files::prepare(
            &workspace.staged,
            Cursor::new(archive(invalid)),
            workspace.entry_limit,
        )
    };
    let workspace = homes::Workspace::new(&fs, "alice", owner(), 4096).unwrap();
    assert!(stage(&workspace, true).is_err());
    assert_eq!(fs::read(home.join("old")).unwrap(), b"live state");
    assert!(!home.join("web").exists());
    workspace.cleanup().unwrap();

    let workspace = homes::Workspace::new(&fs, "alice", owner(), 4096).unwrap();
    stage(&workspace, false).unwrap();
    fs::write(home.join("new-upload"), b"created after staging").unwrap();
    fs::write(home.join("new-name"), b"replacement upload").unwrap();
    fs::rename(home.join("new-name"), home.join("unchanged")).unwrap();
    workspace.prepare_web(owner(), gid).unwrap();
    files::apply(&home_fd, &workspace.staged).unwrap();
    workspace.cleanup().unwrap();
    assert_eq!(fs::read(home.join("old")).unwrap(), b"replacement");
    assert_eq!(
        fs::read(home.join("unchanged")).unwrap(),
        b"replacement upload"
    );
    assert_eq!(
        fs::read(home.join("new-upload")).unwrap(),
        b"created after staging"
    );
    assert_eq!(fs::read(home.join("web/page")).unwrap(), b"restored");
    assert_eq!(fs::metadata(&home).unwrap().mode() & 0o7777, 0o700);
    let web = fs::metadata(home.join("web")).unwrap();
    assert_eq!(web.gid(), gid);
    assert_eq!(web.mode() & 0o7777, 0o750);
}

#[test]
fn retained_archives_count_against_only_their_account_and_cannot_be_unlinked_while_open() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let key = BackupKey {
        account_id: 91,
        archive: ID.into(),
    };
    let path = store.path().join(Store::filename(key.account_id, ID));
    fs::write(&path, vec![1; 800 * 1024]).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    let reader = store.open_archive(91, ID).unwrap();
    flock(&reader, FlockOperation::LockShared).unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    let allowance = |id| store.replacement_allowance(id, 1, deadline).unwrap();
    assert_eq!(allowance(91), 1024 * 1024);
    assert_eq!(allowance(92), 1024 * 1024);
    assert_eq!(
        store.delete(&key).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    let make_archive = |account_id| {
        use ring::digest::{SHA256, digest};

        let store = self::store(root.path());
        let incompressible: Vec<_> = (0..16_384_u32)
            .flat_map(|index| {
                let block: [u8; 32] = digest(&SHA256, &index.to_le_bytes())
                    .as_ref()
                    .try_into()
                    .unwrap();
                block
            })
            .collect();
        let mut source = tempfile::tempfile_in(store.path()).unwrap();
        source.write_all(&incompressible).unwrap();
        source.rewind().unwrap();
        publish_test_archive(
            &FsRoot::new(root.path()).unwrap(),
            &store,
            Manifest {
                version: 1,
                owner: owner(),
                suspended: false,
                failed_databases: BTreeSet::new(),
                site_fingerprint: None,
                account: BackupCreate {
                    account_id,
                    archive: "0123456789abcdef0123456789abcdef".into(),
                    user: "alice".into(),
                    account_uid: owner().uid,
                    plan_id: 3,
                    base_archive: None,
                    snapshot_site: None,
                    disk_mb: 1,
                    sites: vec![],
                    databases: vec![],
                },
            },
            source,
            vec![],
            deadline,
        )
    };
    make_archive(91).unwrap();
    assert!(store.open_archive(91, ID).is_ok());
    assert_eq!(allowance(91), 0);
    make_archive(92).unwrap();
    drop(reader);
    // A concurrent test may be forking. A child can retain the close-on-exec
    // archive descriptor until it executes its fixture binary.
    loop {
        match store.delete(&key) {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::park_timeout(Duration::from_millis(10));
            }
            result => {
                result.unwrap();
                break;
            }
        }
    }
    assert_eq!(allowance(91), 1024 * 1024);
}

#[test]
fn socket_argument_is_usable_after_exec() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("run/mysqld/mysqld.sock");
    fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    assert_eq!(client_socket(&fs).unwrap(), socket);
    assert_eq!(
        socket_arg(&fs).unwrap(),
        format!("--socket={}", socket.display()).as_str()
    );
    for (provider, executable) in [
        (database::Provider::MariaDb, "/usr/bin/mariadb-dump"),
        (database::Provider::Percona, "/usr/bin/mysqldump"),
    ] {
        let command =
            mysql_dump_command(provider, &fs, "alice_store", Duration::from_secs(5)).unwrap();
        assert_eq!(command.program, executable);
        assert_eq!(command.args.first().unwrap(), "--no-defaults");
        assert!(command.args.iter().any(|arg| arg == "--single-transaction"));
        assert_eq!(
            command
                .args
                .iter()
                .any(|arg| arg == "--set-gtid-purged=OFF"),
            provider == database::Provider::Percona
        );
        assert_eq!(command.args.last().unwrap(), "alice_store");
    }
}

#[test]
fn mixed_backups_preserve_the_archive_engine_and_restore_only_the_matching_member() {
    let root = tempfile::tempdir().unwrap();
    let store = store(root.path());
    let mut account = input(owner());
    let postgres = BackupDatabase {
        id: 192,
        name: "alice_postgres".into(),
        db_user: "alice_postgres".into(),
        engine: DatabaseEngine::Postgresql,
    };
    account.databases = vec![database(), postgres.clone()];
    let manifest = Manifest {
        version: 1,
        owner: owner(),
        suspended: false,
        failed_databases: BTreeSet::new(),
        site_fingerprint: None,
        account,
    };
    let mut maria_dump = tempfile::tempfile().unwrap();
    maria_dump.write_all(SQL).unwrap();
    maria_dump.rewind().unwrap();
    let mut postgres_dump = tempfile::tempfile().unwrap();
    postgres_dump.write_all(b"PGDMP fake custom dump").unwrap();
    postgres_dump.rewind().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = publish_test_archive(
        &FsRoot::new(root.path()).unwrap(),
        &store,
        manifest,
        tempfile::tempfile().unwrap(),
        vec![maria_dump, postgres_dump],
        deadline,
    )
    .unwrap();
    assert_eq!(result["databases"][0]["engine"], "mariadb");
    assert_eq!(result["databases"][1]["engine"], "postgresql");
    assert!(result["databases"][1]["restore_storage_warning"].is_null());
    assert!(result["databases"][1]["restore_unsupported_reason"].is_null());
    let mut recovered = Vec::new();
    extract(
        &store,
        store.open_archive(91, ID).unwrap(),
        (owner(), 91, ID, "alice"),
        Some(&postgres),
        deadline,
    )
    .unwrap()
    .read_to_end(&mut recovered)
    .unwrap();
    assert_eq!(recovered, b"PGDMP fake custom dump");
    assert!(
        extract(
            &store,
            store.open_archive(91, ID).unwrap(),
            (owner(), 91, ID, "alice"),
            Some(&BackupDatabase {
                engine: DatabaseEngine::Mariadb,
                ..postgres
            }),
            deadline,
        )
        .is_err()
    );
}

#[tokio::test]
async fn failed_postgresql_dump_keeps_account_files_and_the_other_dump() {
    use std::{future::Future, pin::Pin};

    if !geteuid().is_root() {
        return;
    }

    struct Dumps;
    impl crate::command::CommandRunner for Dumps {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                let any = |value: &str| command.args.iter().any(|arg| arg == value);
                if any("save-files") {
                    command.output_file().unwrap().write_all(b"account files")?;
                }
                if any("/usr/lib/postgresql/15/bin/pg_dump") {
                    if any("alice_failed") {
                        return Ok(Output {
                            status: std::process::ExitStatus::from_raw(1 << 8),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        });
                    }
                    assert!(any("alice_good"));
                    command
                        .output_file()
                        .unwrap()
                        .write_all(b"PGDMP successful")?;
                }
                Ok(success())
            })
        }
    }

    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    let tenant = if geteuid().is_root() {
        Owner {
            uid: 23001,
            gid: 23001,
        }
    } else {
        owner()
    };
    seed_account(root.path(), &fs, "alice", tenant);
    for path in ["run", "var/lib/lpanel-agent/postgresql/accounts/alice"] {
        fs.durable_private_directory(Path::new(path)).unwrap();
    }
    fs.write_atomic(
        "/var/lib/lpanel-agent/postgresql/enabled",
        b"15",
        0o600,
        owner(),
    )
    .unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(root.path().join("etc/passwd"))
        .unwrap()
        .write_all(b"postgres:x:105:105::/var/lib/postgresql:/bin/bash\n")
        .unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(root.path().join("etc/group"))
        .unwrap()
        .write_all(b"postgres:x:105:\n")
        .unwrap();
    let mut account = input(tenant);
    for (id, name) in [(189, "alice_failed"), (190, "alice_good")] {
        fs.write_atomic(
            format!("/var/lib/lpanel-agent/postgresql/accounts/alice/{name}"),
            json!({"db_user": name, "request_id": ID, "phase": "ready"})
                .to_string()
                .as_bytes(),
            0o600,
            owner(),
        )
        .unwrap();
        account.databases.push(BackupDatabase {
            id,
            name: name.into(),
            db_user: name.into(),
            engine: DatabaseEngine::Postgresql,
        });
    }
    let good = account.databases[1].clone();
    let ops = Operations::new(fs, Arc::new(Dumps), Default::default());
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = create(&ops, account, owner().gid, deadline, archive_result)
        .await
        .unwrap();
    assert_eq!(
        result["databases"][0]["restore_unsupported_reason"],
        FAILED_DUMP_REASON
    );
    assert!(result["databases"][1]["restore_unsupported_reason"].is_null());
    let store = store(root.path());
    for (db, expected) in [
        (None, b"account files".as_slice()),
        (Some(&good), b"PGDMP successful"),
    ] {
        let mut bytes = Vec::new();
        extract(
            &store,
            store.open_archive(91, ID).unwrap(),
            (tenant, 91, ID, "alice"),
            db,
            deadline,
        )
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
        assert_eq!(bytes, expected);
    }
}

pub(crate) fn capture_site_copy_files(home: &File, output: &File) -> io::Result<()> {
    super::files::archive_site_copy(home, output)
}
