use std::{os::unix::process::ExitStatusExt, sync::Arc};

use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth, dispatch_with_context};

use super::*;

const REQUEST_ID: &str = "aabbccddeeff00112233445566778899";
const PASSWORD: &str = "test database password";

pub(super) fn reply(code: i32, stdout: &str) -> io::Result<Output> {
    Ok(Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: Vec::new(),
    })
}

fn prepare() -> (tempfile::TempDir, FsRoot) {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    for name in ["etc", "run", "var/lib"] {
        std::fs::create_dir_all(root.path().join(name)).unwrap();
    }
    fs.durable_private_directory(Path::new("/var/lib/lpanel-agent/accounts"))
        .unwrap();
    for (user, uid) in [("alice", 1200), ("bob", 1201)] {
        let owner = Owner { uid, gid: uid };
        fs.write_atomic(
            format!("/var/lib/lpanel-agent/accounts/{user}.json"),
            json!({"disk_mb": null, "state": {"phase": "ready", "owner": owner, "suspended": false, "quota_enforced": false}}).to_string().as_bytes(),
            0o600,
            agent_owner(),
        ).unwrap();
    }
    fs.write_atomic("/etc/passwd", b"alice:x:1200:1200:Lpanel hosting account:/home/alice:/usr/sbin/nologin\nbob:x:1201:1201:Lpanel hosting account:/home/bob:/usr/sbin/nologin\npostgres:x:105:105::/var/lib/postgresql:/bin/bash\n", 0o644, agent_owner()).unwrap();
    fs.write_atomic(
        "/etc/group",
        b"alice:x:1200:\nbob:x:1201:\npostgres:x:105:\n",
        0o644,
        agent_owner(),
    )
    .unwrap();
    fs.write_atomic(
        "/etc/shadow",
        b"alice:!:20000:0:99999:7:::\nbob:!:20000:0:99999:7:::\n",
        0o600,
        agent_owner(),
    )
    .unwrap();
    fs.durable_private_directory(Path::new(DIRECTORY)).unwrap();
    fs.write_atomic(
        "/var/lib/lpanel-agent/postgresql/enabled",
        b"15",
        0o600,
        agent_owner(),
    )
    .unwrap();
    (root, fs)
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

async fn rpc(ops: &Operations, name: &str, params: Value) -> Value {
    let request = json!({"id": "pg", "op": format!("postgresql.{name}"), "params": params});
    serde_json::to_value(
        dispatch_with_context(request.to_string().as_bytes(), deadline(), ops).await,
    )
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn provisioning_publishes_tenant_login_only_after_isolation_and_can_be_reconciled() {
    let (_root, fs) = prepare();
    // A lost reply while enabling the login leaves the agent receipt in Creating.
    let runner = Arc::new(FakeRunner::new([
        reply(0, "f|f|f|f"),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(1, ""),
        reply(0, "t|t|t|t"),
    ]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    let pair = json!({"user": "alice", "name": "alice_blog", "db_user": "alice_writer"});
    let mut create = pair.clone();
    create["password"] = PASSWORD.into();
    create["request_id"] = REQUEST_ID.into();
    create["max_user_connections"] = 7.into();
    assert_eq!(
        rpc(&ops, "create", create).await["error"]["code"],
        "command_failed"
    );
    assert_eq!(
        receipt(&fs, "alice", "alice_blog").unwrap().unwrap().phase,
        Phase::Creating
    );
    let mut reconcile = pair;
    reconcile["request_id"] = REQUEST_ID.into();
    assert_eq!(
        rpc(&ops, "reconcile", reconcile).await["result"]["created"],
        true
    );
    assert_eq!(
        receipt(&fs, "alice", "alice_blog").unwrap().unwrap().phase,
        Phase::Ready
    );
    let calls = runner.calls();
    let sql: Vec<_> = calls
        .iter()
        .map(|call| std::str::from_utf8(call.stdin_bytes().unwrap()).unwrap())
        .collect();
    assert!(
        sql[1].contains("NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS")
    );
    assert!(sql[3].contains("ALLOW_CONNECTIONS false"));
    assert!(sql[3].contains("pg_advisory_lock(hashtextextended('lpanel-postgresql:alice'"));
    assert!(sql[4].contains("REVOKE ALL ON DATABASE \"alice_blog\" FROM PUBLIC"));
    assert!(sql[4].contains("ON DATABASE \"alice_blog\" TO \"alice_writer\""));
    assert!(sql[4].contains("REVOKE TEMPORARY ON DATABASE"));
    assert!(!sql[4].contains("GRANT CONNECT, CREATE, TEMPORARY"));
    assert!(sql[4].contains("GRANT pg_read_all_data TO \"lpanel_dump_alice_blog\""));
    assert!(sql[4].contains("REVOKE \"alice_writer\" FROM \"lpanel_dump_alice_blog\""));
    for setting in [
        "statement_timeout",
        "idle_in_transaction_session_timeout",
        "lock_timeout",
    ] {
        assert!(sql[4].contains(setting));
    }
    assert!(sql[5].contains("REVOKE ALL ON SCHEMA public FROM PUBLIC"));
    assert!(sql[6].contains("LOGIN PASSWORD 'SCRAM-SHA-256$"));
    assert!(sql[6].contains("CONNECTION LIMIT 7"));
    assert!(sql.iter().all(|input| !input.contains(PASSWORD)));
    assert!(
        calls
            .iter()
            .all(|call| !format!("{call:?}").contains(PASSWORD))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn exhausted_connection_budget_rolls_back_provisioning_before_returning_conflict() {
    let (_root, fs) = prepare();
    let runner = Arc::new(FakeRunner::new([
        reply(0, "f|f|f|f"),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, "f"), // The other tenant logins have reserved too many slots.
        reply(0, "t|t|t|f"),
        reply(0, ""), // Fence the logins.
        reply(0, ""), // Terminate their sessions.
        reply(0, ""), // No dependencies in other databases.
        reply(0, ""), // Revoke database ACLs.
        reply(0, ""), // Resolve dependencies in the tenant database.
        reply(0, ""), // Drop roles.
        reply(0, ""), // Drop database.
    ]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    let response = rpc(
        &ops,
        "create",
        json!({
            "user": "alice", "name": "alice_blog", "db_user": "alice_writer", "password": PASSWORD,
            "request_id": REQUEST_ID, "max_user_connections": 100,
        }),
    )
    .await;
    assert_eq!(response["error"]["code"], "conflict");
    assert!(receipt(&fs, "alice", "alice_blog").unwrap().is_none());

    let calls = runner.calls();
    let admission = std::str::from_utf8(calls[6].stdin_bytes().unwrap()).unwrap();
    assert!(
        admission.contains(
            "pg_advisory_xact_lock(hashtextextended('lpanel-postgresql:connection-budget'"
        )
    );
    assert!(admission.contains("COALESCE(sum(GREATEST(existing, requested)), 0) <= LEAST(124,"));
    assert!(admission.contains("GREATEST(connected, configured)"));
    assert!(admission.contains("FROM pg_roles LEFT JOIN sessions ON usesysid = oid"));
    assert!(admission.contains("1)) AS budget_available FROM counted"));
    assert!(admission.contains("NOT starts_with(rolname, 'lpanel_dump_')"));
    assert!(admission.contains(
        "\\if :budget_available\n             ALTER ROLE \"alice_writer\" LOGIN PASSWORD"
    ));
    assert!(admission.contains("CONNECTION LIMIT 100;"));
    assert!(admission.contains("\\else\n             ROLLBACK;"));
    let cleanup = std::str::from_utf8(calls[14].stdin_bytes().unwrap()).unwrap();
    assert!(cleanup.contains("DROP DATABASE IF EXISTS \"alice_blog\""));
}

#[tokio::test(flavor = "current_thread")]
async fn plan_changes_admit_all_of_an_accounts_logins_together_and_rotation_still_works() {
    let (_root, fs) = prepare();
    let runner = Arc::new(FakeRunner::new([
        reply(0, "f"),
        reply(0, "t"),
        reply(0, "f"),
        reply(0, ""),
    ]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    for name in ["alice_blog", "alice_shop"] {
        store(
            &fs,
            "alice",
            name,
            &Receipt {
                db_user: name.into(),
                request_id: REQUEST_ID.into(),
                phase: Phase::Ready,
            },
        )
        .unwrap();
    }
    assert!(matches!(
        apply_connection_limit(&ops, "alice", 100, deadline())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    ));
    apply_connection_limit(&ops, "alice", 10, deadline())
        .await
        .unwrap();
    let response = rpc(
        &ops,
        "set_password",
        json!({
            "user": "alice", "name": "alice_blog", "db_user": "alice_blog", "password": PASSWORD,
            "max_user_connections": 100,
        }),
    )
    .await;
    assert_eq!(response["result"]["db_user"], "alice_blog");
    let calls = runner.calls();
    let increase = std::str::from_utf8(calls[0].stdin_bytes().unwrap()).unwrap();
    assert!(increase.contains("CASE WHEN rolname IN ('alice_blog','alice_shop') THEN 100"));
    let decrease = std::str::from_utf8(calls[1].stdin_bytes().unwrap()).unwrap();
    assert!(decrease.contains("NOT COALESCE(bool_or(requested > existing), false)"));
    assert!(decrease.contains("ALTER ROLE \"alice_blog\" CONNECTION LIMIT 10;"));
    assert!(decrease.contains("ALTER ROLE \"alice_shop\" CONNECTION LIMIT 10;"));
    let rotate = std::str::from_utf8(calls[3].stdin_bytes().unwrap()).unwrap();
    assert!(rotate.contains("ALTER ROLE \"alice_blog\" PASSWORD 'SCRAM-SHA-256$"));
    assert!(!rotate.contains("CONNECTION LIMIT"));
}

#[tokio::test]
async fn plan_preflight_checks_the_combined_budget_without_altering_a_role() {
    let (_root, fs) = prepare();
    let runner = Arc::new(FakeRunner::new([reply(0, "f")]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    for user in ["alice", "bob"] {
        let name = format!("{user}_blog");
        store(
            &fs,
            user,
            &name,
            &Receipt {
                db_user: name.clone(),
                request_id: REQUEST_ID.into(),
                phase: Phase::Ready,
            },
        )
        .unwrap();
    }
    let response = rpc(
        &ops,
        "validate_connection_limits",
        json!({
            "users": ["bob", "alice"], "max_user_connections": 100,
        }),
    )
    .await;
    assert_eq!(response["error"]["code"], "conflict");
    let calls = runner.calls();
    let sql = std::str::from_utf8(calls[0].stdin_bytes().unwrap()).unwrap();
    assert!(sql.contains("rolname IN ('alice_blog','bob_blog') THEN 100"));
    assert!(!sql.contains("ALTER ROLE"));
}

#[tokio::test]
async fn plan_compensation_restores_exact_limits_despite_lingering_sessions() {
    let (_root, fs) = prepare();
    let runner = Arc::new(FakeRunner::new([reply(0, "t")]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    for name in ["alice_blog", "alice_shop"] {
        store(
            &fs,
            "alice",
            name,
            &Receipt {
                db_user: name.into(),
                request_id: REQUEST_ID.into(),
                phase: Phase::Ready,
            },
        )
        .unwrap();
    }
    let previous = [("alice_blog".into(), 21), ("alice_shop".into(), 12)].into();
    restore_connection_limits(&ops, "alice", &previous, deadline())
        .await
        .unwrap();
    let calls = runner.calls();
    let sql = std::str::from_utf8(calls[0].stdin_bytes().unwrap()).unwrap();
    assert!(sql.contains("sum(COALESCE(requested, configured))"));
    assert!(sql.contains("CASE rolname WHEN 'alice_blog' THEN 21 WHEN 'alice_shop' THEN 12 END"));
    assert!(sql.contains("ALTER ROLE \"alice_blog\" CONNECTION LIMIT 21;"));
    assert!(sql.contains("ALTER ROLE \"alice_shop\" CONNECTION LIMIT 12;"));
}

#[tokio::test(flavor = "current_thread")]
async fn interrupted_receipt_staging_cannot_block_creation_or_account_cleanup() {
    let (_root, fs) = prepare();
    let directory = receipt_dir("alice");
    fs.durable_private_directory(&directory).unwrap();
    let before_rename = directory.join(".lpanel-Az0129");
    fs.durable_private_directory(&before_rename).unwrap();
    fs.write_atomic(
        before_rename.join("content"),
        b"unpublished receipt",
        0o600,
        agent_owner(),
    )
    .unwrap();
    let runner = Arc::new(FakeRunner::new([
        reply(0, "f|f|f|f"),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, "t"),
        reply(0, "t|t|t|t"),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
    ]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    let response = rpc(
        &ops,
        "create",
        json!({
            "user": "alice", "name": "alice_blog", "db_user": "alice_writer", "password": PASSWORD,
            "request_id": REQUEST_ID,
        }),
    )
    .await;
    assert_eq!(response["result"]["name"], "alice_blog");
    assert!(
        !fs.service_path_exists(&before_rename, agent_owner().uid)
            .unwrap()
    );

    let after_rename = directory.join(".lpanel-Bz0129");
    fs.durable_private_directory(&after_rename).unwrap();
    let invalid = directory.join(".lpanel-Cz0129");
    fs.write_atomic(&invalid, b"unexpected regular file", 0o600, agent_owner())
        .unwrap();
    let _lock = ops
        .lock_account_database("alice", deadline())
        .await
        .unwrap();
    cleanup_account(&ops, "alice", deadline()).await.unwrap();
    assert!(
        !fs.service_path_exists(&after_rename, agent_owner().uid)
            .unwrap()
    );
    assert!(receipt(&fs, "alice", "alice_blog").unwrap().is_none());
    assert!(!fs.service_path_exists(&invalid, agent_owner().uid).unwrap());
    assert_eq!(runner.calls().len(), 15);
}

#[tokio::test(flavor = "current_thread")]
async fn tenant_operations_require_the_recorded_account_login_and_request_identity() {
    let (_root, fs) = prepare();
    let runner = Arc::new(FakeRunner::new([]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    store(
        &fs,
        "alice",
        "alice_blog",
        &Receipt {
            db_user: "alice_writer".into(),
            request_id: REQUEST_ID.into(),
            phase: Phase::Ready,
        },
    )
    .unwrap();
    let reply = rpc(
        &ops,
        "delete",
        json!({
            "user": "bob", "name": "alice_blog", "db_user": "alice_writer",
        }),
    )
    .await;
    assert_eq!(reply["error"]["code"], "validation");
    let reply = rpc(
        &ops,
        "set_password",
        json!({
            "user": "alice", "name": "alice_blog", "db_user": "alice_other", "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(reply["error"]["code"], "conflict");
    let reply = rpc(
        &ops,
        "delete",
        json!({
            "user": "alice", "name": "alice_blog", "db_user": "alice_writer",
            "request_id": "11111111111111111111111111111111",
        }),
    )
    .await;
    assert_eq!(reply["error"]["code"], "conflict");
    assert!(runner.calls().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn interrupted_deletion_retries_only_the_saved_pair() {
    let (_root, fs) = prepare();
    let runner = Arc::new(FakeRunner::new([
        reply(0, "t|t|t|t"),
        reply(0, ""),
        reply(0, ""),
        reply(0, "bob_blog"),
        reply(1, ""), // Foreign dependency cleanup is refused once.
        reply(0, "t|t|t|f"),
        reply(0, ""),
        reply(0, ""),
        reply(0, "bob_blog"),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
        reply(0, ""),
    ]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    for (user, name) in [("alice", "alice_blog"), ("bob", "bob_blog")] {
        store(
            &fs,
            user,
            name,
            &Receipt {
                db_user: name.to_owned(),
                request_id: REQUEST_ID.into(),
                phase: Phase::Ready,
            },
        )
        .unwrap();
    }
    let pair = json!({"user": "alice", "name": "alice_blog", "db_user": "alice_blog"});
    assert_eq!(
        rpc(&ops, "delete", pair.clone()).await["error"]["code"],
        "command_failed"
    );
    assert_eq!(
        receipt(&fs, "alice", "alice_blog").unwrap().unwrap().phase,
        Phase::Deleting
    );
    assert_eq!(rpc(&ops, "delete", pair).await["result"]["deleted"], true);
    assert!(receipt(&fs, "alice", "alice_blog").unwrap().is_none());
    assert_eq!(
        receipt(&fs, "bob", "bob_blog").unwrap().unwrap().phase,
        Phase::Ready
    );
    let calls = runner.calls();
    let revoke = std::str::from_utf8(calls[1].stdin_bytes().unwrap()).unwrap();
    assert!(revoke.contains("NOLOGIN PASSWORD NULL"));
    let foreign = std::str::from_utf8(calls[9].stdin_bytes().unwrap()).unwrap();
    assert!(calls[9].args.iter().any(|arg| arg == "bob_blog"));
    assert!(foreign.contains("DROP OWNED BY \"alice_blog\", \"lpanel_dump_alice_blog\" RESTRICT"));
    assert!(!foreign.contains("DROP DATABASE"));
    let own = std::str::from_utf8(calls[11].stdin_bytes().unwrap()).unwrap();
    assert!(
        own.contains("REASSIGN OWNED BY \"alice_blog\", \"lpanel_dump_alice_blog\" TO postgres")
    );
    let roles = std::str::from_utf8(calls[12].stdin_bytes().unwrap()).unwrap();
    assert!(roles.contains("DROP ROLE \"alice_blog\", \"lpanel_dump_alice_blog\""));
    assert!(
        std::str::from_utf8(calls[13].stdin_bytes().unwrap())
            .unwrap()
            .contains("DROP DATABASE IF EXISTS \"alice_blog\" WITH (FORCE)")
    );
    assert!(calls[..13].iter().all(|call| {
        !std::str::from_utf8(call.stdin_bytes().unwrap())
            .unwrap()
            .contains("DROP DATABASE")
    }));
}

#[tokio::test(flavor = "current_thread")]
async fn postgres_restore_fails_closed_before_running_a_command() {
    use std::io::Write;

    let (_root, fs) = prepare();
    let runner = Arc::new(FakeRunner::new([reply(0, "")]));
    let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
    store(
        &fs,
        "alice",
        "alice_blog",
        &Receipt {
            db_user: "alice_writer".into(),
            request_id: REQUEST_ID.into(),
            phase: Phase::Ready,
        },
    )
    .unwrap();
    let db = validate::BackupDatabase {
        id: 5,
        name: "alice_blog".into(),
        db_user: "alice_writer".into(),
        engine: validate::DatabaseEngine::Postgresql,
    };
    let dump = || {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"PGDMP example").unwrap();
        file
    };
    let error = restore(
        &ops,
        "alice",
        &db,
        PASSWORD,
        agent_owner(),
        dump(),
        deadline(),
    )
    .await
    .unwrap_err();
    assert!(error.message.contains("requires a free-space reading"));
    assert!(runner.calls().is_empty());

    const CAPACITY: u64 = 2 << 30;
    let ops_for_storage = |fs| Operations::new(fs, runner.clone(), RecoveryHealth::default());
    let low_space = ops_for_storage(fs.clone().with_mount_usage(|path| match path {
        path if STORAGE_PATHS.contains(&path) => Ok([CAPACITY, CAPACITY, 0, 0]),
        TEMP_STORAGE_PATH => Ok([CAPACITY, 1, 0, 0]),
        _ => panic!("unexpected mount: {path}"),
    }));
    let error = restore(
        &low_space,
        "alice",
        &db,
        PASSWORD,
        agent_owner(),
        dump(),
        deadline(),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .message
            .contains("Insufficient PostgreSQL restore headroom")
    );
    assert!(runner.calls().is_empty());

    let enough_space = ops_for_storage(fs.with_mount_usage(|path| match path {
        path if STORAGE_PATHS.contains(&path) => Ok([CAPACITY, CAPACITY, 0, 0]),
        TEMP_STORAGE_PATH => Err(io::ErrorKind::NotFound.into()),
        _ => panic!("unexpected mount: {path}"),
    }));
    restore(
        &enough_space,
        "alice",
        &db,
        PASSWORD,
        agent_owner(),
        dump(),
        deadline(),
    )
    .await
    .unwrap();
    let calls = runner.calls();
    assert!(
        calls[0]
            .args
            .iter()
            .any(|arg| arg == "/usr/lib/postgresql/15/bin/pg_restore")
    );
    assert!(
        calls[0]
            .args
            .iter()
            .any(|arg| arg == "--single-transaction")
    );
    assert!(calls[0].args.iter().any(|arg| arg == "--no-owner"));
    assert!(calls[0].args.iter().any(|arg| arg == "alice_writer"));
    assert!(calls[0].input_file().is_some());
    assert!(!format!("{:?}", calls[0]).contains(PASSWORD));
}

#[tokio::test(flavor = "current_thread")]
async fn dump_keeps_the_backup_login_rls_bypass_and_revokes_it_even_on_failure() {
    for status in [0, 1] {
        let (_root, fs) = prepare();
        let runner = FakeRunner::new([reply(0, ""), reply(status, ""), reply(0, "")]);
        let cluster = Cluster {
            fs: &fs,
            runner: &runner,
            major: "15".into(),
            account: Some("alice"),
            owner: agent_owner(),
            deadline: deadline(),
        };
        let result =
            backup::dump_database(cluster, "alice_blog", tempfile::tempfile().unwrap(), 4096).await;
        assert_eq!(result.is_ok(), status == 0);
        let calls = runner.calls();
        let login = std::str::from_utf8(calls[0].stdin_bytes().unwrap()).unwrap();
        assert!(login.contains(
            "ALTER ROLE \"lpanel_dump_alice_blog\" INHERIT BYPASSRLS LOGIN PASSWORD 'SCRAM-SHA-256$"
        ));
        let args: Vec<_> = calls[1]
            .args
            .iter()
            .map(|value| value.to_string_lossy())
            .collect();
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--username", "lpanel_dump_alice_blog"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--dbname", "alice_blog"])
        );
        assert!(!args.contains(&"--role".into()));
        assert!(!args.contains(&"--enable-row-security".into()));
        let passfile = args
            .iter()
            .find_map(|arg| arg.strip_prefix("PGPASSFILE="))
            .unwrap();
        assert!(!Path::new(passfile).exists());
        let cleanup = std::str::from_utf8(calls[2].stdin_bytes().unwrap()).unwrap();
        assert!(
            cleanup.contains(
                "ALTER ROLE \"lpanel_dump_alice_blog\" NOLOGIN NOBYPASSRLS PASSWORD NULL"
            )
        );
    }
}

#[test]
fn an_existing_hosting_login_cannot_become_the_postgresql_peer_identity() {
    let (_root, fs) = prepare();
    let passwd = fs.system_path("/etc/passwd");
    let params = json!({"user": "postgres"});
    let params = params.as_object().unwrap();
    assert_eq!(system_owner(&fs).unwrap().uid, 105);
    fs.write_atomic(
        "/etc/passwd",
        b"postgres:x:1202:1202::/home/postgres:/usr/sbin/nologin\n",
        0o644,
        agent_owner(),
    )
    .unwrap();
    assert!(account::postgresql_system_owner(&fs).is_err());
    assert!(validate::account_create_params(params, &passwd).is_err());
    assert!(validate::account_delete_params(params, &passwd).is_ok());
}
