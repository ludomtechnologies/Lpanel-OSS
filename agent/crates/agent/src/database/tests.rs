use std::{collections::HashSet, time::Duration};

use mysql_async::{DriverError, ServerError};

use super::*;
use crate::{command::RealRunner, config_txn::RecoveryHealth};

const DB: DbIdentity<'_> = DbIdentity {
    name: "alice_store",
    db_user: "alice_app",
};
const PASSWORD: &str = "a test value ; # !";
const CREATE_DB: &str = "CREATE DATABASE `alice_store`";
const CREATE_USER: &str =
    "CREATE USER `alice_app`@'localhost' IDENTIFIED BY 'a test value ; # !' ACCOUNT LOCK";
const GRANT: &str = "GRANT ALL PRIVILEGES ON `alice\\_store`.* TO `alice_app`@'localhost'";
const UNLOCK: &str = "ALTER USER `alice_app`@'localhost' ACCOUNT UNLOCK";
const LOCK_USER: &str = "ALTER USER IF EXISTS `alice_app`@'localhost' ACCOUNT LOCK";
const DROP_USER: &str = "DROP USER IF EXISTS `alice_app`@'localhost'";
const KILL_USER: &str = "KILL USER `alice_app`@'localhost'";
const DROP_DB: &str = "DROP DATABASE IF EXISTS `alice_store`";
const FINISH_DELETE: &[&str] = &[LOCK_USER, KILL_USER, DROP_DB, DROP_USER];
const EXACT_SCHEMA_GRANT: &str = "BINARY Db = X'616c6963655c5f73746f7265'";

#[derive(Default)]
struct FakeSession {
    statements: Vec<String>,
    schema: bool,
    tables: usize,
    login: bool,
    locked: bool,
    grants: HashSet<(&'static str, &'static str)>,
    rejected: Option<(&'static str, u16)>,
    lose_reply: Option<&'static str>,
    slow_statement: Option<&'static str>,
    interrupt_drop: bool,
    recreate_on_kill: bool,
    active_sessions: usize,
    kill_requested: bool,
    lock_busy: bool,
    on_operation_lock: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl FakeSession {
    fn provisioned() -> Self {
        Self {
            schema: true,
            tables: 2,
            login: true,
            grants: HashSet::from([("alice_app", "alice\\_store")]),
            ..Self::default()
        }
    }
}

impl SqlSession for FakeSession {
    async fn execute(&mut self, sql: &str) -> Result<(), Error> {
        self.statements.push(sql.to_owned());
        if self.slow_statement == Some(sql) {
            sleep(Duration::from_secs(31)).await;
        }
        if let Some((_, code)) = self.rejected.take_if(|(statement, _)| *statement == sql) {
            return Err(Error::Server(ServerError {
                code,
                state: "HY000".to_owned(),
                message: format!("server rejected {sql}"),
            }));
        }
        match sql {
            CREATE_DB => self.schema = true,
            CREATE_USER => {
                self.login = true;
                self.locked = true;
            }
            GRANT => {
                self.grants.insert(("alice_app", "alice\\_store"));
            }
            LOCK_USER => self.locked = self.login,
            DROP_USER => {
                self.login = false;
                self.grants.retain(|(user, _)| *user != "alice_app");
            }
            KILL_USER => {
                assert!(self.locked || !self.login);
                self.kill_requested = true;
                self.schema |= std::mem::take(&mut self.recreate_on_kill);
            }
            DROP_DB => {
                assert_eq!(self.active_sessions, 0, "database sessions still running");
                if std::mem::take(&mut self.interrupt_drop) {
                    self.tables -= 1;
                    return Err(Error::Driver(DriverError::ConnectionClosed));
                }
                self.schema = false;
                self.tables = 0;
            }
            UNLOCK => self.locked = false,
            _ => panic!("unexpected statement {sql}"),
        }
        if self
            .lose_reply
            .take_if(|statement| *statement == sql)
            .is_some()
        {
            return Err(Error::Driver(DriverError::ConnectionClosed));
        }
        Ok(())
    }

    async fn predicate(&mut self, sql: &str) -> Result<bool, Error> {
        Ok(match sql {
            "SELECT EXISTS(SELECT 1 FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = 'alice_store')" => {
                self.schema
            }
            "SELECT EXISTS(SELECT 1 FROM mysql.global_priv WHERE BINARY User = 'alice_app' AND Host = 'localhost')" => {
                self.login
            }
            s if s.starts_with("SELECT EXISTS(SELECT 1 FROM mysql.db WHERE ") => {
                assert!(sql.contains(EXACT_SCHEMA_GRANT));
                self.grants.iter().any(|&(user, schema)| {
                    let local = user == "alice_app";
                    let exact = schema == "alice\\_store";
                    if sql.contains(" AND NOT ") {
                        local != exact
                    } else if sql.contains(" OR ") {
                        local || exact
                    } else {
                        local && exact
                    }
                })
            }
            s if s.starts_with("SELECT COALESCE(GET_LOCK('lpanel.db.") => {
                if let Some(on_lock) = self.on_operation_lock.take() {
                    on_lock();
                }
                !self.lock_busy
            }
            "SELECT EXISTS(SELECT 1 FROM information_schema.PROCESSLIST WHERE BINARY USER = 'alice_app' AND (HOST = 'localhost' OR HOST LIKE 'localhost:%') AND COMMAND <> 'Connect')" =>
            {
                let active = self.active_sessions > 0;
                if active && self.kill_requested {
                    self.active_sessions -= 1;
                }
                active
            }
            _ => panic!("unexpected query {sql}"),
        })
    }

    async fn authenticates(
        &self,
        _: &DbIdentity<'_>,
        password: &str,
        _: Instant,
    ) -> Result<bool, ResponseError> {
        Ok(self.login && !self.locked && password == PASSWORD)
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn state_dir() -> (tempfile::TempDir, FsRoot) {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    assert!(Pending::load(&fs).unwrap().is_none());
    (root, fs)
}

#[tokio::test]
async fn creates_a_local_user_with_an_exact_database_grant() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::default();
    create_database(&fs, &mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, [CREATE_DB, CREATE_USER, GRANT, UNLOCK]);
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn a_completed_create_can_be_acknowledged_again_with_the_same_credentials() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    create_database(&fs, &mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap();
    let error = create_database(&fs, &mut session, &DB, "a different password", deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(session.statements.is_empty());
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn create_preserves_preexisting_schemas_logins_and_grants() {
    let (_root, fs) = state_dir();
    for mut session in [
        FakeSession {
            schema: true,
            ..FakeSession::default()
        },
        FakeSession {
            login: true,
            ..FakeSession::default()
        },
        FakeSession {
            grants: HashSet::from([("alice_other", "alice\\_store")]),
            ..FakeSession::default()
        },
    ] {
        let error = create_database(&fs, &mut session, &DB, PASSWORD, deadline())
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(session.statements.is_empty());
        assert!(Pending::load(&fs).unwrap().is_none());
    }
}

#[tokio::test]
async fn a_duplicate_create_does_not_clean_up_the_conflicting_resource() {
    let (_root, fs) = state_dir();
    for (sql, code, expected) in [
        (CREATE_DB, 1007, &[CREATE_DB][..]),
        (CREATE_USER, 1396, &[CREATE_DB, CREATE_USER, DROP_DB][..]),
    ] {
        let mut session = FakeSession {
            rejected: Some((sql, code)),
            ..FakeSession::default()
        };
        create_database(&fs, &mut session, &DB, PASSWORD, deadline())
            .await
            .unwrap_err();
        assert_eq!(session.statements, expected);
        assert!(Pending::load(&fs).unwrap().is_none());
    }
}

#[tokio::test]
async fn a_failed_grant_removes_the_new_login_and_database() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        rejected: Some((GRANT, 1144)),
        ..FakeSession::default()
    };
    let error = create_database(&fs, &mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, "could not grant database privileges");
    assert_eq!(
        session.statements,
        [CREATE_DB, CREATE_USER, GRANT, DROP_USER, KILL_USER, DROP_DB]
    );
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_grant_returning_after_the_deadline_is_rolled_back() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        slow_statement: Some(GRANT),
        ..FakeSession::default()
    };
    let error = create_database(&fs, &mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, "request timed out");
    assert_eq!(
        session.statements,
        [CREATE_DB, CREATE_USER, GRANT, DROP_USER, KILL_USER, DROP_DB]
    );
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn a_retry_recovers_ambiguous_creates_after_reopening_agent_state() {
    let (root, fs) = state_dir();
    for (sql, phase, rollback) in [
        (CREATE_DB, Phase::CreateSchema, &[DROP_DB][..]),
        (
            CREATE_USER,
            Phase::CreateLogin,
            &[DROP_USER, KILL_USER, DROP_DB][..],
        ),
        (
            GRANT,
            Phase::CreateLogin,
            &[DROP_USER, KILL_USER, DROP_DB][..],
        ),
    ] {
        let mut session = FakeSession {
            lose_reply: Some(sql),
            ..FakeSession::default()
        };
        let error = create_database(&fs, &mut session, &DB, PASSWORD, deadline())
            .await
            .unwrap_err();
        assert!(
            error
                .message
                .ends_with("database creation recovery is pending")
        );
        let reopened = FsRoot::new(root.path()).unwrap();
        let pending = Pending::load(&reopened).unwrap().unwrap();
        assert_eq!(pending.phase, phase);
        let journal = std::fs::read_to_string(
            root.path()
                .join("var/lib/lpanel-agent/databases/pending.json"),
        )
        .unwrap();
        assert!(!journal.contains(PASSWORD));

        session.statements.clear();
        session.lock_busy = true;
        assert!(recover(&reopened, &mut session).await.is_err());
        assert!(session.statements.is_empty());
        session.lock_busy = false;

        recover(&reopened, &mut session).await.unwrap();
        assert_eq!(session.statements, rollback);
        assert!(!session.login && !session.schema && session.grants.is_empty());
        create_database(&reopened, &mut session, &DB, PASSWORD, deadline())
            .await
            .unwrap();
        assert!(Pending::load(&reopened).unwrap().is_none());
    }
}

#[tokio::test]
async fn recovery_of_a_lost_unlock_reply_preserves_the_committed_database() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        lose_reply: Some(UNLOCK),
        ..FakeSession::default()
    };
    create_database(&fs, &mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap_err();
    assert_eq!(
        Pending::load(&fs).unwrap().unwrap().phase,
        Phase::CreateReady
    );
    assert!(!session.locked);

    session.statements.clear();
    recover(&fs, &mut session).await.unwrap();
    create_database(&fs, &mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, [UNLOCK]);
    assert!(session.login && session.schema && session.grants.len() == 1);
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn create_replay_requires_a_successful_directory_sync_before_unlocking() {
    let (root, fs) = state_dir();
    Pending::new(&DB, Phase::CreateReady)
        .unwrap()
        .store(&fs)
        .unwrap();
    let directory = root.path().join("var/lib/lpanel-agent/databases");
    let displaced = directory.with_extension("displaced");
    let obstruct_directory = {
        let directory = directory.clone();
        let displaced = displaced.clone();
        move || {
            std::fs::rename(&directory, &displaced).unwrap();
            std::fs::write(&directory, "inaccessible directory").unwrap();
        }
    };
    let mut session = FakeSession {
        locked: true,
        on_operation_lock: Some(Box::new(obstruct_directory)),
        ..FakeSession::provisioned()
    };

    let error = recover(&fs, &mut session).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal));
    assert!(session.statements.is_empty());
    assert!(session.locked);

    std::fs::remove_file(&directory).unwrap();
    std::fs::rename(displaced, directory).unwrap();
    assert_eq!(
        Pending::load(&fs).unwrap().unwrap().phase,
        Phase::CreateReady
    );
    recover(&fs, &mut session).await.unwrap();
    assert_eq!(session.statements, [UNLOCK]);
    assert!(!session.locked && session.login && session.schema);
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn recovery_rejects_untrusted_journal_identifiers_before_sending_sql() {
    let (root, fs) = state_dir();
    let pending = Pending::new(&DB, Phase::CreateLogin).unwrap();
    pending.store(&fs).unwrap();
    let path = root
        .path()
        .join("var/lib/lpanel-agent/databases/pending.json");
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["db_user"] = json!("bob_app");
    std::fs::write(path, state.to_string()).unwrap();

    let mut session = FakeSession::default();
    let error = recover(&fs, &mut session).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Internal));
    assert!(session.statements.is_empty());
}

#[tokio::test]
async fn a_drop_timeout_keeps_the_login_locked_and_replays_the_delete() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        rejected: Some((DROP_DB, 1205)),
        ..FakeSession::provisioned()
    };
    let error = delete_database(&fs, &mut session, &DB, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, "could not delete database");
    assert_eq!(session.statements, [LOCK_USER, KILL_USER, DROP_DB]);
    assert!(session.locked && session.login && session.schema && session.grants.len() == 1);
    assert_eq!(
        Pending::load(&fs).unwrap().unwrap().phase,
        Phase::DeleteCommitted
    );

    session.statements.clear();
    recover(&fs, &mut session).await.unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert!(!session.login && !session.schema && session.grants.is_empty());
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn delete_waits_for_active_sessions_before_dropping_the_schema() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        active_sessions: 2,
        ..FakeSession::provisioned()
    };
    delete_database(&fs, &mut session, &DB, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert_eq!(session.active_sessions, 0);
    assert!(!session.login && !session.schema && session.grants.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_drain_timeout_keeps_the_login_locked_without_dropping_the_schema() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        active_sessions: 200,
        ..FakeSession::provisioned()
    };
    let error = delete_database(&fs, &mut session, &DB, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, "database user sessions did not disconnect");
    assert_eq!(session.statements, [LOCK_USER, KILL_USER]);
    assert!(session.locked && session.login && session.schema);
    assert_eq!(
        Pending::load(&fs).unwrap().unwrap().phase,
        Phase::DeleteCommitted
    );

    session.active_sessions = 1;
    session.statements.clear();
    recover(&fs, &mut session).await.unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn recovery_finishes_a_drop_interrupted_after_removing_some_tables() {
    let (root, fs) = state_dir();
    let mut session = FakeSession {
        interrupt_drop: true,
        ..FakeSession::provisioned()
    };
    delete_database(&fs, &mut session, &DB, deadline())
        .await
        .unwrap_err();
    assert!(session.schema && session.login && session.locked);
    assert_eq!(session.tables, 1);

    let reopened = FsRoot::new(root.path()).unwrap();
    assert_eq!(
        Pending::load(&reopened).unwrap().unwrap().phase,
        Phase::DeleteCommitted
    );
    session.statements.clear();
    recover(&reopened, &mut session).await.unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert_eq!(session.tables, 0);
    assert!(!session.schema && !session.login && session.grants.is_empty());
    assert!(Pending::load(&reopened).unwrap().is_none());
}

#[tokio::test]
async fn a_delete_retry_finishes_after_a_lost_lock_or_drop_reply() {
    let (_root, fs) = state_dir();
    for sql in [LOCK_USER, DROP_DB, DROP_USER] {
        let mut session = FakeSession {
            lose_reply: Some(sql),
            ..FakeSession::provisioned()
        };
        delete_database(&fs, &mut session, &DB, deadline())
            .await
            .unwrap_err();
        assert_eq!(
            Pending::load(&fs).unwrap().unwrap().phase,
            Phase::DeleteCommitted
        );

        recover(&fs, &mut session).await.unwrap();
        let completed = session.statements.clone();
        delete_database(&fs, &mut session, &DB, deadline())
            .await
            .unwrap();
        assert_eq!(session.statements, completed);
        assert!(!session.login && !session.schema && session.grants.is_empty());
        assert!(Pending::load(&fs).unwrap().is_none());
    }
}

#[tokio::test]
async fn legacy_delete_with_a_surviving_schema_keeps_its_journal() {
    let (_root, fs) = state_dir();
    Pending::new(&DB, Phase::DeleteSchema)
        .unwrap()
        .store(&fs)
        .unwrap();
    let mut session = FakeSession::provisioned();

    let error = recover(&fs, &mut session).await.unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(error.message.contains("may have removed tables"));
    assert!(session.statements.is_empty());
    assert_eq!(
        Pending::load(&fs).unwrap().unwrap().phase,
        Phase::DeleteSchema
    );
}

#[tokio::test]
async fn legacy_delete_removes_a_schema_recreated_before_the_login_disconnects() {
    let (_root, fs) = state_dir();
    Pending::new(&DB, Phase::DeleteSchema)
        .unwrap()
        .store(&fs)
        .unwrap();
    let mut session = FakeSession {
        schema: false,
        recreate_on_kill: true,
        ..FakeSession::provisioned()
    };
    recover(&fs, &mut session).await.unwrap();
    assert_eq!(session.statements, [DROP_USER, KILL_USER, DROP_DB]);
    assert!(!session.login && !session.schema && session.grants.is_empty());
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn delete_refuses_same_account_mismatches_and_unproven_pairs() {
    let (_root, fs) = state_dir();
    for (schema, login, grants) in [
        (
            true,
            true,
            vec![
                ("alice_app", "alice\\_other"),
                ("alice_other", "alice\\_store"),
            ],
        ),
        (true, true, vec![("alice_app", "alice_store")]),
        (
            true,
            true,
            vec![
                ("alice_app", "alice\\_store"),
                ("alice_app", "alice\\_other"),
            ],
        ),
        (true, false, vec![]),
        (false, false, vec![("alice_other", "alice\\_store")]),
        (false, true, vec![("alice_app", "alice\\_other")]),
    ] {
        let mut session = FakeSession {
            schema,
            login,
            grants: grants.into_iter().collect(),
            ..FakeSession::default()
        };
        let error = delete_database(&fs, &mut session, &DB, deadline())
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(session.statements.is_empty());
        assert!(Pending::load(&fs).unwrap().is_none());
    }
}

#[tokio::test]
async fn delete_handles_a_missing_schema_with_its_original_grant() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        schema: false,
        ..FakeSession::provisioned()
    };
    delete_database(&fs, &mut session, &DB, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert!(!session.login && session.grants.is_empty());
}

#[tokio::test]
async fn both_rpcs_reject_cross_account_names_and_users_before_connecting() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("etc")).unwrap();
    std::fs::write(root.path().join("etc/passwd"), "").unwrap();
    let ops = Operations::new(
        FsRoot::new(root.path()).unwrap(),
        std::sync::Arc::new(RealRunner),
        RecoveryHealth::default(),
    );

    for op in ["db.create", "db.delete"] {
        for (name, db_user) in [("bob_store", DB.db_user), (DB.name, "bob_app")] {
            let mut params = json!({"user": "alice", "name": name, "db_user": db_user});
            if op == "db.create" {
                params["password"] = json!(PASSWORD);
            }
            let request = json!({"id": "db", "op": op, "params": params});
            let reply =
                crate::dispatch_with_context(request.to_string().as_bytes(), deadline(), &ops)
                    .await;
            assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
        }
    }
}
