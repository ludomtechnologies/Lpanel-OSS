use std::{collections::HashSet, time::Duration};

use mysql_async::{DriverError, ServerError};
use tokio::sync::oneshot;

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
const ACCOUNT_CLEANUP: &[&str] = &[LOCK_USER, KILL_USER, DROP_USER, DROP_DB];
const EXACT_SCHEMA_GRANT: &str = "BINARY Db = X'616c6963655c5f73746f7265'";
const CHANGE_PASSWORD: &str =
    "SET PASSWORD FOR `alice_app`@'localhost' = PASSWORD('a test value ; # !')";

#[derive(Default)]
pub(crate) struct FakeSession {
    pub(crate) statements: Vec<String>,
    pub(crate) name_queries: Vec<String>,
    pub(crate) operation_locks: Vec<String>,
    list_rows: Vec<(&'static str, &'static str)>,
    inventory_rows: Vec<(&'static str, &'static str)>,
    pub(crate) schema: bool,
    tables: usize,
    pub(crate) login: bool,
    locked: bool,
    grants: HashSet<(&'static str, &'static str)>,
    pub(crate) rejected: Option<(&'static str, u16)>,
    lose_reply: Option<&'static str>,
    slow_statement: Option<&'static str>,
    interrupt_drop: bool,
    recreate_on_kill: bool,
    active_sessions: usize,
    kill_requested: bool,
    lock_busy: bool,
    on_operation_lock: Option<Box<dyn FnOnce() + Send + Sync>>,
    pub(crate) before_schema_drop: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

impl FakeSession {
    pub(crate) fn provisioned() -> Self {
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
                if let Some((started, resume)) = self.before_schema_drop.take() {
                    started.send(()).unwrap();
                    resume.await.unwrap();
                }
                if std::mem::take(&mut self.interrupt_drop) {
                    self.tables -= 1;
                    return Err(Error::Driver(DriverError::ConnectionClosed));
                }
                self.schema = false;
                self.tables = 0;
            }
            UNLOCK => self.locked = false,
            CHANGE_PASSWORD => assert!(self.login),
            "ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK"
            | "KILL USER `alice_extra`@'localhost'" => {}
            "DROP USER IF EXISTS `alice_extra`@'localhost'" => {
                self.inventory_rows
                    .retain(|&row| row != ("login", "alice_extra"));
            }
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
            s if s.contains("OR EXISTS(SELECT 1 FROM mysql.global_priv") => {
                let prefix = s
                    .split_once("= BINARY '")
                    .unwrap()
                    .1
                    .split_once('\'')
                    .unwrap()
                    .0;
                let account = prefix.strip_suffix('_').unwrap();
                assert!(s.contains(&format!("CONCAT('{account}', X'5c5f')")));
                (self.schema && DB.name.starts_with(prefix))
                    || (self.login && DB.db_user.starts_with(prefix))
                    || self.grants.iter().any(|(user, db)| {
                        user.starts_with(prefix) || db.starts_with(&format!("{account}\\_"))
                    })
                    || self
                        .inventory_rows
                        .iter()
                        .any(|(_, name)| name.starts_with(prefix))
            }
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
                self.operation_locks.push(sql.to_owned());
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
            s if s.contains("PROCESSLIST WHERE BINARY USER = 'alice_extra'") => false,
            _ => panic!("unexpected query {sql}"),
        })
    }

    async fn names(&mut self, sql: &str) -> Result<Vec<(String, String)>, Error> {
        self.name_queries.push(sql.to_owned());
        let mut rows = Vec::new();
        match sql {
            s if s.starts_with("SELECT s.SCHEMA_NAME, g.User") => {
                rows.extend_from_slice(&self.list_rows);
            }
            s if s.starts_with("SELECT 'login' AS kind, User AS name") => {
                if self.schema {
                    rows.push(("schema", DB.name));
                }
                if self.login {
                    rows.push(("login", DB.db_user));
                }
                rows.extend_from_slice(&self.inventory_rows);
                let prefix = s
                    .split_once("= BINARY '")
                    .unwrap()
                    .1
                    .split_once('\'')
                    .unwrap()
                    .0;
                let account = prefix.strip_suffix('_').unwrap();
                rows.retain(|(_, name)| validate::db_identifier(account, name).is_ok());
                rows.sort_unstable();
                rows.truncate(CLEANUP_BATCH);
            }
            _ => panic!("unexpected query {sql}"),
        }
        Ok(rows
            .into_iter()
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect())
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
async fn database_rpcs_reject_cross_account_names_and_users_before_connecting() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("etc")).unwrap();
    std::fs::write(root.path().join("etc/passwd"), "").unwrap();
    let ops = Operations::new(
        FsRoot::new(root.path()).unwrap(),
        std::sync::Arc::new(RealRunner),
        RecoveryHealth::default(),
    );

    for op in ["db.create", "db.delete", "db.set_password"] {
        for (name, db_user) in [("bob_store", DB.db_user), (DB.name, "bob_app")] {
            let mut params = json!({"user": "alice", "name": name, "db_user": db_user});
            if op != "db.delete" {
                params["password"] = json!(PASSWORD);
            }
            let request = json!({"id": "db", "op": op, "params": params});
            let reply =
                crate::dispatch_with_context(request.to_string().as_bytes(), deadline(), &ops)
                    .await;
            assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
        }
    }
    for params in [
        json!({"user": "alice", "name": "bob_store"}),
        json!({"user": "alice", "db_user": "bob_app"}),
        json!({"user": "alice_", "prefix": "bob"}),
    ] {
        let request = json!({"id": "db", "op": "db.list", "params": params});
        let reply =
            crate::dispatch_with_context(request.to_string().as_bytes(), deadline(), &ops).await;
        assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
    }
}

#[tokio::test]
async fn changes_only_the_password_of_an_exclusive_local_pair() {
    let mut session = FakeSession::provisioned();
    session.grants.insert(("alice_app", "alice\\_other"));
    let error = set_password(&mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(session.statements.is_empty());

    session.grants.remove(&("alice_app", "alice\\_other"));
    session.locked = true;
    set_password(&mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, [CHANGE_PASSWORD]);
    assert!(session.locked);

    session.rejected = Some((CHANGE_PASSWORD, 1819));
    let error = set_password(&mut session, &DB, PASSWORD, deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::CommandFailed));
    assert!(!error.message.contains(PASSWORD));
}

#[tokio::test]
async fn lists_only_valid_pairs_in_the_requested_namespace() {
    let mut session = FakeSession {
        list_rows: vec![
            (DB.name, DB.db_user),
            ("alice_store", "bob_app"),
            ("bob_store", "alice_app"),
            ("alice2_store", "alice2_app"),
            ("alice_dc_backup", "alice_app"),
            ("alice_store", "Alice_app"),
        ],
        ..FakeSession::default()
    };
    let (_root, fs) = state_dir();
    let reply = run_request(&fs, &mut session, "alice", Request::List, deadline())
        .await
        .unwrap();
    assert_eq!(
        reply,
        json!({"databases": [{"name": DB.name, "db_user": DB.db_user}]})
    );
    let query = &session.name_queries[0];
    assert!(query.contains("LEFT(BINARY s.SCHEMA_NAME, 6) = BINARY 'alice_'"));
    assert!(query.contains("LEFT(BINARY g.User, 6) = BINARY 'alice_'"));
    assert!(query.contains("g.Host = 'localhost'"));
    assert!(query.contains("BINARY REPLACE(s.SCHEMA_NAME, '_', X'5c5f')"));
    assert!(session.statements.is_empty());
}

#[tokio::test]
async fn account_cleanup_revokes_all_logins_before_retrying_a_blocked_schema_drop() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        rejected: Some((DROP_DB, 1205)),
        ..FakeSession::provisioned()
    };
    delete_database(&fs, &mut session, &DB, deadline())
        .await
        .unwrap_err();
    let pending = Pending::load(&fs).unwrap().unwrap();
    assert_eq!(pending.phase, Phase::DeleteCommitted);
    assert!(session.login && session.locked && session.schema);
    session.inventory_rows.push(("login", "alice_extra"));
    let lock = new_operation_lock().unwrap();

    let revoke_and_drop = [
        LOCK_USER,
        KILL_USER,
        DROP_USER,
        "ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK",
        "KILL USER `alice_extra`@'localhost'",
        "DROP USER IF EXISTS `alice_extra`@'localhost'",
        DROP_DB,
    ];
    for expected in [revoke_and_drop.as_slice(), &[DROP_DB]] {
        session.statements.clear();
        session.rejected = Some((DROP_DB, 1205));
        let error = cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
            .await
            .unwrap_err();
        assert_eq!(error.message, "could not delete database");
        assert!(session.schema);
        assert!(!session.login && session.inventory_rows.is_empty());
        assert_eq!(session.statements, expected);
        assert!(Pending::load(&fs).unwrap().is_none());
    }
    let locks = &session.operation_locks;
    assert_eq!(locks.len(), 4);
    assert_eq!(locks[0], locks[2]);
    assert_eq!(locks[1], locks[3]);
    assert_ne!(locks[0], locks[1]);

    cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap();
    assert!(!session.schema);
}

#[tokio::test]
async fn account_cleanup_never_unlocks_a_login_from_a_pending_create() {
    let (_root, fs) = state_dir();
    Pending::new(&DB, Phase::CreateReady)
        .unwrap()
        .store(&fs)
        .unwrap();
    let mut session = FakeSession {
        locked: true,
        ..FakeSession::provisioned()
    };

    cleanup_with_session(
        &fs,
        &mut session,
        "alice",
        &new_operation_lock().unwrap(),
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(session.statements, ACCOUNT_CLEANUP);
    assert!(!session.login && !session.schema);
    assert!(Pending::load(&fs).unwrap().is_none());
}

#[tokio::test]
async fn account_cleanup_ignores_other_namespaces_and_unrelated_pending_work() {
    let (_root, fs) = state_dir();
    let other = DbIdentity {
        name: "other_store",
        db_user: "other_app",
    };
    Pending::new(&other, Phase::DeleteSchema)
        .unwrap()
        .store(&fs)
        .unwrap();
    let mut session = FakeSession::provisioned();
    session.inventory_rows = vec![
        ("schema", "other_store"),
        ("login", "other_app"),
        ("schema", "alice2_store"),
        ("login", "alice2_app"),
        ("schema", "alice_store_backup"),
        ("login", "Alice_app"),
    ];
    cleanup_with_session(
        &fs,
        &mut session,
        "alice",
        &new_operation_lock().unwrap(),
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(session.statements, ACCOUNT_CLEANUP);
    let query = &session.name_queries[0];
    assert!(query.contains("LEFT(BINARY SCHEMA_NAME, 6) = BINARY 'alice_'"));
    assert!(query.contains("Host = 'localhost' AND LEFT(BINARY User, 6) = BINARY 'alice_'"));
    assert!(query.contains("SUBSTRING(BINARY User, 7) NOT REGEXP '[^a-z0-9]'"));
    assert!(query.contains(&format!("ORDER BY kind, name LIMIT {CLEANUP_BATCH}")));
    assert!(Pending::load(&fs).unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn account_cleanup_keeps_login_progress_across_the_request_deadline() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.inventory_rows.push(("login", "alice_extra"));
    session.slow_statement = Some(LOCK_USER);
    let lock = new_operation_lock().unwrap();

    let error = cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, "request timed out");
    assert_eq!(session.statements, [LOCK_USER, KILL_USER, DROP_USER]);
    assert!(!session.login && session.schema);

    session.statements.clear();
    cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap();
    assert_eq!(
        session.statements,
        [
            "ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK",
            "KILL USER `alice_extra`@'localhost'",
            "DROP USER IF EXISTS `alice_extra`@'localhost'",
            DROP_DB,
        ]
    );
    assert!(!session.schema && session.inventory_rows.is_empty());
}

#[tokio::test]
async fn namespace_check_blocks_pending_work_for_that_account() {
    let (_root, fs) = state_dir();
    Pending::new(&DB, Phase::CreateSchema)
        .unwrap()
        .store(&fs)
        .unwrap();
    let mut ops = Operations::new(
        fs,
        std::sync::Arc::new(RealRunner),
        RecoveryHealth::default(),
    );
    ops.database_session = Some(std::sync::Arc::default());
    let error = check_namespace_available(&ops, "alice", deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    check_namespace_available(&ops, "bravo", deadline())
        .await
        .unwrap();
}

#[tokio::test]
async fn namespace_check_blocks_unpaired_legacy_resources() {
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
            grants: HashSet::from([("other_app", "alice\\_store")]),
            ..FakeSession::default()
        },
    ] {
        let error = check_namespace_with_session(&mut session, "alice")
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        check_namespace_with_session(&mut session, "bravo")
            .await
            .unwrap();
    }
}
