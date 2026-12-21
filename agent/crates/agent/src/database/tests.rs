use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use mysql_async::{DriverError, ServerError};
use tokio::sync::oneshot;

use super::*;
use crate::{
    command::{RealRunner, test_support::FakeRunner},
    config_txn::RecoveryHealth,
};

const DB: DbIdentity<'_> = DbIdentity {
    name: "alice_store",
    db_user: "alice_app",
};
const PASSWORD: &str = "a test value ; # !";
const BROWSER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";
const CREATE_DB: &str = "CREATE DATABASE `alice_store`";
const CREATE_USER: &str = "CREATE USER `alice_app`@'localhost' IDENTIFIED BY 'a test value ; # !' WITH MAX_USER_CONNECTIONS 20 ACCOUNT LOCK";
const GRANT: &str = "GRANT ALL PRIVILEGES ON `alice\\_store`.* TO `alice_app`@'localhost'";
const READ_ONLY_GRANT: &str = "GRANT SELECT ON `alice\\_store`.* TO `alice_app`@'localhost'";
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
const PERCONA_CHANGE_PASSWORD: &str =
    "ALTER USER `alice_app`@'localhost' IDENTIFIED BY 'a test value ; # !'";

async fn create_database(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    password: &str,
    request_id: Option<&str>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    create_database_with_limit(
        fs,
        session,
        db,
        password,
        request_id,
        deadline,
        CreateGrant {
            limit: validate::DEFAULT_DB_USER_CONNECTIONS,
            privileges: None,
        },
    )
    .await
}

async fn set_password(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    password: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let (_root, fs) = state_dir();
    set_password_with_limit(&fs, session, db, password, deadline, None, None).await
}

#[derive(Default)]
pub(crate) struct FakeSession {
    provider: Provider,
    pub(crate) statements: Vec<String>,
    pub(crate) backup_restore: bool,
    pub(crate) name_queries: Vec<String>,
    pub(crate) operation_locks: Vec<String>,
    pub(crate) busy_operation_lock: Option<usize>,
    pub(crate) list_rows: Vec<(&'static str, &'static str)>,
    pub(crate) inventory_rows: Vec<(&'static str, &'static str)>,
    pub(crate) remote_logins: HashMap<String, bool>,
    pub(crate) remote_auth: Option<(&'static str, &'static str)>,
    pub(crate) remote_local_limit: Option<u32>,
    pub(crate) remote_password_changed: bool,
    pub(crate) remote_unlock_failure: Option<String>,
    pub(crate) remote_connections: Vec<(&'static str, &'static str)>,
    pub(crate) remote_definer: bool,
    pub(crate) remote_definer_warning: bool,
    pma_logins: Vec<String>,
    pma_registry: HashMap<String, String>,
    pma_locked: HashSet<String>,
    pma_sessions: HashSet<String>,
    pma_grants: HashMap<String, String>,
    pma_locks: Vec<String>,
    pma_privileges: Vec<(&'static str, &'static str)>,
    fail_pma_grant: bool,
    pub(crate) schema: bool,
    tables: usize,
    pub(crate) login: bool,
    pub(crate) locked: bool,
    pub(crate) extra_locked: bool,
    pub(crate) grants: HashSet<(&'static str, &'static str)>,
    pub(crate) rejected: Option<(&'static str, u16)>,
    pub(crate) unavailable: bool,
    lose_reply: Option<&'static str>,
    slow_statement: Option<&'static str>,
    interrupt_drop: bool,
    recreate_on_kill: bool,
    active_sessions: usize,
    kill_requested: bool,
    lock_busy: bool,
    on_operation_lock: Option<Box<dyn FnOnce() + Send + Sync>>,
    pub(crate) before_schema_drop: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    pub(crate) quota_tables: Vec<(&'static str, String, Option<u64>)>,
    quota_size_queries: Vec<String>,
    quota_size_warning: Option<&'static str>,
    bravo: bool,
    quick_app: bool,
    pub(crate) quick_app_password: Option<String>,
    pub(crate) site_copy_source: bool,
    pub(crate) site_copy_file_bytes: Option<u64>,
    pub(crate) site_copy_restored_bytes: Option<u64>,
}

impl FakeSession {
    pub(crate) fn quick_app(provisioned: bool) -> Self {
        Self {
            quick_app: true,
            ..if provisioned {
                Self::provisioned()
            } else {
                Self::default()
            }
        }
    }

    pub(crate) fn provisioned() -> Self {
        Self {
            schema: true,
            tables: 2,
            login: true,
            grants: HashSet::from([("alice_app", "alice\\_store")]),
            ..Self::default()
        }
    }

    fn has_grants_in_namespace(&self, sql: &str, prefix: &str) -> bool {
        let escaped_prefix = format!("{}\\_", prefix.strip_suffix('_').unwrap());
        let owns_schema =
            |name: &str| name.starts_with(prefix) || name.starts_with(&escaped_prefix);
        let excludes_pma =
            sql.contains(&format!("AND NOT ({})", temporary::local_login_filter("")));
        self.grants
            .iter()
            .any(|(user, db)| user.starts_with(prefix) || owns_schema(db))
            || self
                .pma_grants
                .iter()
                .any(|(user, db)| (!excludes_pma && user.starts_with(prefix)) || owns_schema(db))
    }
}

impl SqlSession for FakeSession {
    fn provider(&self) -> Provider {
        self.provider
    }

    async fn execute(&mut self, sql: &str) -> Result<(), Error> {
        if self.unavailable {
            return Err(Error::Driver(DriverError::ConnectionClosed));
        }
        self.statements.push(sql.to_owned());
        let quick_app_sql;
        let sql = if self.quick_app {
            quick_app_sql = sql
                .replace("alice_store2", "alice_store")
                .replace(r"alice\_store2", r"alice\_store")
                .replace("alice_store`@'localhost'", "alice_app`@'localhost'");
            if let Some((_, password)) = quick_app_sql
                .strip_prefix("CREATE USER ")
                .and_then(|sql| sql.split_once(" IDENTIFIED BY '"))
                && let Some((password, _)) = password.split_once("' WITH MAX_USER_CONNECTIONS ")
            {
                self.quick_app_password = Some(password.to_owned());
                CREATE_USER
            } else {
                &quick_app_sql
            }
        } else {
            sql
        };
        let bravo_sql;
        let sql = if self.bravo {
            bravo_sql = sql.replace("bravo", "alice");
            bravo_sql.as_str()
        } else {
            sql
        };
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
            s if self.remote_unlock_failure.as_deref() == Some(s) => {
                return Err(Error::Driver(DriverError::ConnectionClosed));
            }
            s if self.remote_auth.is_some()
                && s.starts_with(
                    "ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS ",
                ) =>
            {
                self.remote_local_limit =
                    Some(s.split_whitespace().last().unwrap().parse().unwrap());
            }
            s if self.remote_auth.is_some()
                && s.starts_with("SET PASSWORD FOR `alice_app`@'localhost'") =>
            {
                self.remote_password_changed = true;
            }
            s if self.backup_restore
                && (s.starts_with("DELETE FROM alice_blog.")
                    || s.starts_with("INSERT INTO alice_blog.")
                    || matches!(s, "COMMIT" | "ROLLBACK")) => {}
            "SET SESSION lock_wait_timeout = 1" => {}
            CREATE_DB => self.schema = true,
            CREATE_USER => {
                self.login = true;
                self.locked = true;
            }
            s if self.remote_auth.is_some() && s.starts_with("KILL CONNECTION ") => {
                let id = s.trim_start_matches("KILL CONNECTION ");
                self.remote_connections
                    .retain(|(connection, _)| *connection != id);
            }
            s if self.remote_auth.is_some() && !s.contains("@'localhost'") && s.contains("`@'") => {
                if let Some(login) =
                    s.strip_prefix("CREATE USER IF NOT EXISTS ")
                        .and_then(|statement| {
                            statement.split_once(" IDENTIFIED ").map(|(login, _)| login)
                        })
                {
                    self.remote_logins.entry(login.to_owned()).or_insert(true);
                } else if let Some(login) = s.strip_prefix("DROP USER IF EXISTS ") {
                    self.remote_logins.remove(login);
                } else if let Some((login, clause)) = s
                    .strip_prefix("ALTER USER ")
                    .map(|statement| statement.strip_prefix("IF EXISTS ").unwrap_or(statement))
                    .and_then(|statement| statement.split_once(' '))
                {
                    if let Some(locked) = self.remote_logins.get_mut(login) {
                        *locked = !clause.ends_with("ACCOUNT UNLOCK");
                    }
                } else if !s.starts_with("GRANT ALL PRIVILEGES ") {
                    panic!("unexpected remote statement {s}");
                }
            }
            s if s.starts_with("CREATE USER `alice_app`")
                && s.contains(" WITH MAX_USER_CONNECTIONS ") =>
            {
                self.login = true;
                self.locked = true;
            }
            GRANT | READ_ONLY_GRANT => {
                self.grants.insert(("alice_app", "alice\\_store"));
            }
            LOCK_USER => self.locked = self.login,
            DROP_USER => {
                self.login = false;
                self.grants.retain(|(user, _)| *user != "alice_app");
            }
            KILL_USER | "KILL CONNECTION 27" => {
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
            CHANGE_PASSWORD | PERCONA_CHANGE_PASSWORD => assert!(self.login),
            s if s.starts_with("ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS ") => {
                assert!(self.login)
            }
            s if s
                .starts_with("ALTER USER `alice_extra`@'localhost' WITH MAX_USER_CONNECTIONS ") =>
            {
                assert!(self.inventory_rows.contains(&("login", "alice_extra")));
            }
            "ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK" => {
                self.extra_locked = true;
            }
            "KILL USER `alice_extra`@'localhost'" => assert!(self.extra_locked),
            "DROP USER IF EXISTS `alice_extra`@'localhost'" => {
                self.inventory_rows
                    .retain(|&row| row != ("login", "alice_extra"));
            }
            s if s.starts_with("INSERT INTO lpanel_internal.phpmyadmin_logins") => {
                let mut fields = s.split('\'');
                let name = fields.nth(1).unwrap();
                let metadata = fields.nth(1).unwrap();
                assert!(
                    self.pma_registry
                        .insert(name.into(), metadata.into())
                        .is_none()
                );
            }
            s if s.starts_with("DELETE FROM lpanel_internal.phpmyadmin_logins") => {
                let cutoff: u64 = s
                    .split_once("expires_at <= ")
                    .unwrap()
                    .1
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                self.pma_registry.retain(|name, metadata| {
                    self.pma_logins.contains(name)
                        || metadata[4..14].parse::<u64>().unwrap() > cutoff
                });
            }
            s if s.starts_with("CREATE USER `pma_") || s.starts_with("CREATE USER `pma$") => {
                let name = s.split('`').nth(1).unwrap().to_owned();
                assert!(s.ends_with("WITH MAX_USER_CONNECTIONS 2 ACCOUNT LOCK"));
                if self.provider == Provider::Percona {
                    assert!(self.pma_registry.contains_key(&name));
                }
                self.pma_locked.insert(name.clone());
                self.pma_logins.push(name);
            }
            s if s.starts_with("GRANT ")
                && (s.contains(" TO `pma_") || s.contains(" TO `pma$")) =>
            {
                if self.fail_pma_grant {
                    return Err(Error::Driver(DriverError::ConnectionClosed));
                }
                let mut identifiers = s.split('`');
                let grant = identifiers.nth(1).unwrap();
                let login = identifiers.nth(1).unwrap();
                self.pma_grants.insert(login.to_owned(), grant.to_owned());
            }
            s if s.starts_with("ALTER USER `pma_") || s.starts_with("ALTER USER `pma$") => {
                assert!(self.pma_locked.remove(s.split('`').nth(1).unwrap()));
            }
            s if s.starts_with("ALTER USER IF EXISTS `pma_")
                || s.starts_with("ALTER USER IF EXISTS `pma$") =>
            {
                self.pma_locked
                    .insert(s.split('`').nth(1).unwrap().to_owned());
            }
            s if s.starts_with("KILL USER `pma_") => {
                assert!(self.pma_locked.contains(s.split('`').nth(1).unwrap()));
            }
            s if s.starts_with("DROP USER IF EXISTS `pma_")
                || s.starts_with("DROP USER IF EXISTS `pma$") =>
            {
                let name = s.split('`').nth(1).unwrap();
                assert!(self.pma_locked.remove(name));
                assert!(!self.pma_sessions.contains(name));
                self.pma_logins.retain(|login| login != name);
                self.pma_grants.remove(name);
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
        if self.unavailable {
            return Err(Error::Driver(DriverError::ConnectionClosed));
        }
        if sql.starts_with("SELECT EXISTS(\n               SELECT 1 FROM information_schema.VIEWS")
        {
            return Ok(self.remote_definer);
        }
        if sql == "SELECT @@warning_count <> 0" {
            return Ok(self.remote_definer_warning);
        }
        if self.remote_auth.is_some()
            && sql.contains("BINARY User =")
            && sql.contains("Host =")
            && (sql.contains("account_locked")
                || sql.contains("ssl_type = 'ANY'")
                || sql.contains("FROM mysql.global_priv WHERE BINARY User")
                || sql.contains("FROM mysql.db WHERE BINARY User") && !sql.contains("localhost"))
        {
            let login = quoted_after(sql, "User = '");
            let host = quoted_after(sql, "Host = '");
            if host != "localhost" {
                let account = self.remote_logins.get(&format!("`{login}`@'{host}'"));
                return Ok(if sql.contains("account_locked") {
                    account == Some(&true)
                } else {
                    account.is_some()
                });
            }
        }
        if self.site_copy_source {
            let old_sql = sql.replace("alice_old", "alice_live");
            let sql = old_sql.as_str();
            if sql.contains("BINARY SCHEMA_NAME = 'alice_live'")
                || sql.starts_with("SELECT EXISTS(SELECT 1 FROM mysql.global_priv WHERE BINARY User = 'alice_live'")
            {
                return Ok(true);
            }
            if sql.starts_with("SELECT EXISTS(SELECT 1 FROM mysql.db WHERE ")
                && sql.contains("BINARY User = 'alice_live'")
            {
                return Ok(!sql.contains(" AND NOT "));
            }
        }
        let quick_app_sql;
        let sql = if self.quick_app {
            quick_app_sql = sql
                .replace("alice_store2", "alice_store")
                .replace("616c6963655c5f73746f726532", "616c6963655c5f73746f7265")
                .replace("User = 'alice_store'", "User = 'alice_app'")
                .replace("USER = 'alice_store'", "USER = 'alice_app'");
            &quick_app_sql
        } else {
            sql
        };
        let bravo_sql;
        let sql = if self.bravo {
            bravo_sql = sql
                .replace("bravo", "alice")
                .replace("X'627261766f5c5f73746f7265'", "X'616c6963655c5f73746f7265'");
            bravo_sql.as_str()
        } else {
            sql
        };
        Ok(match sql {
            s if s.contains(&format!("OR EXISTS(SELECT 1 FROM {}", self.provider.logins())) => {
                let prefix = s
                    .split_once("= BINARY '")
                    .unwrap()
                    .1
                    .split_once('\'')
                    .unwrap()
                    .0;
                let account = prefix.strip_suffix('_').unwrap();
                assert!(s.contains(&format!("CONCAT('{account}', X'5c5f')")));
                assert!(s.contains(&format!(
                    "LEFT(BINARY Db, {}) = BINARY '{prefix}'",
                    prefix.len()
                )));
                (self.schema && DB.name.starts_with(prefix))
                    || (self.login && DB.db_user.starts_with(prefix))
                    || self.has_grants_in_namespace(s, prefix)
                    || self
                        .inventory_rows
                        .iter()
                        .any(|(_, name)| name.starts_with(prefix))
            }
            "SELECT EXISTS(SELECT 1 FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = 'alice_store')" => {
                self.schema
            }
            s if s == format!("SELECT EXISTS(SELECT 1 FROM {} WHERE BINARY User = 'alice_app' AND Host = 'localhost')", self.provider.logins()) => {
                self.login
            }
            s if s.starts_with("SELECT EXISTS(SELECT 1 FROM mysql.db WHERE BINARY '") => {
                let (schema, rest) = s
                    .split_once("WHERE BINARY '")
                    .unwrap()
                    .1
                    .split_once("' LIKE BINARY ")
                    .unwrap();
                assert!(rest.contains("ESCAPE X'5c'"));
                let grantee = rest
                    .split_once("AND NOT (BINARY User = '")
                    .unwrap()
                    .1
                    .split_once('\'')
                    .unwrap()
                    .0;
                self.grants.iter().any(|(user, pattern)| {
                    *user != grantee && wildcard_match(schema.as_bytes(), pattern.as_bytes())
                })
            }
            s if s.starts_with("SELECT EXISTS(SELECT 1 FROM mysql.db WHERE LEFT(BINARY Db") => {
                let prefix = s
                    .split_once("= BINARY '")
                    .unwrap()
                    .1
                    .split_once('\'')
                    .unwrap()
                    .0;
                self.has_grants_in_namespace(s, prefix)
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
            s if s.starts_with("SELECT COALESCE(GET_LOCK('lpanel.db.")
                || s.starts_with("SELECT COALESCE(GET_LOCK('lpanel.remote.")
                || s.starts_with("SELECT COALESCE(GET_LOCK('lpanel.remote-password.") =>
            {
                self.operation_locks.push(sql.to_owned());
                if let Some(on_lock) = self.on_operation_lock.take() {
                    on_lock();
                }
                !self.lock_busy && self.busy_operation_lock != Some(self.operation_locks.len())
            }
            s if s.starts_with("SELECT COALESCE(GET_LOCK('lpanel.pma.") => {
                self.pma_locks.push(sql.to_owned());
                !self.lock_busy
            }
            s if s.starts_with("SELECT EXISTS(SELECT 1 FROM information_schema.PROCESSLIST WHERE BINARY USER = 'alice_app'") =>
            {
                let active = self.active_sessions > 0;
                if active && self.kill_requested {
                    self.active_sessions -= 1;
                }
                active
            }
            s if s.starts_with("SELECT COUNT(*) <=") => true,
            s if s.contains("PROCESSLIST WHERE BINARY USER = 'alice_extra'") => false,
            s if s.contains("PROCESSLIST WHERE BINARY USER = 'pma_")
                || s.contains("PROCESSLIST WHERE BINARY USER = 'pma$") => {
                self.pma_sessions.contains(s.split('\'').nth(1).unwrap())
            }
            _ => panic!("unexpected query {sql}"),
        })
    }

    async fn names(&mut self, sql: &str) -> Result<Vec<(String, String)>, Error> {
        if self.unavailable {
            return Err(Error::Driver(DriverError::ConnectionClosed));
        }
        self.name_queries.push(sql.to_owned());
        if sql.starts_with("SELECT User, Host FROM mysql.global_priv WHERE Host NOT IN") {
            return Ok(self
                .remote_logins
                .iter()
                .filter(|(_, locked)| !sql.contains("account_locked") || **locked)
                .map(|(login, _)| {
                    let (user, host) = login.split_once("`@'").unwrap();
                    (
                        user.trim_start_matches('`').to_owned(),
                        host.trim_end_matches("'").to_owned(),
                    )
                })
                .collect());
        }
        if sql.starts_with("SELECT CAST(max_user_connections AS CHAR), '' FROM mysql.user") {
            return Ok(self
                .remote_auth
                .map(|(_, limit)| {
                    let limit = self
                        .remote_local_limit
                        .map_or_else(|| limit.to_owned(), |limit| limit.to_string());
                    (limit, String::new())
                })
                .into_iter()
                .collect());
        }
        if sql.starts_with("SELECT SHA2(authentication_string, 256), plugin FROM mysql.user") {
            let fingerprint = if self.remote_password_changed {
                "updated"
            } else {
                "original"
            };
            return Ok(vec![(
                fingerprint.to_owned(),
                "mysql_native_password".to_owned(),
            )]);
        }
        if sql.starts_with("SELECT authentication_string, CAST(max_user_connections AS CHAR)") {
            return Ok(self
                .remote_auth
                .map(|(hash, limit)| (hash.to_owned(), limit.to_owned()))
                .into_iter()
                .collect());
        }
        if sql.starts_with("SELECT CAST(ID AS CHAR), HOST FROM information_schema.PROCESSLIST") {
            return Ok(self
                .remote_connections
                .iter()
                .map(|(id, host)| (id.to_string(), host.to_string()))
                .collect());
        }
        if sql.contains("SCHEMA_NAME, '' FROM information_schema.SCHEMATA") {
            let after = quoted_after(sql, "SCHEMA_NAME > BINARY '");
            let prefix = quoted_after(sql, "= BINARY '");
            return Ok(self
                .quota_tables
                .iter()
                .map(|(schema, _, _)| *schema)
                .chain(
                    self.site_copy_restored_bytes
                        .filter(|_| self.schema)
                        .map(|_| "alice_store"),
                )
                .filter(|schema| schema.starts_with(prefix) && *schema > after)
                .min()
                .map(|schema| vec![(schema.to_owned(), String::new())])
                .unwrap_or_default());
        }
        if sql.contains("HEX(TABLE_NAME), '' FROM information_schema.TABLES") {
            let schema = quoted_after(sql, "TABLE_SCHEMA = '");
            let after = quoted_after(sql, "HEX(TABLE_NAME) > BINARY '");
            let limit = sql.rsplit_once(" LIMIT ").unwrap().1.parse().unwrap();
            let mut rows: Vec<_> = self
                .quota_tables
                .iter()
                .filter(|(name, table, _)| *name == schema && table.as_str() > after)
                .map(|(_, table, _)| (table.clone(), String::new()))
                .collect();
            if self.site_copy_restored_bytes.is_some()
                && self.schema
                && schema == "alice_store"
                && after < "726573746F726564"
            {
                rows.push(("726573746F726564".into(), String::new()));
            }
            rows.sort_unstable();
            rows.truncate(limit);
            return Ok(rows);
        }
        let mut rows = Vec::new();
        let compatibility_query;
        let sql = if sql.starts_with("SELECT IF(account_locked = 'Y'") {
            assert!(sql.contains("FROM mysql.user"));
            assert!(sql.contains("REGEXP_LIKE(CONVERT(User USING utf8mb4) COLLATE utf8mb4_bin, '^pma[$][0-9a-f]{28}$', 'c')"));
            compatibility_query = sql
                .replace("account_locked = 'Y'", "JSON_EXTRACT(Priv, '$.account_locked') = 'true'")
                .replace(
                    "(SELECT pma.logical_name FROM lpanel_internal.phpmyadmin_logins AS pma WHERE pma.username = BINARY mysql.user.User)",
                    "BINARY User",
                );
            compatibility_query.as_str()
        } else {
            sql
        };
        match sql {
            s if s.starts_with("SELECT IF(JSON_EXTRACT(Priv, '$.account_locked')") => {
                let after = s
                    .split_once("AND User > '")
                    .unwrap()
                    .1
                    .split('\'')
                    .next()
                    .unwrap();
                rows.extend(
                    self.pma_logins
                        .iter()
                        .map(String::as_str)
                        .filter(|physical_name| {
                            if *physical_name <= after {
                                return false;
                            }
                            let name = self
                                .pma_registry
                                .get(*physical_name)
                                .map_or(*physical_name, String::as_str);
                            if let Some((_, tag)) =
                                s.split_once("SUBSTRING(BINARY User, 16, 32) = '")
                                && name.get(15..47) != tag.split("'").next()
                            {
                                return false;
                            }
                            if s.contains("SUBSTRING(BINARY User, 49, 1) = 'y'")
                                && name.as_bytes()[48] != b'y'
                            {
                                return false;
                            }
                            if s.contains("SUBSTRING(BINARY User, 49, 1) <> 'y'")
                                && name.as_bytes()[48] == b'y'
                            {
                                return false;
                            }
                            if let Some((_, tag)) =
                                s.split_once("SUBSTRING(BINARY User, 50, 24) <> '")
                                && name.get(49..73) == tag.split("'").next()
                            {
                                return false;
                            }
                            if let Some((_, tag)) =
                                s.split_once("SUBSTRING(BINARY User, 50, 24) = '")
                            {
                                return matches!(name.as_bytes()[48], b'x' | b'y')
                                    && name.get(49..73) == tag.split("'").next();
                            }
                            if let Some((_, cutoff)) =
                                s.split_once("SUBSTRING(BINARY User, 5, 10) <= '")
                            {
                                return name.get(4..14) <= cutoff.split("'").next();
                            }
                            if let Some((_, account_prefix)) = s.split_once("= BINARY '") {
                                let account = account_prefix.split_once("_'").unwrap().0;
                                return self.pma_grants.get(*physical_name).is_some_and(|grant| {
                                    grant.starts_with(&format!("{account}\\_"))
                                        && validate::db_identifier(
                                            account,
                                            &grant.replace("\\_", "_"),
                                        )
                                        .is_ok()
                                });
                            }
                            assert!(!s.contains("EXISTS"));
                            true
                        })
                        .map(|name| {
                            (
                                if self.pma_locked.contains(name) {
                                    "locked"
                                } else {
                                    "pma"
                                },
                                name,
                            )
                        }),
                );
                rows.sort_unstable_by_key(|(_, name)| *name);
                let limit = s.rsplit_once("LIMIT ").unwrap().1.parse().unwrap();
                rows.truncate(limit);
            }
            s if s.starts_with("SELECT PRIVILEGE_TYPE, IS_GRANTABLE") => {
                assert!(
                    s.contains(
                        EXACT_SCHEMA_GRANT
                            .replace("Db =", "TABLE_SCHEMA =")
                            .as_str()
                    )
                );
                rows.extend_from_slice(&self.pma_privileges);
            }
            s if s.starts_with("SELECT s.SCHEMA_NAME, g.User") => {
                assert!(s.contains(&format!("JOIN {}", self.provider.logins())));
                rows.extend(self.list_rows.iter().copied().filter(|(schema, user)| {
                    self.remote_logins.keys().all(|login| {
                        let Some(host) = login.strip_prefix(&format!("`{user}`@")) else {
                            return true;
                        };
                        s.contains(&format!("BINARY s.SCHEMA_NAME = '{schema}' AND BINARY g.User = '{user}' AND BINARY other.User = '{user}' AND other.Host = {host}"))
                    })
                }));
            }
            s if s.starts_with(&format!(
                "SELECT 'login', User FROM {}",
                self.provider.logins()
            )) =>
            {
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
                let after = s
                    .split_once("AND User > '")
                    .map_or("", |(_, suffix)| suffix.split_once('\'').unwrap().0);
                rows.retain(|(kind, name)| {
                    *kind == "login"
                        && validate::db_identifier(account, name).is_ok()
                        && *name > after
                });
                rows.sort_unstable();
                if !after.is_empty() {
                    rows.truncate(CLEANUP_BATCH);
                }
            }
            s if s.starts_with("SELECT CAST(COALESCE(JSON_VALUE(Priv")
                || s.starts_with("SELECT CAST(max_user_connections AS CHAR)") =>
            {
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
                let after = s
                    .split_once("AND User > '")
                    .map_or("", |(_, suffix)| suffix.split_once('\'').unwrap().0);
                rows.retain(|(kind, name)| {
                    *kind == "login"
                        && validate::db_identifier(account, name).is_ok()
                        && *name > after
                });
                for (value, _) in &mut rows {
                    *value = "7";
                }
                rows.sort_unstable();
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
            s if s
                .starts_with("SELECT CAST(ID AS CHAR), '' FROM information_schema.PROCESSLIST") =>
            {
                assert_eq!(
                    s.contains("HOST LIKE '127.0.0.1:%'"),
                    self.provider == Provider::Percona
                );
                if s.contains("BINARY USER = 'alice_app'") && self.active_sessions > 0 {
                    rows.push(("27", ""));
                }
            }
            _ => panic!("unexpected query {sql}"),
        }
        Ok(rows
            .into_iter()
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect())
    }

    async fn bytes(&mut self, sql: &str) -> Result<Option<u64>, Error> {
        assert!(sql.contains("DATA_LENGTH") && sql.contains("INDEX_LENGTH"));
        // The real SQL session discards sizes with warnings. Percona warns on
        // unary BINARY and explicit references to the utf8mb3 character set.
        let deprecated = self.provider == Provider::Percona
            && (sql.contains("BINARY ") || sql.contains("USING utf8mb3"));
        let schema = quoted_after(sql, "TABLE_SCHEMA = '");
        if sql.contains("SUM(") {
            return Ok(Some(
                self.quota_tables
                    .iter()
                    .filter_map(|(name, _, size)| (*name == schema).then_some(*size).flatten())
                    .sum(),
            ));
        }
        let table = quoted_after(sql, "TABLE_NAME = _utf8mb4 X'");
        self.quota_size_queries.push(format!("{schema}/{table}"));
        if self.provider == Provider::Percona {
            assert!(sql.contains(&format!(
                "CAST(TABLE_SCHEMA AS BINARY) = CAST('{schema}' AS BINARY)"
            )));
            assert!(sql.contains(&format!(
                "CAST(HEX(TABLE_NAME) AS BINARY) = CAST('{table}' AS BINARY)"
            )));
        }
        let size = self
            .quota_tables
            .iter()
            .find(|(name, hex, _)| *name == schema && hex == table)
            .map_or(Some(0), |(_, _, size)| *size);
        let size = if self.schema && schema == "alice_store" && table == "726573746F726564" {
            self.site_copy_restored_bytes
        } else {
            size
        };
        let warnings = u16::from(deprecated || self.quota_size_warning == Some(table));
        Ok(verified_table_size(size.as_slice(), warnings))
    }

    async fn authenticates(
        &self,
        _: &DbIdentity<'_>,
        password: &str,
        _: Instant,
    ) -> Result<bool, ResponseError> {
        Ok(self.login
            && !self.locked
            && password == self.quick_app_password.as_deref().unwrap_or(PASSWORD))
    }
}

fn wildcard_match(name: &[u8], pattern: &[u8]) -> bool {
    match pattern {
        [] => name.is_empty(),
        [b'%', tail @ ..] => (0..=name.len()).any(|skip| wildcard_match(&name[skip..], tail)),
        [b'_', tail @ ..] => name
            .split_first()
            .is_some_and(|(_, rest)| wildcard_match(rest, tail)),
        [b'\\', literal, tail @ ..] | [literal, tail @ ..] => name
            .strip_prefix(&[*literal])
            .is_some_and(|rest| wildcard_match(rest, tail)),
    }
}

async fn sweep(fs: &FsRoot, session: &mut FakeSession, cutoff: u64) -> Result<(), ResponseError> {
    fs.durable_private_directory(std::path::Path::new("/var/lib/lpanel-agent/databases"))
        .unwrap();
    temporary::cleanup_expired_at(fs, session, cutoff, temporary::retire_expired).await
}

#[tokio::test]
async fn mysql_providers_share_the_managed_database_lifecycle() {
    for provider in [Provider::MariaDb, Provider::Percona] {
        let (_root, fs) = state_dir();
        let mut session = FakeSession {
            provider,
            list_rows: vec![(DB.name, DB.db_user)],
            ..FakeSession::default()
        };
        check_namespace_with_session(&mut session, "alice")
            .await
            .unwrap();
        create_database(
            &fs,
            &mut session,
            &DB,
            PASSWORD,
            Some(REQUEST_ID),
            deadline(),
        )
        .await
        .unwrap();
        assert_eq!(session.statements, [CREATE_DB, CREATE_USER, GRANT, UNLOCK]);
        let listed = list_databases(&fs, &mut session, "alice").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].db_user, DB.db_user);
        assert_eq!(
            connection_limits(&mut session, "alice", deadline())
                .await
                .unwrap()[DB.db_user],
            7
        );
        session
            .quota_tables
            .push((DB.name, "616263".into(), Some(2048)));
        let usage = quota::sample(&fs, &mut session, "alice", 1001, Some(512), deadline())
            .await
            .unwrap();
        assert_eq!(
            usage,
            json!({"database_bytes": 2048, "database_complete": true, "file_bytes": 512})
        );
        assert!(session.name_queries.iter().any(|sql| {
            sql.starts_with(provider.bounded_select()) && sql.contains("information_schema.TABLES")
        }));

        set_password_with_limit(&fs, &mut session, &DB, PASSWORD, deadline(), Some(9), None)
            .await
            .unwrap();
        let password_statement = match provider {
            Provider::MariaDb => CHANGE_PASSWORD,
            Provider::Percona => PERCONA_CHANGE_PASSWORD,
        };
        assert_eq!(session.statements.last().unwrap(), password_statement);
        session.active_sessions = 1;
        delete_database(&fs, &mut session, &DB, None, deadline(), None)
            .await
            .unwrap();
        let kill = match provider {
            Provider::MariaDb => KILL_USER,
            Provider::Percona => "KILL CONNECTION 27",
        };
        assert!(
            session
                .statements
                .windows(4)
                .any(|sql| sql == [LOCK_USER, kill, DROP_DB, DROP_USER])
        );
        assert!(!session.schema && !session.login);
        check_namespace_with_session(&mut session, "alice")
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn percona_phpmyadmin_uses_short_logins_with_scope_and_expiry_metadata() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        provider: Provider::Percona,
        pma_privileges: vec![("SELECT", "NO"), ("CREATE VIEW", "NO")],
        ..FakeSession::provisioned()
    };
    let first = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    let first_name = first["username"].as_str().unwrap();
    assert!(first_name.starts_with("pma$") && first_name.len() == 32);
    assert_eq!(session.pma_grants[first_name], "alice\\_store");
    assert_eq!(
        session.statements[2],
        format!(
            "GRANT SELECT ON `alice\\_store`.* TO {}",
            local_user(first_name)
        ),
    );
    let second = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    assert_ne!(first["username"], second["username"]);
    assert!(!session.pma_logins.iter().any(|login| login == first_name));

    let expiry = second["expires_at"].as_u64().unwrap();
    sweep(&fs, &mut session, expiry - 1).await.unwrap();
    assert_eq!(session.pma_logins.len(), 1);
    sweep(&fs, &mut session, expiry).await.unwrap();
    assert!(session.pma_logins.is_empty());
    assert!(session.pma_registry.is_empty());
    assert!(session.schema && session.login && !session.locked);

    temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    finish_delete(&fs, &mut session, &DB).await.unwrap();
    assert!(session.pma_logins.is_empty());
}

#[tokio::test]
async fn phpmyadmin_copies_only_the_selected_schemas_grants_and_revokes_before_delete() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.pma_privileges = vec![("SELECT", "NO"), ("UPDATE", "NO")];
    let result = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    let login = result["username"].as_str().unwrap();
    let expiry = result["expires_at"].as_u64().unwrap();
    assert!(login.starts_with(&format!("pma_{expiry:010}_")));
    assert_eq!(result["database"], DB.name);
    assert_eq!(session.pma_logins, [login.to_owned()]);
    assert_eq!(
        session.statements[1],
        format!(
            "GRANT SELECT, UPDATE ON `alice\\_store`.* TO {}",
            local_user(login)
        )
    );
    assert_eq!(
        session.statements[2],
        format!("ALTER USER {} ACCOUNT UNLOCK", local_user(login))
    );

    sweep(&fs, &mut session, expiry - 1).await.unwrap();
    assert_eq!(session.pma_logins, [login.to_owned()]);
    let sql_user = local_user(login);
    finish_delete(&fs, &mut session, &DB).await.unwrap();
    assert_eq!(
        &session.statements[3..],
        [
            LOCK_USER.to_owned(),
            KILL_USER.to_owned(),
            format!("ALTER USER IF EXISTS {sql_user} ACCOUNT LOCK"),
            format!("KILL USER {sql_user}"),
            format!("DROP USER IF EXISTS {sql_user}"),
            DROP_DB.to_owned(),
            DROP_USER.to_owned(),
        ],
    );
    assert!(session.pma_logins.is_empty());
}

#[tokio::test]
async fn phpmyadmin_expiry_and_failed_grant_retire_the_login() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.pma_privileges = vec![("SELECT", "NO")];
    session.fail_pma_grant = true;
    assert!(
        temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
            .await
            .is_err()
    );
    assert!(session.pma_logins.is_empty());
    assert!(
        !session
            .statements
            .iter()
            .any(|sql| sql.ends_with("ACCOUNT UNLOCK"))
    );

    session.fail_pma_grant = false;
    let result = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    sweep(&fs, &mut session, result["expires_at"].as_u64().unwrap())
        .await
        .unwrap();
    assert!(session.pma_logins.is_empty());
    assert!(session.schema && session.login && !session.locked);
}

#[tokio::test]
async fn phpmyadmin_expiry_retries_slow_logins_without_locking_them_again() {
    let (_root, fs) = state_dir();
    let cutoff = 2_000_000_000;
    let expired = |i: usize| format!("pma_{cutoff}_{i:032x}_{REQUEST_ID}");
    let slow = expired(0);
    let future = format!("pma_{}_{REQUEST_ID}_{REQUEST_ID}", cutoff + 1);
    let mut session = FakeSession {
        pma_logins: (0..=CLEANUP_BATCH)
            .rev()
            .map(expired)
            .chain(std::iter::once(future.clone()))
            .collect(),
        pma_sessions: HashSet::from([slow.clone()]),
        ..FakeSession::default()
    };

    let error = sweep(&fs, &mut session, cutoff).await.unwrap_err();
    assert_eq!(
        error.message,
        "temporary database user sessions did not disconnect"
    );
    assert_eq!(session.pma_logins, [slow.clone(), future.clone()]);
    assert_eq!(session.pma_locked, HashSet::from([slow]));
    session.statements.clear();
    session.pma_sessions.clear();
    sweep(&fs, &mut session, cutoff).await.unwrap();
    assert_eq!(session.pma_logins, [future]);
    assert!(session.pma_locked.is_empty());
    assert!(
        !session
            .statements
            .iter()
            .any(|sql| sql.ends_with("ACCOUNT LOCK"))
    );
}

#[tokio::test]
async fn phpmyadmin_expiry_continues_after_a_disconnect_command_fails() {
    let (_root, fs) = state_dir();
    let failed = format!("pma_2000000000_{REQUEST_ID}_{REQUEST_ID}");
    let later = format!("pma_2000000001_{REQUEST_ID}_{REQUEST_ID}");
    let mut session = FakeSession {
        pma_logins: vec![failed.clone(), later],
        rejected: Some((
            concat!(
                "KILL USER `pma_2000000000_0123456789abcdef0123456789abcdef_",
                "0123456789abcdef0123456789abcdef`@'localhost'",
            ),
            1205,
        )),
        ..FakeSession::default()
    };

    let error = sweep(&fs, &mut session, 2_000_000_001).await.unwrap_err();
    assert_eq!(error.message, "could not disconnect database user");
    assert_eq!(session.pma_logins.as_slice(), std::slice::from_ref(&failed));
    assert_eq!(session.pma_locked, HashSet::from([failed]));
}

#[tokio::test]
async fn phpmyadmin_expiry_resumes_an_interrupted_sweep() {
    let (_root, fs) = state_dir();
    let first = format!("pma_2000000000_{REQUEST_ID}_{REQUEST_ID}");
    let second = format!("pma_2000000001_{REQUEST_ID}_{REQUEST_ID}");
    let mut session = FakeSession {
        pma_logins: vec![first.clone(), second.clone()],
        pma_sessions: HashSet::from([first.clone()]),
        ..FakeSession::default()
    };
    fs.durable_private_directory(std::path::Path::new("/var/lib/lpanel-agent/databases"))
        .unwrap();
    let cutoff = 2_000_000_001;
    let interrupted =
        temporary::cleanup_expired_at(&fs, &mut session, cutoff, async |session, name, locked| {
            if name == second {
                std::future::pending::<()>().await;
            }
            temporary::retire_expired(session, name, locked).await
        });
    assert!(
        timeout(Duration::from_millis(25), interrupted)
            .await
            .is_err()
    );
    assert_eq!(
        journal::phpmyadmin_sweep_cursor(&fs).unwrap(),
        Some(first.clone())
    );
    session.statements.clear();
    sweep(&fs, &mut session, cutoff).await.unwrap();
    assert_eq!(session.pma_logins.as_slice(), std::slice::from_ref(&first));
    assert!(session.statements.iter().all(|sql| !sql.contains(&first)));
    session.pma_sessions.clear();
    sweep(&fs, &mut session, cutoff).await.unwrap();
    assert!(session.pma_logins.is_empty());
}

#[tokio::test]
async fn phpmyadmin_replaces_browser_logins_and_reserves_admin_capacity() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.pma_privileges = vec![("SELECT", "NO")];
    let first = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    let first = first["username"].as_str().unwrap();
    let tag = &first[15..47];
    session
        .pma_logins
        .extend((0..31).map(|i| format!("pma_9999999999_{tag}_x{i:031x}")));
    let other_browser = "b".repeat(64);
    let error = temporary::create(&fs, &mut session, &DB, &other_browser, false, deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    temporary::create(&fs, &mut session, &DB, &other_browser, true, deadline())
        .await
        .unwrap();
    let replacement = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    assert_ne!(replacement["username"], first);
    assert!(!session.pma_logins.iter().any(|login| login == first));
    assert_eq!(session.pma_logins.len(), 33);
    assert!(session.schema && session.login && !session.locked);
}

#[tokio::test]
async fn phpmyadmin_grants_exclude_privileges_for_persistent_definers() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.pma_privileges = vec![
        ("CREATE", "NO"),
        ("SHOW VIEW", "NO"),
        ("CREATE VIEW", "NO"),
        ("CREATE ROUTINE", "NO"),
        ("ALTER ROUTINE", "NO"),
        ("EVENT", "NO"),
        ("TRIGGER", "NO"),
    ];
    let result = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    let login = result["username"].as_str().unwrap();
    assert_eq!(
        session.statements[1],
        format!(
            "GRANT CREATE, SHOW VIEW ON `alice\\_store`.* TO {}",
            local_user(login)
        ),
    );

    session.pma_privileges.drain(..2);
    session.statements.clear();
    assert!(
        temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
            .await
            .is_err()
    );
    assert!(session.statements.is_empty());
}

#[tokio::test]
async fn account_revocation_retires_phpmyadmin_users_even_if_the_schema_is_absent() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.pma_privileges = vec![("SELECT", "NO")];
    let result = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    let login = result["username"].as_str().unwrap();
    let other = format!("pma_9999999999_{REQUEST_ID}_{REQUEST_ID}");
    session.pma_logins.push(other.clone());
    session
        .pma_grants
        .insert(other.clone(), "alice2\\_store".into());
    session.schema = false;
    session.statements.clear();
    let lock = new_operation_lock().unwrap();

    revoke_with_session(&fs, &mut session, "alice", &lock, None, |_| Ok(()))
        .await
        .unwrap();
    let sql_user = local_user(login);
    assert_eq!(
        session.statements,
        [
            LOCK_USER.to_owned(),
            KILL_USER.to_owned(),
            format!("ALTER USER IF EXISTS {sql_user} ACCOUNT LOCK"),
            format!("KILL USER {sql_user}"),
            format!("DROP USER IF EXISTS {sql_user}"),
        ],
    );
    assert_eq!(session.pma_locks[0], session.pma_locks[4]);
    assert_eq!(session.pma_logins.as_slice(), std::slice::from_ref(&other));
    cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap();
    assert_eq!(session.pma_logins, [other]);
}

#[tokio::test]
async fn phpmyadmin_release_revocation_fences_creation_and_retires_unexpired_logins() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.pma_privileges = vec![("SELECT", "NO")];
    temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    session.lock_busy = true;
    assert!(
        temporary::revoke_all_with_session(&fs, &mut session)
            .await
            .is_err()
    );
    assert_eq!(session.pma_logins.len(), 1);

    session.lock_busy = false;
    temporary::revoke_all_with_session(&fs, &mut session)
        .await
        .unwrap();
    assert_eq!(session.pma_locks[3], session.pma_locks[4]);
    assert_eq!(session.pma_locks[3], session.pma_locks[5]);
    assert!(session.pma_logins.is_empty());
    assert!(session.login && session.schema);
}

fn write_account_state(fs: &FsRoot, user: &str, state: Value) {
    fs.durable_private_directory(std::path::Path::new("/var/lib/lpanel-agent/accounts"))
        .unwrap();
    fs.write_atomic(
        format!("/var/lib/lpanel-agent/accounts/{user}.json"),
        json!({"disk_mb": null, "state": state})
            .to_string()
            .as_bytes(),
        0o600,
        crate::fs_root::Owner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        },
    )
    .unwrap();
}

fn ready_account(fs: &FsRoot, user: &str) {
    write_account_state(
        fs,
        user,
        json!({
            "phase": "ready",
            "owner": {"uid": 1000, "gid": 1000},
            "suspended": false,
            "quota_enforced": false
        }),
    );
}

async fn recover(fs: &FsRoot, session: &mut FakeSession) -> Result<(), ResponseError> {
    recover_pending(fs, session, "alice").await
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn state_dir() -> (tempfile::TempDir, FsRoot) {
    let root = tempfile::tempdir().unwrap();
    let fs = FsRoot::new(root.path()).unwrap();
    ready_account(&fs, "alice");
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
    (root, fs)
}

#[tokio::test]
async fn creates_a_local_user_with_an_exact_database_grant() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::default();
    create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, [CREATE_DB, CREATE_USER, GRANT, UNLOCK]);
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn imported_read_only_login_never_receives_all_privileges() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::default();
    let grant = || CreateGrant {
        limit: validate::DEFAULT_DB_USER_CONNECTIONS,
        privileges: Some(vec!["SELECT"]),
    };
    create_database_with_limit(&fs, &mut session, &DB, PASSWORD, None, deadline(), grant())
        .await
        .unwrap();
    assert_eq!(
        session.statements,
        [CREATE_DB, CREATE_USER, READ_ONLY_GRANT, UNLOCK]
    );

    session.statements.clear();
    session.pma_privileges = vec![("SELECT", "NO"), ("INSERT", "NO")];
    let error =
        create_database_with_limit(&fs, &mut session, &DB, PASSWORD, None, deadline(), grant())
            .await
            .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(session.statements.is_empty());
}

#[tokio::test]
async fn create_refuses_matching_legacy_wildcards_for_another_principal() {
    let (_root, fs) = state_dir();
    let db = DbIdentity {
        name: "alice_shop",
        db_user: "alice_app",
    };
    for pattern in [r"alice%", r"ali_e\_%", r"alice_shop", r"alice\_shop"] {
        let mut session = FakeSession {
            grants: HashSet::from([("other_app", pattern)]),
            ..FakeSession::default()
        };
        let error = create_database(&fs, &mut session, &db, PASSWORD, None, deadline())
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(
            error
                .message
                .contains("grant for another principal matches this schema")
        );
        assert!(session.statements.is_empty());
    }

    let mut session = FakeSession {
        grants: HashSet::from([("other_app", r"alice\%"), ("other_app", r"alice\_store")]),
        ..FakeSession::default()
    };
    let (_root, fs) = state_dir();
    check_effective_grants(&fs, &mut session, &db)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_database_mutation_cannot_start_after_its_dispatch_cutoff() {
    let (root, fs) = state_dir();
    std::fs::create_dir(root.path().join("etc")).unwrap();
    std::fs::write(root.path().join("etc/passwd"), "").unwrap();
    let mut ops = Operations::new(
        fs,
        std::sync::Arc::new(RealRunner),
        RecoveryHealth::default(),
    );
    let session = std::sync::Arc::new(tokio::sync::Mutex::new(FakeSession::provisioned()));
    ops.database_session = Some(session.clone());
    let now = clock_gettime(ClockId::CLOCK_MONOTONIC).unwrap();
    let now_ns = now.tv_sec() as u64 * 1_000_000_000 + now.tv_nsec() as u64;
    let mut params = json!({
        "user": "alice",
        "name": DB.name,
        "db_user": DB.db_user,
        "password": PASSWORD,
        "dispatch_deadline_ns": now_ns - 1,
    });
    let error = dispatch(
        &ops,
        Action::SetPassword,
        params.as_object().unwrap(),
        deadline(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.message, "request timed out");
    assert!(session.lock().await.statements.is_empty());

    params["dispatch_deadline_ns"] = json!(now_ns + 30_000_000_000);
    dispatch(
        &ops,
        Action::SetPassword,
        params.as_object().unwrap(),
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(session.lock().await.statements, [CHANGE_PASSWORD]);
}

#[tokio::test]
async fn blocked_delete_does_not_delay_another_accounts_database_requests() {
    let (root, fs) = state_dir();
    ready_account(&fs, "bravo");
    std::fs::create_dir(root.path().join("etc")).unwrap();
    std::fs::write(root.path().join("etc/passwd"), "").unwrap();
    let mut alice = Operations::new(
        fs,
        std::sync::Arc::new(RealRunner),
        RecoveryHealth::default(),
    );
    let (started, dropping) = oneshot::channel();
    let (resume, waiting) = oneshot::channel();
    alice.database_session = Some(std::sync::Arc::new(tokio::sync::Mutex::new(FakeSession {
        before_schema_drop: Some((started, waiting)),
        ..FakeSession::provisioned()
    })));
    let mut bravo = alice.clone();
    bravo.database_session = Some(std::sync::Arc::new(tokio::sync::Mutex::new(FakeSession {
        bravo: true,
        ..FakeSession::default()
    })));
    let delete = tokio::spawn(async move {
        let params = json!({"user": "alice", "name": DB.name, "db_user": DB.db_user});
        dispatch(
            &alice,
            Action::Delete,
            params.as_object().unwrap(),
            deadline(),
        )
        .await
    });
    timeout(Duration::from_secs(2), dropping)
        .await
        .unwrap()
        .unwrap();
    assert!(Pending::load(&bravo.fs, "alice").unwrap().is_some());

    for (action, password) in [
        (Action::Create, Some(PASSWORD)),
        (Action::SetPassword, Some(PASSWORD)),
        (Action::Delete, None),
    ] {
        let mut params = json!({"user": "bravo", "name": "bravo_store", "db_user": "bravo_app"});
        if let Some(password) = password {
            params["password"] = json!(password);
        }
        dispatch(
            &bravo,
            action,
            params.as_object().unwrap(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    }
    assert!(!delete.is_finished());
    assert!(Pending::load(&bravo.fs, "alice").unwrap().is_some());
    assert!(Pending::load(&bravo.fs, "bravo").unwrap().is_none());
    resume.send(()).unwrap();
    assert_eq!(delete.await.unwrap().unwrap(), json!({"deleted": true}));
}

#[tokio::test]
async fn create_ready_replay_never_unlocks_a_deleting_account() {
    for legacy in [false, true] {
        let (root, fs) = state_dir();
        write_account_state(
            &fs,
            "alice",
            json!({
                "phase": "deleting",
                "owner": {"uid": 1000, "gid": 1000},
                "quota_enforced": false,
                "cleanup_pending": true
            }),
        );
        Pending::new(&DB, Phase::CreateReady)
            .unwrap()
            .store(&fs)
            .unwrap();
        if legacy {
            let dir = root.path().join("var/lib/lpanel-agent/databases");
            std::fs::rename(dir.join("pending-alice.json"), dir.join("pending.json")).unwrap();
        }
        let mut session = FakeSession {
            locked: true,
            bravo: true,
            ..FakeSession::default()
        };
        let db = DbIdentity {
            name: "bravo_store",
            db_user: "bravo_app",
        };
        run_request(
            &fs,
            &mut session,
            "bravo",
            Request::Create(
                db.into(),
                Zeroizing::new(PASSWORD.to_owned()),
                None,
                CreateGrant {
                    limit: validate::DEFAULT_DB_USER_CONNECTIONS,
                    privileges: None,
                },
            ),
            deadline(),
            None,
        )
        .await
        .unwrap();
        assert!(session.statements.iter().all(|sql| !sql.contains("alice")));
        assert_eq!(session.operation_locks.len(), 1);

        let mut owner_session = FakeSession {
            locked: true,
            ..FakeSession::provisioned()
        };
        let error = recover(&fs, &mut owner_session).await.unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(owner_session.locked);
        assert!(owner_session.statements.is_empty());
        assert!(Pending::load(&fs, "alice").unwrap().is_some());
    }
}

#[tokio::test]
async fn a_completed_create_can_be_acknowledged_again_with_the_same_credentials() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
        .await
        .unwrap();
    let error = create_database(
        &fs,
        &mut session,
        &DB,
        "a different password",
        None,
        deadline(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert_eq!(
        session.statements,
        ["ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS 20"]
    );
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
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
        let error = create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(session.statements.is_empty());
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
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
        create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
            .await
            .unwrap_err();
        assert_eq!(session.statements, expected);
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn a_failed_grant_removes_the_new_login_and_database() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        rejected: Some((GRANT, 1144)),
        ..FakeSession::default()
    };
    let error = create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, "could not grant database privileges");
    assert_eq!(
        session.statements,
        [CREATE_DB, CREATE_USER, GRANT, DROP_USER, KILL_USER, DROP_DB]
    );
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn a_grant_returning_after_the_deadline_is_rolled_back() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        slow_statement: Some(GRANT),
        ..FakeSession::default()
    };
    let error = create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
        .await
        .unwrap_err();
    assert_eq!(error.message, "request timed out");
    assert_eq!(
        session.statements,
        [CREATE_DB, CREATE_USER, GRANT, DROP_USER, KILL_USER, DROP_DB]
    );
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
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
        let error = create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
            .await
            .unwrap_err();
        assert!(
            error
                .message
                .ends_with("database creation recovery is pending")
        );
        let reopened = FsRoot::new(root.path()).unwrap();
        let pending = Pending::load(&reopened, "alice").unwrap().unwrap();
        assert_eq!(pending.phase, phase);
        let journal = std::fs::read_to_string(
            root.path()
                .join("var/lib/lpanel-agent/databases/pending-alice.json"),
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
        create_database(&reopened, &mut session, &DB, PASSWORD, None, deadline())
            .await
            .unwrap();
        assert!(Pending::load(&reopened, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn plan_connection_limit_is_in_create_and_reconciles_existing_local_logins() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::default();
    create_database_with_limit(
        &fs,
        &mut session,
        &DB,
        PASSWORD,
        None,
        deadline(),
        CreateGrant {
            limit: 7,
            privileges: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        session.statements[1],
        CREATE_USER.replace("CONNECTIONS 20", "CONNECTIONS 7")
    );
    session.statements.clear();
    session.inventory_rows.extend([
        ("login", "alice_extra"),
        ("login", "bravo_app"),
        ("login", "pma_session"),
        ("login", "root"),
    ]);
    let ops = Operations::new(
        fs,
        std::sync::Arc::new(FakeRunner::new([])),
        RecoveryHealth::default(),
    );
    run_account_request(
        &ops,
        &mut session,
        "alice",
        Request::SetConnectionLimit(DbConnectionLimitChange::Set {
            limit: 12,
            capture_previous: false,
        }),
        deadline(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        session.statements,
        [
            "ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS 12",
            "ALTER USER `alice_extra`@'localhost' WITH MAX_USER_CONNECTIONS 12",
        ]
    );
}

#[tokio::test]
async fn postgresql_limit_refusal_compensates_mariadb_changes_in_reverse() {
    use std::{os::unix::process::ExitStatusExt, sync::Arc};

    let (root, fs) = state_dir();
    std::fs::create_dir(root.path().join("etc")).unwrap();
    let directory = std::path::Path::new("/var/lib/lpanel-agent/postgresql/accounts/alice");
    fs.durable_private_directory(directory).unwrap();
    let owner = crate::site::agent_owner();
    fs.write_atomic(directory.join("alice_pg"),
        br#"{"db_user":"alice_pg","request_id":"0123456789abcdef0123456789abcdef","phase":"ready"}"#,
        0o600, owner).unwrap();
    fs.write_atomic(
        "/var/lib/lpanel-agent/postgresql/enabled",
        b"15",
        0o600,
        owner,
    )
    .unwrap();
    fs.write_atomic(
        "/etc/passwd",
        b"postgres:x:105:105::/var/lib/postgresql:/bin/bash\n",
        0o644,
        owner,
    )
    .unwrap();
    fs.write_atomic("/etc/group", b"postgres:x:105:\n", 0o644, owner)
        .unwrap();
    let output = |value: &str| {
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: value.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    };
    let runner = Arc::new(FakeRunner::new([output("alice_pg|9"), output("f")]));
    let ops = Operations::new(fs, runner.clone(), RecoveryHealth::default());
    let mut session = FakeSession::provisioned();
    session.inventory_rows.push(("login", "alice_extra"));
    let change = Request::SetConnectionLimit(DbConnectionLimitChange::Set {
        limit: 22,
        capture_previous: true,
    });
    let error = run_account_request(&ops, &mut session, "alice", change, deadline(), None)
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert_eq!(runner.calls().len(), 2);
    assert_eq!(
        session.statements,
        [
            "ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS 22",
            "ALTER USER `alice_extra`@'localhost' WITH MAX_USER_CONNECTIONS 22",
            "ALTER USER `alice_extra`@'localhost' WITH MAX_USER_CONNECTIONS 7",
            "ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS 7",
        ]
    );
}

#[tokio::test]
async fn recovery_of_a_lost_unlock_reply_preserves_the_committed_database() {
    let (root, fs) = state_dir();
    let mut session = FakeSession {
        lose_reply: Some(UNLOCK),
        ..FakeSession::default()
    };
    create_database(
        &fs,
        &mut session,
        &DB,
        PASSWORD,
        Some(REQUEST_ID),
        deadline(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        Pending::load(&fs, "alice").unwrap().unwrap().phase,
        Phase::CreateReady
    );
    assert!(!session.locked);

    session.statements.clear();
    let fs = FsRoot::new(root.path()).unwrap();
    let result = run_request(
        &fs,
        &mut session,
        "alice",
        Request::Reconcile(Names::from(DB), Some(REQUEST_ID.to_owned())),
        deadline(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        result,
        json!({"name": DB.name, "db_user": DB.db_user, "created": true})
    );
    create_database(&fs, &mut session, &DB, PASSWORD, None, deadline())
        .await
        .unwrap();
    assert_eq!(
        session.statements,
        [
            UNLOCK,
            "ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS 20",
        ]
    );
    assert!(session.login && session.schema && session.grants.len() == 1);
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn app_database_receipt_fences_reconciliation_and_phpmyadmin_until_publication() {
    let (_root, fs) = state_dir();
    let app_db = || DbIdentity {
        name: DB.name,
        db_user: DB.name,
    };
    let mut session = FakeSession::quick_app(false);
    app_database_with_session(
        &fs,
        &mut session,
        &app_db(),
        REQUEST_ID,
        AppDatabaseAction::Create {
            password: PASSWORD,
            limit: 7,
        },
        deadline(),
    )
    .await
    .unwrap();

    assert!(session.statements.iter().any(|statement| {
        statement.starts_with("CREATE USER `alice_store`@'localhost' ")
            && statement.ends_with("WITH MAX_USER_CONNECTIONS 7 ACCOUNT LOCK")
    }));
    let pending = Pending::load_app(&fs, "alice").unwrap().unwrap();
    assert_ne!(pending.lock(), REQUEST_ID);
    assert!(!journal::matches_receipt(&fs, &app_db(), REQUEST_ID).unwrap());
    session.statements.clear();
    for request in [
        Request::Reconcile(Names::from(app_db()), Some(REQUEST_ID.to_owned())),
        Request::TempUserCreate(Names::from(app_db()), BROWSER.to_owned(), false),
    ] {
        let error = run_request(&fs, &mut session, "alice", request, deadline(), None)
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
    }
    assert!(session.statements.is_empty());
}

#[tokio::test]
async fn reconcile_requires_a_receipt_and_a_complete_exclusive_pair() {
    let (_root, fs) = state_dir();
    let mut unmanaged = FakeSession::provisioned();
    for id in [None, Some(REQUEST_ID)] {
        let error = reconcile(&fs, &mut unmanaged, &DB, id, deadline())
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
    }
    let error = create_database(
        &fs,
        &mut unmanaged,
        &DB,
        PASSWORD,
        Some(REQUEST_ID),
        deadline(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(unmanaged.statements.is_empty());

    let mut managed = FakeSession::default();
    create_database(
        &fs,
        &mut managed,
        &DB,
        PASSWORD,
        Some(REQUEST_ID),
        deadline(),
    )
    .await
    .unwrap();
    assert!(
        reconcile(&fs, &mut managed, &DB, Some(REQUEST_ID), deadline())
            .await
            .unwrap()
    );
    let wrong_id = "00000000000000000000000000000000";
    let error = reconcile(&fs, &mut managed, &DB, Some(wrong_id), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    let error = create_database(
        &fs,
        &mut managed,
        &DB,
        "a different password",
        Some(REQUEST_ID),
        deadline(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));

    managed.login = false;
    let error = reconcile(&fs, &mut managed, &DB, Some(REQUEST_ID), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    managed.login = true;
    managed.grants.insert(("alice_app", "alice\\_other"));
    let error = reconcile(&fs, &mut managed, &DB, Some(REQUEST_ID), deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    managed.grants.remove(&("alice_app", "alice\\_other"));

    delete_database(&fs, &mut managed, &DB, None, deadline(), None)
        .await
        .unwrap();
    assert!(!journal::matches_receipt(&fs, &DB, REQUEST_ID).unwrap());
    assert!(
        !reconcile(&fs, &mut managed, &DB, Some(REQUEST_ID), deadline())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn reconcile_clears_rolled_back_creation_as_absent() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        lose_reply: Some(GRANT),
        ..FakeSession::default()
    };
    create_database(
        &fs,
        &mut session,
        &DB,
        PASSWORD,
        Some(REQUEST_ID),
        deadline(),
    )
    .await
    .unwrap_err();

    let result = run_request(
        &fs,
        &mut session,
        "alice",
        Request::Reconcile(Names::from(DB), Some(REQUEST_ID.to_owned())),
        deadline(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        result,
        json!({"name": DB.name, "db_user": DB.db_user, "created": false})
    );
    assert!(!session.login && !session.schema && session.grants.is_empty());
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn reconcile_removes_a_proven_login_whose_schema_was_dropped() {
    for interrupted_before_receipt in [false, true] {
        let (_root, fs) = state_dir();
        let mut session = FakeSession {
            schema: false,
            active_sessions: 1,
            ..FakeSession::provisioned()
        };
        let mut pending = Pending::create(&DB, Some(REQUEST_ID)).unwrap();
        pending.phase = Phase::CreateReady;
        if interrupted_before_receipt {
            pending.store(&fs).unwrap();
        } else {
            pending.store_receipt(&fs).unwrap();
        }

        for _ in 0..2 {
            let result = run_request(
                &fs,
                &mut session,
                "alice",
                Request::Reconcile(Names::from(DB), Some(REQUEST_ID.to_owned())),
                deadline(),
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                result,
                json!({"name": DB.name, "db_user": DB.db_user, "created": false})
            );
        }
        assert_eq!(session.statements, [LOCK_USER, KILL_USER, DROP_USER]);
        assert!(!session.login && !session.schema && session.grants.is_empty());
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
        assert!(!journal::matches_receipt(&fs, &DB, REQUEST_ID).unwrap());
    }
}

#[tokio::test]
async fn reconcile_adopts_a_schema_restored_before_the_login_was_drained() {
    let (_root, fs) = state_dir();
    Pending::create(&DB, Some(REQUEST_ID))
        .unwrap()
        .store_receipt(&fs)
        .unwrap();
    let mut session = FakeSession {
        schema: false,
        recreate_on_kill: true,
        active_sessions: 1,
        ..FakeSession::provisioned()
    };
    assert!(
        reconcile(&fs, &mut session, &DB, Some(REQUEST_ID), deadline())
            .await
            .unwrap()
    );
    assert_eq!(session.statements, [LOCK_USER, KILL_USER, UNLOCK]);
    assert!(session.login && session.schema && !session.locked);
    assert!(journal::matches_receipt(&fs, &DB, REQUEST_ID).unwrap());
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn create_replay_requires_a_successful_directory_sync_before_unlocking() {
    let (root, fs) = state_dir();
    let mut pending = Pending::create(&DB, Some(REQUEST_ID)).unwrap();
    pending.phase = Phase::CreateReady;
    pending.store(&fs).unwrap();
    assert!(!journal::matches_receipt(&fs, &DB, REQUEST_ID).unwrap());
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
        Pending::load(&fs, "alice").unwrap().unwrap().phase,
        Phase::CreateReady
    );
    recover(&fs, &mut session).await.unwrap();
    assert_eq!(session.statements, [UNLOCK]);
    assert!(!session.locked && session.login && session.schema);
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
    assert!(journal::matches_receipt(&fs, &DB, REQUEST_ID).unwrap());
}

#[tokio::test]
async fn recovery_rejects_untrusted_journal_identifiers_before_sending_sql() {
    let (root, fs) = state_dir();
    let pending = Pending::new(&DB, Phase::CreateLogin).unwrap();
    pending.store(&fs).unwrap();
    let path = root
        .path()
        .join("var/lib/lpanel-agent/databases/pending-alice.json");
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
    let error = delete_database(&fs, &mut session, &DB, None, deadline(), None)
        .await
        .unwrap_err();
    assert_eq!(error.message, "could not delete database");
    assert_eq!(session.statements, [LOCK_USER, KILL_USER, DROP_DB]);
    assert!(session.locked && session.login && session.schema && session.grants.len() == 1);
    assert_eq!(
        Pending::load(&fs, "alice").unwrap().unwrap().phase,
        Phase::DeleteCommitted
    );

    session.statements.clear();
    recover(&fs, &mut session).await.unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert!(!session.login && !session.schema && session.grants.is_empty());
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn delete_waits_for_active_sessions_before_dropping_the_schema() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        active_sessions: 2,
        ..FakeSession::provisioned()
    };
    delete_database(&fs, &mut session, &DB, None, deadline(), None)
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
    let error = delete_database(&fs, &mut session, &DB, None, deadline(), None)
        .await
        .unwrap_err();
    assert_eq!(error.message, "database user sessions did not disconnect");
    assert_eq!(session.statements, [LOCK_USER, KILL_USER]);
    assert!(session.locked && session.login && session.schema);
    assert_eq!(
        Pending::load(&fs, "alice").unwrap().unwrap().phase,
        Phase::DeleteCommitted
    );

    session.active_sessions = 1;
    session.statements.clear();
    recover(&fs, &mut session).await.unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
}

#[tokio::test]
async fn recovery_finishes_a_drop_interrupted_after_removing_some_tables() {
    let (root, fs) = state_dir();
    let mut session = FakeSession {
        interrupt_drop: true,
        ..FakeSession::provisioned()
    };
    delete_database(&fs, &mut session, &DB, None, deadline(), None)
        .await
        .unwrap_err();
    assert!(session.schema && session.login && session.locked);
    assert_eq!(session.tables, 1);

    let reopened = FsRoot::new(root.path()).unwrap();
    assert_eq!(
        Pending::load(&reopened, "alice").unwrap().unwrap().phase,
        Phase::DeleteCommitted
    );
    session.statements.clear();
    recover(&reopened, &mut session).await.unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert_eq!(session.tables, 0);
    assert!(!session.schema && !session.login && session.grants.is_empty());
    assert!(Pending::load(&reopened, "alice").unwrap().is_none());
}

#[tokio::test]
async fn a_delete_retry_finishes_after_a_lost_lock_or_drop_reply() {
    let (_root, fs) = state_dir();
    for sql in [LOCK_USER, DROP_DB, DROP_USER] {
        let mut session = FakeSession {
            lose_reply: Some(sql),
            ..FakeSession::provisioned()
        };
        delete_database(&fs, &mut session, &DB, None, deadline(), None)
            .await
            .unwrap_err();
        assert_eq!(
            Pending::load(&fs, "alice").unwrap().unwrap().phase,
            Phase::DeleteCommitted
        );

        recover(&fs, &mut session).await.unwrap();
        let completed = session.statements.clone();
        delete_database(&fs, &mut session, &DB, None, deadline(), None)
            .await
            .unwrap();
        assert_eq!(session.statements, completed);
        assert!(!session.login && !session.schema && session.grants.is_empty());
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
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
        Pending::load(&fs, "alice").unwrap().unwrap().phase,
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
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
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
        let error = delete_database(&fs, &mut session, &DB, None, deadline(), None)
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(session.statements.is_empty());
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
    }
}

#[tokio::test]
async fn delete_handles_a_missing_schema_with_its_original_grant() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        schema: false,
        ..FakeSession::provisioned()
    };
    delete_database(&fs, &mut session, &DB, None, deadline(), None)
        .await
        .unwrap();
    assert_eq!(session.statements, FINISH_DELETE);
    assert!(!session.login && session.grants.is_empty());
}

#[tokio::test]
async fn deletes_pending_creation_after_the_schema_is_gone() {
    for lose_unlock_reply in [false, true] {
        let (root, fs) = state_dir();
        let mut session = FakeSession {
            lose_reply: lose_unlock_reply.then_some(UNLOCK),
            ..FakeSession::default()
        };
        let created = create_database(
            &fs,
            &mut session,
            &DB,
            PASSWORD,
            Some(REQUEST_ID),
            deadline(),
        )
        .await;
        assert_eq!(created.is_err(), lose_unlock_reply);
        assert!(!session.locked);
        assert!(journal::matches_receipt(&fs, &DB, REQUEST_ID).unwrap());

        session.schema = false;
        session.tables = 0;
        session.active_sessions = 1;
        session.statements.clear();
        session.lose_reply = Some(DROP_USER);
        let delete = || Request::Delete(Names::from(DB), Some(REQUEST_ID.to_owned()));
        let fs = FsRoot::new(root.path()).unwrap();
        run_request(&fs, &mut session, "alice", delete(), deadline(), None)
            .await
            .unwrap_err();
        assert_eq!(session.statements, FINISH_DELETE);
        assert_eq!(session.active_sessions, 0);
        assert!(!session.schema && !session.login && session.grants.is_empty());
        assert_eq!(
            Pending::load(&fs, "alice").unwrap().unwrap().phase,
            Phase::DeleteCommitted
        );

        let fs = FsRoot::new(root.path()).unwrap();
        for _ in 0..2 {
            let result = run_request(&fs, &mut session, "alice", delete(), deadline(), None)
                .await
                .unwrap();
            assert_eq!(result, json!({"deleted": true}));
        }
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
        assert!(!journal::matches_receipt(&fs, &DB, REQUEST_ID).unwrap());
    }
}

#[tokio::test]
async fn pending_create_delete_requires_a_matching_receipt_and_exclusive_grant() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        schema: false,
        ..FakeSession::provisioned()
    };
    let wrong_id = "00000000000000000000000000000000";
    let pending = Pending::create(&DB, Some(REQUEST_ID)).unwrap();

    for (id, extra_grant) in [
        (REQUEST_ID, None),
        (wrong_id, None),
        (REQUEST_ID, Some(("alice_app", r"alice\_other"))),
        (REQUEST_ID, Some(("other_app", "alice%"))),
    ] {
        session.grants.extend(extra_grant);
        let error = delete_database(&fs, &mut session, &DB, Some(id), deadline(), None)
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(session.login && !session.locked && session.statements.is_empty());
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
        if let Some(grant) = extra_grant {
            session.grants.remove(&grant);
        }
        pending.store_receipt(&fs).unwrap();
    }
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

    for op in ["db.create", "db.delete", "db.set_password", "db.reconcile"] {
        for (name, db_user) in [("bob_store", DB.db_user), (DB.name, "bob_app")] {
            let mut params = json!({"user": "alice", "name": name, "db_user": db_user});
            if matches!(op, "db.create" | "db.set_password") {
                params["password"] = json!(PASSWORD);
            }
            if matches!(op, "db.delete" | "db.reconcile") {
                params["request_id"] = json!(REQUEST_ID);
            }
            let request = json!({"id": "db", "op": op, "params": params});
            let reply =
                crate::dispatch_with_context(request.to_string().as_bytes(), deadline(), &ops)
                    .await;
            assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
        }
    }
    for op in ["db.create", "db.delete", "db.reconcile"] {
        let mut params = json!({"user": "alice", "name": DB.name, "db_user": DB.db_user, "request_id": "../invalid"});
        if op == "db.create" {
            params["password"] = json!(PASSWORD);
        }
        let request = json!({"id": "db", "op": op, "params": params});
        let reply =
            crate::dispatch_with_context(request.to_string().as_bytes(), deadline(), &ops).await;
        assert!(matches!(reply.error.unwrap().code, ErrorCode::Validation));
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
    let reply = run_request(&fs, &mut session, "alice", Request::List, deadline(), None)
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
    delete_database(&fs, &mut session, &DB, None, deadline(), None)
        .await
        .unwrap_err();
    let pending = Pending::load(&fs, "alice").unwrap().unwrap();
    assert_eq!(pending.phase, Phase::DeleteCommitted);
    assert!(session.login && session.locked && session.schema);
    session.inventory_rows.push(("login", "alice_extra"));
    let lock = new_operation_lock().unwrap();

    session.statements.clear();
    revoke_with_session(&fs, &mut session, "alice", &lock, None, |_| Ok(()))
        .await
        .unwrap();
    assert!(session.locked && session.extra_locked);
    assert_eq!(
        session.statements,
        [
            LOCK_USER,
            KILL_USER,
            "ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK",
            "KILL USER `alice_extra`@'localhost'",
        ]
    );
    let drops = [
        DROP_USER,
        "DROP USER IF EXISTS `alice_extra`@'localhost'",
        DROP_DB,
    ];
    for expected in [drops.as_slice(), &[DROP_DB]] {
        session.statements.clear();
        session.rejected = Some((DROP_DB, 1205));
        let error = cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
            .await
            .unwrap_err();
        assert_eq!(error.message, "could not delete database");
        assert!(session.schema);
        assert!(!session.login && session.inventory_rows.is_empty());
        assert_eq!(session.statements, expected);
        assert!(Pending::load(&fs, "alice").unwrap().is_none());
    }
    let locks = &session.operation_locks;
    assert_eq!(locks.len(), 5);
    assert_eq!(locks[0], locks[3]);
    assert_eq!(locks[1], locks[2]);
    assert_eq!(locks[1], locks[4]);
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

    let lock = new_operation_lock().unwrap();
    revoke_with_session(&fs, &mut session, "alice", &lock, None, |_| Ok(()))
        .await
        .unwrap();
    cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, ACCOUNT_CLEANUP);
    assert!(!session.login && !session.schema);
    assert!(Pending::load(&fs, "alice").unwrap().is_none());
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
    let lock = new_operation_lock().unwrap();
    revoke_with_session(&fs, &mut session, "alice", &lock, None, |_| Ok(()))
        .await
        .unwrap();
    cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap();
    assert_eq!(session.statements, ACCOUNT_CLEANUP);
    let query = session
        .name_queries
        .iter()
        .find(|sql| sql.contains("UNION ALL"))
        .unwrap();
    assert!(query.contains("LEFT(BINARY SCHEMA_NAME, 6) = BINARY 'alice_'"));
    assert!(query.contains("Host = 'localhost' AND LEFT(BINARY User, 6) = BINARY 'alice_'"));
    assert!(query.contains("SUBSTRING(BINARY User, 7) NOT REGEXP '[^a-z0-9]'"));
    assert!(query.contains(&format!("ORDER BY kind, name LIMIT {CLEANUP_BATCH}")));
    assert!(Pending::load(&fs, "other").unwrap().is_some());
}

#[tokio::test]
async fn account_cleanup_removes_receipts_for_missing_schemas_only_in_its_namespace() {
    let (_root, fs) = state_dir();
    let other = DbIdentity {
        name: "alice2_store",
        db_user: "alice2_app",
    };
    let receipt = Pending::new(&DB, Phase::CreateReady).unwrap();
    let other_receipt = Pending::new(&other, Phase::CreateReady).unwrap();
    receipt.store_receipt(&fs).unwrap();
    other_receipt.store_receipt(&fs).unwrap();
    let mut session = FakeSession {
        schema: false,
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
    assert!(!session.login);
    assert!(!journal::matches_receipt(&fs, &DB, receipt.lock()).unwrap());
    assert!(journal::matches_receipt(&fs, &other, other_receipt.lock()).unwrap());
}

#[tokio::test]
async fn account_cleanup_requires_administrator_review_of_residual_grants() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.grants.insert(("reporting", "alice\\_store"));
    session.grants.insert(("reporting", "other\\_store"));
    let lock = new_operation_lock().unwrap();
    revoke_with_session(&fs, &mut session, "alice", &lock, None, |_| Ok(()))
        .await
        .unwrap();
    let error = cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(!session.schema && !session.login);
    assert!(session.grants.remove(&("reporting", "alice\\_store")));
    cleanup_with_session(&fs, &mut session, "alice", &lock, deadline())
        .await
        .unwrap();
    assert!(session.grants.contains(&("reporting", "other\\_store")));
}

#[tokio::test]
async fn pma_account_cleanup_preserves_other_accounts_temporary_logins() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.pma_privileges = vec![("SELECT", "NO")];
    let result = temporary::create(&fs, &mut session, &DB, BROWSER, false, deadline())
        .await
        .unwrap();
    let login = result["username"].as_str().unwrap();
    let lock = new_operation_lock().unwrap();

    check_namespace_with_session(&mut session, "pma")
        .await
        .unwrap();
    session.grants.insert(("pma_legacy", "other\\_store"));
    let error = cleanup_with_session(&fs, &mut session, "pma", &lock, deadline())
        .await
        .unwrap_err();
    assert!(matches!(error.code, ErrorCode::Conflict));
    assert!(session.grants.remove(&("pma_legacy", "other\\_store")));
    cleanup_with_session(&fs, &mut session, "pma", &lock, deadline())
        .await
        .unwrap();
    assert_eq!(session.pma_logins, [login]);
}

#[tokio::test(start_paused = true)]
async fn account_cleanup_keeps_login_progress_across_the_request_deadline() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession::provisioned();
    session.inventory_rows.push(("login", "alice_extra"));
    session.slow_statement = Some("ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK");
    let lock = new_operation_lock().unwrap();
    let mut after = None;

    assert!(
        timeout_at(
            deadline(),
            revoke_with_session(&fs, &mut session, "alice", &lock, None, |name| {
                after = Some(name);
                Ok(())
            })
        )
        .await
        .is_err()
    );
    assert_eq!(after.as_deref(), Some("alice_app"));
    assert!(session.login && session.locked && session.schema && !session.extra_locked);

    session.statements.clear();
    session.slow_statement = None;
    revoke_with_session(&fs, &mut session, "alice", &lock, after, |_| Ok(()))
        .await
        .unwrap();
    assert_eq!(
        session.statements,
        [
            "ALTER USER IF EXISTS `alice_extra`@'localhost' ACCOUNT LOCK",
            "KILL USER `alice_extra`@'localhost'",
        ]
    );
    assert!(session.extra_locked);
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
        FakeSession {
            grants: HashSet::from([("other_app", "alice_store")]),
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

fn quoted_after<'a>(sql: &'a str, prefix: &str) -> &'a str {
    sql.split_once(prefix)
        .unwrap()
        .1
        .split_once('\'')
        .unwrap()
        .0
}

#[tokio::test]
async fn quota_resumes_at_the_next_table_and_keeps_the_partial_total() {
    let (root, fs) = state_dir();
    let mut session = FakeSession {
        quota_tables: (0..20)
            .map(|index| ("alice_store", format!("{index:02X}"), Some(100)))
            .collect(),
        ..FakeSession::provisioned()
    };
    let first = quota::sample(&fs, &mut session, "alice", 1001, Some(512), deadline())
        .await
        .unwrap();
    assert_eq!(
        first,
        json!({"database_bytes": 1600, "database_complete": false, "file_bytes": 512})
    );
    assert_eq!(session.quota_size_queries.len(), 16);
    session.quota_size_queries.clear();

    let reopened = FsRoot::new(root.path()).unwrap();
    let second = quota::sample(
        &reopened,
        &mut session,
        "alice",
        1001,
        Some(512),
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(
        second,
        json!({"database_bytes": 2000, "database_complete": true, "file_bytes": 512})
    );
    assert_eq!(
        session.quota_size_queries,
        [
            "alice_store/10",
            "alice_store/11",
            "alice_store/12",
            "alice_store/13"
        ]
    );

    quota::sample(&reopened, &mut session, "alice", 1001, None, deadline())
        .await
        .unwrap();
    let replacement = quota::sample(&reopened, &mut session, "alice", 1002, None, deadline())
        .await
        .unwrap();
    assert_eq!(replacement["database_bytes"], 1600);
    assert_eq!(replacement["database_complete"], false);
}

#[tokio::test]
async fn percona_quota_counts_exact_table_sizes_and_retries_incomplete_metadata() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        provider: Provider::Percona,
        quota_tables: vec![
            ("alice_store", "41".to_owned(), Some(100)),
            ("alice_store", "61".to_owned(), Some(200)),
            ("alice_store", "C3A9".to_owned(), Some(75)),
            ("bravo_store", "41".to_owned(), Some(500)),
        ],
        quota_size_warning: Some("61"),
        ..FakeSession::provisioned()
    };
    let partial = quota::sample(&fs, &mut session, "alice", 1001, None, deadline())
        .await
        .unwrap();
    assert_eq!(partial["database_bytes"], 175);
    assert_eq!(partial["database_complete"], false);

    session.quota_size_warning = None;
    session.quota_size_queries.clear();
    let complete = quota::sample(&fs, &mut session, "alice", 1001, None, deadline())
        .await
        .unwrap();
    assert_eq!(complete["database_bytes"], 375);
    assert_eq!(complete["database_complete"], true);
    assert_eq!(session.quota_size_queries, ["alice_store/61"]);
}

#[tokio::test]
async fn quota_retries_failed_tables_without_stalling_other_tables_or_accounts() {
    let (_root, fs) = state_dir();
    let mut session = FakeSession {
        quota_tables: vec![
            ("alice_store", "61".to_owned(), None),
            ("alice_store", "62".to_owned(), Some(100)),
            ("bravo_store", "61".to_owned(), Some(50)),
        ],
        ..FakeSession::provisioned()
    };
    session.grants.insert(("bravo_app", "bravo\\_store"));
    let grants = session.grants.clone();
    let first = quota::sample(&fs, &mut session, "alice", 1001, None, deadline())
        .await
        .unwrap();
    assert_eq!(first["database_bytes"], 100);
    assert_eq!(first["database_complete"], false);
    for _ in 0..2 {
        let retry = quota::sample(&fs, &mut session, "alice", 1001, None, deadline())
            .await
            .unwrap();
        assert_eq!(retry["database_complete"], false);
    }

    session.quota_size_queries.clear();
    session.quota_tables[1].2 = Some(200);
    let next = quota::sample(&fs, &mut session, "alice", 1001, None, deadline())
        .await
        .unwrap();
    assert_eq!(next["database_bytes"], 200);
    assert_eq!(next["database_complete"], false);
    assert_eq!(
        session.quota_size_queries,
        ["alice_store/61", "alice_store/62"]
    );

    session.quota_tables[0].2 = Some(25);
    session.quota_size_queries.clear();
    let verified = quota::sample(&fs, &mut session, "alice", 1001, None, deadline())
        .await
        .unwrap();
    assert_eq!(verified["database_bytes"], 225);
    assert_eq!(verified["database_complete"], true);
    assert_eq!(session.quota_size_queries, ["alice_store/61"]);

    session.quota_size_queries.clear();
    let other = quota::sample(&fs, &mut session, "bravo", 1003, Some(10), deadline())
        .await
        .unwrap();
    assert_eq!(
        other,
        json!({"database_bytes": 50, "database_complete": true, "file_bytes": 10})
    );
    assert_eq!(session.quota_size_queries, ["bravo_store/61"]);
    assert_eq!(session.grants, grants);
    assert!(session.login && !session.locked);
    assert!(session.operation_locks.is_empty());
    assert!(
        session
            .statements
            .iter()
            .all(|sql| sql == "SET SESSION lock_wait_timeout = 1")
    );
}
