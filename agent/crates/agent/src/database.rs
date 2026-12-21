use std::{collections::BTreeMap, future::Future, time::Duration};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, DbConnectionLimitChange, DbConnectionLimits, DbIdentity},
};
use mysql_async::{Conn, Error, OptsBuilder, Value as SqlValue, prelude::Queryable};
use nix::time::{ClockId, clock_gettime};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::{
    account,
    fs_root::FsRoot,
    operations::{Operations, timed_out},
};
use journal::{Pending, Phase};

mod backup_restore;
mod journal;
pub(crate) mod remote;
mod temporary;
pub(crate) use backup_restore::backup_restore_storage_status;
pub use backup_restore::cleanup_staging as cleanup_backup_database_staging;
pub(crate) use backup_restore::restore as restore_backup_database;
pub use temporary::{
    cleanup_expired as cleanup_phpmyadmin_logins, recover_revocation as recover_phpmyadmin_logins,
    revoke_all as revoke_phpmyadmin_logins,
};
mod quota;
pub(crate) use quota::refresh as refresh_quota;
pub(crate) use quota::{site_copy_database_bytes, site_copy_quota_bytes};
#[cfg(test)]
pub(crate) mod tests;

pub(crate) const SOCKET: &str = "/run/mysqld/mysqld.sock";
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CLEANUP_BATCH: usize = 64;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Provider {
    #[default]
    MariaDb,
    Percona,
}

impl Provider {
    pub(crate) fn configured() -> Self {
        std::env::var("LPANEL_MYSQL_PROVIDER")
            .ok()
            .and_then(|name| Self::from_name(&name))
            .unwrap_or_default()
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "mariadb" => Some(Self::MariaDb),
            "percona" => Some(Self::Percona),
            _ => None,
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::MariaDb => "mariadb",
            Self::Percona => "percona",
        }
    }

    pub(crate) const fn service_unit(self) -> &'static str {
        match self {
            Self::MariaDb => "mariadb.service",
            Self::Percona => "mysql.service",
        }
    }

    // The caller supplies --no-defaults or --defaults-file before these options.
    pub(crate) const fn client(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::MariaDb => ("/usr/bin/mariadb", &[]),
            Self::Percona => ("/usr/bin/mysql", &["--no-login-paths"]),
        }
    }

    pub(crate) const fn dump_client(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::MariaDb => ("/usr/bin/mariadb-dump", &[]),
            Self::Percona => (
                "/usr/bin/mysqldump",
                &[
                    "--no-login-paths",
                    "--set-gtid-purged=OFF",
                    "--column-statistics=0",
                ],
            ),
        }
    }

    const fn logins(self) -> &'static str {
        match self {
            Self::MariaDb => "mysql.global_priv",
            Self::Percona => "mysql.user",
        }
    }

    fn regexp(self, value: &str, pattern: &str, negated: bool) -> String {
        let not = if negated { " NOT" } else { "" };
        match self {
            Self::MariaDb => format!("{value}{not} REGEXP '{pattern}'"),
            // MySQL rejects binary arguments to its regular expression engine.
            Self::Percona => {
                format!(
                    "{not} REGEXP_LIKE(CONVERT({value} USING utf8mb4) COLLATE utf8mb4_bin, '{pattern}', 'c')"
                )
            }
        }
    }

    fn bounded_select(self) -> &'static str {
        match self {
            Self::MariaDb => "SET STATEMENT max_statement_time=0.2 FOR SELECT",
            Self::Percona => "SELECT /*+ MAX_EXECUTION_TIME(200) */",
        }
    }
}

trait SqlSession {
    fn provider(&self) -> Provider;
    fn execute(&mut self, sql: &str) -> impl Future<Output = Result<(), Error>> + Send;
    fn predicate(&mut self, sql: &str) -> impl Future<Output = Result<bool, Error>> + Send;
    fn names(
        &mut self,
        sql: &str,
    ) -> impl Future<Output = Result<Vec<(String, String)>, Error>> + Send;
    fn bytes(&mut self, sql: &str) -> impl Future<Output = Result<Option<u64>, Error>> + Send;
    fn authenticates(
        &self,
        db: &DbIdentity<'_>,
        password: &str,
        deadline: Instant,
    ) -> impl Future<Output = Result<bool, ResponseError>> + Send;
}

impl SqlSession for Conn {
    fn provider(&self) -> Provider {
        Provider::configured()
    }

    async fn execute(&mut self, sql: &str) -> Result<(), Error> {
        self.query_drop(sql).await
    }

    async fn predicate(&mut self, sql: &str) -> Result<bool, Error> {
        Ok(self.query_first::<u8, _>(sql).await? == Some(1))
    }

    async fn names(&mut self, sql: &str) -> Result<Vec<(String, String)>, Error> {
        self.query(sql).await
    }

    async fn bytes(&mut self, sql: &str) -> Result<Option<u64>, Error> {
        let mut result = self.query_iter(sql).await?;
        let sizes = result.collect::<u64>().await?;
        let warnings = result.warnings();
        result.drop_result().await?;
        Ok(verified_table_size(&sizes, warnings))
    }

    async fn authenticates(
        &self,
        db: &DbIdentity<'_>,
        password: &str,
        deadline: Instant,
    ) -> Result<bool, ResponseError> {
        let opts = OptsBuilder::default()
            .socket(self.opts().socket())
            .user(Some(db.db_user))
            .pass(Some(password));
        timeout_at(deadline, async {
            let mut session = match Conn::new(opts).await {
                Ok(session) => session,
                Err(error) if server_code(&error) == Some(1045) => return Ok(false),
                Err(error) => return Err(sql_error("verify existing database login", &error)),
            };
            session
                .predicate(&format!(
                    "SELECT BINARY CURRENT_USER() = '{}@localhost'",
                    db.db_user,
                ))
                .await
                .map_err(|error| sql_error("verify existing database login", &error))
        })
        .await
        .map_err(|_| timed_out())?
    }
}

pub(crate) enum Action {
    Create,
    Delete,
    SetPassword,
    List,
    Reconcile,
    TempUserCreate,
    SetConnectionLimit,
}

#[derive(serde::Deserialize, serde::Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CleanupProgress {
    #[default]
    Pending,
    RevokedThrough(String),
    Revoked,
    Complete,
    GrantsVerified,
}

impl CleanupProgress {
    pub(crate) fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }
}

enum Request {
    Create(Names, Zeroizing<String>, Option<String>, CreateGrant),
    Delete(Names, Option<String>),
    SetPassword(Names, Zeroizing<String>, Option<u16>),
    List,
    Reconcile(Names, Option<String>),
    TempUserCreate(Names, String, bool),
    SetConnectionLimit(DbConnectionLimitChange),
}

struct CreateGrant {
    limit: u16,
    privileges: Option<Vec<&'static str>>,
}

#[derive(Clone, serde::Serialize)]
struct Names {
    name: String,
    db_user: String,
}

impl From<DbIdentity<'_>> for Names {
    fn from(db: DbIdentity<'_>) -> Self {
        Self {
            name: db.name.to_owned(),
            db_user: db.db_user.to_owned(),
        }
    }
}

impl Names {
    fn identity(&self) -> DbIdentity<'_> {
        DbIdentity {
            name: &self.name,
            db_user: &self.db_user,
        }
    }
}

pub(crate) fn dispatch_deadline(
    params: &mut Map<String, Value>,
    deadline: Instant,
) -> Result<Instant, ResponseError> {
    let Some(cutoff) = validate::take_dispatch_deadline(params)? else {
        return Ok(deadline);
    };
    let start = Instant::now();
    let now = clock_gettime(ClockId::CLOCK_MONOTONIC)
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "cannot read monotonic clock"))?;
    let now = Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32);
    let remaining = Duration::from_nanos(cutoff)
        .checked_sub(now)
        .ok_or_else(timed_out)?;
    Ok(deadline.min(start + remaining))
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let deadline = if matches!(action, Action::List) {
        deadline
    } else {
        dispatch_deadline(&mut params, deadline)?
    };
    let passwd = ops.fs.system_path("/etc/passwd");
    let connection_limit = if matches!(action, Action::Create | Action::SetPassword) {
        let limit = validate::db_user_connections_param(&params)?;
        params.remove("max_user_connections");
        limit
    } else {
        None
    };
    let privileges = if matches!(action, Action::Create) {
        params
            .remove("privileges")
            .map(validate::cpanel::db_privileges)
            .transpose()?
    } else {
        None
    };
    let params = &params;
    let request = match action {
        Action::Create => {
            let (db, password, id) = validate::db_create_params(params, &passwd)?;
            Request::Create(
                db.into(),
                Zeroizing::new(password.to_owned()),
                id.map(str::to_owned),
                CreateGrant {
                    limit: connection_limit.unwrap_or(validate::DEFAULT_DB_USER_CONNECTIONS),
                    privileges,
                },
            )
        }
        Action::Delete => {
            let (db, id) = validate::db_receipt_params(params, &passwd)?;
            Request::Delete(db.into(), id.map(str::to_owned))
        }
        Action::SetPassword => {
            let (db, password) = validate::db_set_password_params(params, &passwd)?;
            Request::SetPassword(
                db.into(),
                Zeroizing::new(password.to_owned()),
                connection_limit,
            )
        }
        Action::List => Request::List,
        Action::Reconcile => {
            let (db, id) = validate::db_receipt_params(params, &passwd)?;
            Request::Reconcile(db.into(), id.map(str::to_owned))
        }
        Action::TempUserCreate => {
            let (db, browser, admin) = validate::db_temp_user_params(params, &passwd)?;
            Request::TempUserCreate(db.into(), browser.to_owned(), admin)
        }
        Action::SetConnectionLimit => {
            Request::SetConnectionLimit(validate::db_connection_limit_params(params, &passwd)?)
        }
    };
    let user = if matches!(request, Request::List) {
        validate::db_list_params(params, &passwd)?
    } else {
        validate::account_user_param(params, &passwd)?
    }
    .to_owned();
    let lock = ops.lock_account_database(&user, deadline).await?;
    let ops = ops.clone();
    // Keep the session and the local lock while resolving a timed-out request.
    let worker = tokio::spawn(async move {
        let _lock = lock;
        check_deadline(deadline)?;
        account::check_database_access(&ops.fs, &user, matches!(request, Request::Delete(..)))?;
        let identity = match &request {
            Request::Delete(db, _) | Request::SetPassword(db, ..) => Some(db.clone()),
            _ => None,
        };
        let identity = identity.as_ref().map(Names::identity);
        let removal = identity.as_ref().map(|db| match &request {
            Request::Delete(..) => remote::Removal::Delete(db),
            Request::SetPassword(_, _, limit) => remote::Removal::Password(db, *limit),
            _ => unreachable!("only database deletion and password reset have a remote removal"),
        });
        let _plan = if matches!(request, Request::SetConnectionLimit(_)) {
            remote::lock_plan(&ops, deadline).await?
        } else {
            None
        };
        let operation = async |removal: Option<remote::ParentRemoval>| {
            let _service = if removal.is_some() {
                None
            } else {
                Some(
                    timeout_at(deadline, ops.database_service.read())
                        .await
                        .map_err(|_| timed_out())?,
                )
            };
            if matches!(request, Request::TempUserCreate(..))
                && account::ready_account(&ops.fs, &user)?.1
            {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "hosting account is suspended",
                ));
            }
            let fence = removal.is_some() && matches!(request, Request::SetPassword(..));
            #[cfg(test)]
            if let Some(session) = &ops.database_session {
                let mut session = session.lock().await;
                if fence {
                    remote::fence_password(&ops.fs, &mut *session).await?;
                }
                return run_account_request(
                    &ops,
                    &mut *session,
                    &user,
                    request,
                    deadline,
                    removal.as_ref(),
                )
                .await;
            }
            let mut session = connect_before_deadline(&ops.fs, deadline).await?;
            if fence {
                remote::fence_password(&ops.fs, &mut session).await?;
            }
            run_account_request(
                &ops,
                &mut session,
                &user,
                request,
                deadline,
                removal.as_ref(),
            )
            .await
        };
        if let Some(removal) = removal {
            remote::with_removal(&ops, &user, removal, deadline, operation).await
        } else {
            operation(None).await
        }
    });
    timeout_at(deadline, worker)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "database operation interrupted"))?
}

async fn run_account_request(
    ops: &Operations,
    session: &mut impl SqlSession,
    user: &str,
    request: Request,
    deadline: Instant,
    removal: Option<&remote::ParentRemoval>,
) -> Result<Value, ResponseError> {
    let Request::SetConnectionLimit(change) = request else {
        return run_request(&ops.fs, session, user, request, deadline, removal).await;
    };
    recover_pending(&ops.fs, session, user).await?;
    let mut mariadb = connection_limits(session, user, deadline).await?;
    if session.provider() == Provider::MariaDb {
        remote::plan_limits(&ops.fs, &mut mariadb)?;
    }
    let mut response;
    let desired: BTreeMap<String, u32> = match &change {
        DbConnectionLimitChange::Set {
            limit,
            capture_previous,
        } => {
            response = json!({"user": user, "max_user_connections": limit});
            if *capture_previous {
                let postgresql = crate::postgresql::connection_limits(ops, user, deadline).await?;
                response["previous"] = json!(DbConnectionLimits {
                    mariadb: mariadb.clone(),
                    postgresql
                });
            }
            mariadb
                .keys()
                .map(|login| (login.clone(), u32::from(*limit)))
                .collect()
        }
        DbConnectionLimitChange::Restore(previous) => {
            if previous.mariadb.keys().ne(mariadb.keys()) {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "MySQL-compatible logins changed during the plan update",
                ));
            }
            response = json!({"restored": true});
            previous.mariadb.clone()
        }
    };
    let mut attempted = Vec::new();
    let result = async {
        for (login, previous) in &mariadb {
            check_deadline(deadline)?;
            let limit = desired.get(login).copied().ok_or_else(invalid_inventory)?;
            if *previous != limit {
                attempted.push((login, *previous));
                set_account_connection_limit(&ops.fs, session, login, limit, limit < *previous)
                    .await?;
            }
        }
        match change {
            DbConnectionLimitChange::Set { limit, .. } => {
                crate::postgresql::apply_connection_limit(ops, user, limit, deadline).await
            }
            DbConnectionLimitChange::Restore(previous) => {
                crate::postgresql::restore_connection_limits(
                    ops,
                    user,
                    &previous.postgresql,
                    deadline,
                )
                .await
            }
        }
    }
    .await;
    if let Err(error) = result {
        // An ALTER USER can commit before its reply is lost. Reapply the
        // exact previous values, including the last attempted login.
        let mut failed = false;
        for (login, previous) in attempted.into_iter().rev() {
            if let Err(error) =
                set_account_connection_limit(&ops.fs, session, login, previous, false).await
            {
                tracing::error!(user, reason = %error.message, "MySQL connection limit rollback failed");
                failed = true;
            }
        }
        if failed {
            return Err(ResponseError::new(
                ErrorCode::Internal,
                "Could not restore the previous MySQL connection limits",
            ));
        }
        return Err(error);
    }
    Ok(response)
}

async fn run_request(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
    request: Request,
    deadline: Instant,
    removal: Option<&remote::ParentRemoval>,
) -> Result<Value, ResponseError> {
    recover_pending(fs, session, user).await?;
    match &request {
        Request::Create(db, ..)
        | Request::Delete(db, _)
        | Request::SetPassword(db, ..)
        | Request::Reconcile(db, _)
        | Request::TempUserCreate(db, ..) => {
            if crate::appinstall::database_update_pending(fs, user, &db.identity())? {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "this database is reserved for quick app recovery",
                ));
            }
            if let Some(pending) = Pending::load_app(fs, user)? {
                let owned = pending.identity();
                if (owned.name == db.name || owned.db_user == db.db_user)
                    && let Some(id) = &pending.app_id
                    && !crate::appinstall::database_publication_committed(fs, user, id)?
                {
                    return Err(ResponseError::new(
                        ErrorCode::Conflict,
                        "this database is reserved for quick app recovery",
                    ));
                }
            }
        }
        Request::List | Request::SetConnectionLimit(_) => (),
    }
    match request {
        Request::Create(db, password, id, grant) => {
            create_database_with_limit(
                fs,
                session,
                &db.identity(),
                &password,
                id.as_deref(),
                deadline,
                grant,
            )
            .await?;
            Ok(json!(db))
        }
        Request::Delete(db, id) => {
            delete_database(
                fs,
                session,
                &db.identity(),
                id.as_deref(),
                deadline,
                removal,
            )
            .await?;
            Ok(json!({"deleted": true}))
        }
        Request::SetPassword(db, password, limit) => {
            set_password_with_limit(
                fs,
                session,
                &db.identity(),
                &password,
                deadline,
                limit,
                removal,
            )
            .await?;
            Ok(json!(db))
        }
        Request::List => {
            check_deadline(deadline)?;
            Ok(json!({"databases": list_databases(fs, session, user).await?}))
        }
        Request::Reconcile(db, id) => {
            check_deadline(deadline)?;
            let created = reconcile(fs, session, &db.identity(), id.as_deref(), deadline).await?;
            Ok(json!({"name": db.name, "db_user": db.db_user, "created": created}))
        }
        Request::TempUserCreate(db, browser, admin) => {
            temporary::create(fs, session, &db.identity(), &browser, admin, deadline).await
        }
        Request::SetConnectionLimit(_) => Err(ResponseError::new(
            ErrorCode::Internal,
            "database connection limit requires an account operation",
        )),
    }
}

pub(crate) async fn verify_backup_database(
    ops: &Operations,
    db: &validate::BackupDatabase,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let identity = DbIdentity {
        name: &db.name,
        db_user: &db.db_user,
    };
    timeout_at(deadline, async {
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return verify_backup_pair(&ops.fs, &mut *session.lock().await, &identity).await;
        }
        let mut session = connect(&ops.fs).await?;
        verify_backup_pair(&ops.fs, &mut session, &identity).await
    })
    .await
    .map_err(|_| timed_out())?
}

async fn verify_backup_pair(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    identity: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    if schema_exists(session, identity).await?
        && login_exists(session, identity).await?
        && is_paired(fs, session, identity).await?
    {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::NotFound,
            "managed database not found",
        ))
    }
}

async fn connect_before_deadline(fs: &FsRoot, deadline: Instant) -> Result<Conn, ResponseError> {
    timeout_at(deadline, connect(fs))
        .await
        .map_err(|_| timed_out())?
}

async fn connect(fs: &FsRoot) -> Result<Conn, ResponseError> {
    let socket = fs.system_path(SOCKET);
    let socket = socket
        .to_str()
        .ok_or_else(|| ResponseError::new(ErrorCode::Internal, "invalid MySQL socket path"))?;
    let provider = Provider::configured();
    let limits = match provider {
        Provider::MariaDb => "SET SESSION lock_wait_timeout = 5, max_statement_time = 30",
        Provider::Percona => {
            "SET SESSION lock_wait_timeout = 5, innodb_lock_wait_timeout = 5, max_execution_time = 30000, information_schema_stats_expiry = 0"
        }
    };
    let opts = OptsBuilder::default()
        .socket(Some(socket))
        .user(Some("root"))
        .init(vec![limits]);
    let mut conn = Conn::new(opts)
        .await
        .map_err(|error| sql_error("connect to the MySQL server", &error))?;
    if provider == Provider::Percona
        && !conn
            .predicate(
                "SELECT @@version_comment LIKE 'Percona Server%' AND @@GLOBAL.partial_revokes = 0",
            )
            .await
            .map_err(|error| sql_error("verify Percona grant semantics", &error))?
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Percona Server requires partial_revokes=OFF",
        ));
    }
    Ok(conn)
}

pub async fn check_mysql(fs: &FsRoot) -> Result<(), ResponseError> {
    let conn = connect_before_deadline(fs, Instant::now() + Duration::from_secs(10)).await?;
    conn.disconnect()
        .await
        .map_err(|error| sql_error("disconnect from the MySQL server", &error))
}

pub(crate) fn new_operation_lock() -> Result<String, ResponseError> {
    let mut random = [0; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "random generation unavailable"))?;
    Ok(data_encoding::HEXLOWER.encode(&random))
}

pub(crate) fn valid_operation_lock(lock: &str) -> bool {
    lock.len() == 32 && data_encoding::HEXLOWER.decode(lock.as_bytes()).is_ok()
}

async fn lock_operation(session: &mut impl SqlSession, lock: &str) -> Result<(), ResponseError> {
    lock_named_operation(session, "db", lock).await
}

async fn lock_named_operation(
    session: &mut impl SqlSession,
    scope: &str,
    lock: &str,
) -> Result<(), ResponseError> {
    if !valid_operation_lock(lock) {
        return Err(ResponseError::new(
            ErrorCode::Internal,
            "invalid database operation lock",
        ));
    }
    // The database holds this random lock until the connection finishes, including
    // any in-flight DDL after the agent exits or loses its connection.
    if session
        .predicate(&format!(
            "SELECT COALESCE(GET_LOCK('lpanel.{scope}.{lock}', 5), 0)",
        ))
        .await
        .map_err(|error| sql_error("lock database operation", &error))?
    {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::Conflict,
            "database operation is still running",
        ))
    }
}

async fn recover_pending(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
) -> Result<(), ResponseError> {
    let Some(mut pending) = Pending::load(fs, user)? else {
        return Pending::sync_directory(fs);
    };
    if pending.phase == Phase::CreateReady {
        account::check_database_access(fs, pending.account(), false)?;
    }
    lock_operation(session, pending.lock()).await?;
    // A failed journal write can leave its rename visible without making it
    // durable. Persist the observed decision before taking action on it.
    Pending::sync_directory(fs)?;
    let db = pending.identity();
    match pending.phase {
        Phase::CreateSchema => drop_schema(session, db.name).await?,
        Phase::CreateLogin | Phase::DeleteLogin => remove_login_and_schema(session, &db).await?,
        Phase::CreateReady => {
            check_effective_grants(fs, session, &db).await?;
            let schema = schema_exists(session, &db).await?;
            let login = login_exists(session, &db).await?;
            if login && is_paired(fs, session, &db).await? {
                if schema {
                    return finish_create(fs, session, &pending).await;
                }
                // A missing schema must never trigger unlock. The durable
                // create journal proves the orphan's origin even when its
                // original receipt write was interrupted.
                pending.store_receipt(fs)?;
                return pending.clear(fs);
            }
            if !schema && !login && !has_grant(session, &grants_for_pair(&db)).await? {
                if journal::matches_receipt(fs, &db, pending.lock())? {
                    journal::clear_receipt(fs, db.name)?;
                }
                return pending.clear(fs);
            }
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "cannot recover database creation without its schema and grant",
            ));
        }
        Phase::DeleteCommitted => finish_delete(fs, session, &db).await?,
        Phase::DeleteSchema => {
            // Older agents could interrupt DROP DATABASE after dropping some
            // of its tables. A surviving schema cannot establish the outcome.
            if schema_exists(session, &db).await? {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "interrupted database deletion may have removed tables; recovery requires administrator review",
                ));
            }
            pending.phase = Phase::DeleteLogin;
            pending.store(fs)?;
            remove_login_and_schema(session, &pending.identity()).await?;
        }
    }
    if matches!(pending.phase, Phase::DeleteLogin | Phase::DeleteCommitted) {
        journal::clear_receipt(fs, pending.identity().name)?;
    }
    pending.clear(fs)
}

async fn reconcile(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    request_id: Option<&str>,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    check_effective_grants(fs, session, db).await?;
    let schema = schema_exists(session, db).await?;
    let login = login_exists(session, db).await?;
    let receipt_matches = match request_id {
        Some(id) => journal::matches_receipt(fs, db, id)?,
        None => false,
    };
    if !schema && !login && !has_grant(session, &grants_for_pair(db)).await? {
        if receipt_matches {
            journal::clear_receipt(fs, db.name)?;
        }
        return Ok(false);
    }
    if let Some(id) = request_id
        && login
        && receipt_matches
        && is_paired(fs, session, db).await?
    {
        if schema {
            return Ok(true);
        }
        return reconcile_orphaned_login(fs, session, db, id, deadline).await;
    }
    Err(ResponseError::new(
        ErrorCode::Conflict,
        "database and login do not match the original provisioning request",
    ))
}

async fn reconcile_orphaned_login(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    request_id: &str,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    let mut pending = Pending::create(db, Some(request_id))?;
    lock_operation(session, pending.lock()).await?;
    check_deadline(deadline)?;
    // Preserve the original provisioning proof and fence in-flight SQL if a
    // connection drops after locking or removing the login.
    pending.phase = Phase::CreateReady;
    pending.store(fs)?;
    lock_login(session, db.db_user).await?;
    drain_sessions(session, db.db_user).await?;
    if schema_exists(session, db).await? {
        // An existing tenant session may have restored the schema before it
        // was drained. Adopt that pair and restore login access.
        finish_create(fs, session, &pending).await?;
        return Ok(true);
    }
    drop_login(session, db.db_user).await?;
    journal::clear_receipt(fs, db.name)?;
    pending.clear(fs)?;
    Ok(false)
}

enum CreateOwner<'a> {
    Database(Option<&'a str>),
    App(&'a str),
}

async fn create_database_with_limit(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    password: &str,
    request_id: Option<&str>,
    deadline: Instant,
    grant: CreateGrant,
) -> Result<(), ResponseError> {
    create_database_with_owner(
        fs,
        session,
        db,
        password,
        CreateOwner::Database(request_id),
        deadline,
        grant,
    )
    .await
}

async fn create_database_with_owner(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    password: &str,
    owner: CreateOwner<'_>,
    deadline: Instant,
    grant: CreateGrant,
) -> Result<(), ResponseError> {
    let CreateGrant { limit, privileges } = grant;
    check_deadline(deadline)?;
    check_effective_grants(fs, session, db).await?;
    let schema = schema_exists(session, db).await?;
    let login = login_exists(session, db).await?;
    if schema || login || has_grant(session, &grants_for_pair(db)).await? {
        // A normal create retry must still own the exact pair and know a working password.
        if let CreateOwner::Database(request_id) = owner
            && schema
            && login
            && match request_id {
                Some(id) => journal::matches_receipt(fs, db, id)?,
                None => true,
            }
            && is_paired(fs, session, db).await?
            && session.authenticates(db, password, deadline).await?
        {
            if let Some(expected) = &privileges {
                let actual = temporary::schema_privileges(session, db).await?;
                if actual.len() != expected.len()
                    || actual.iter().any(|(name, grantable)| {
                        grantable != "NO" || !expected.contains(&name.as_str())
                    })
                {
                    return Err(ResponseError::new(
                        ErrorCode::Conflict,
                        "existing database login privileges differ from the requested grant",
                    ));
                }
            }
            set_account_connection_limit(fs, session, db.db_user, limit.into(), false).await?;
            return Ok(());
        }
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database, login or grant already exists",
        ));
    }

    let mut pending = match owner {
        CreateOwner::Database(id) => Pending::create(db, id)?,
        CreateOwner::App(id) => Pending::create_for_app(db, id)?,
    };
    lock_operation(session, pending.lock()).await?;
    journal::clear_receipt(fs, db.name)?;
    pending.store(fs)?;
    if let Err(error) = check_deadline(deadline) {
        pending.clear(fs)?;
        return Err(error);
    }
    if let Err(error) = session
        .execute(&format!("CREATE DATABASE `{}`", db.name))
        .await
    {
        // 1007 specifically means CREATE did not claim the existing schema.
        if server_code(&error) == Some(1007) {
            pending.clear(fs)?;
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "database already exists",
            ));
        }
        let cause = sql_error("create database", &error);
        return finish_failed_create(
            fs,
            session,
            &pending,
            cause,
            matches!(error, Error::Server(_)),
        )
        .await;
    }

    if let Err(cause) = check_deadline(deadline) {
        return finish_failed_create(fs, session, &pending, cause, true).await;
    }
    pending.phase = Phase::CreateLogin;
    pending.store(fs)?;
    let user = local_user(db.db_user);
    let password = Zeroizing::new(SqlValue::from(password).as_sql(true));
    let create_login = Zeroizing::new(format!(
        "CREATE USER {user} IDENTIFIED BY {} WITH MAX_USER_CONNECTIONS {limit} ACCOUNT LOCK",
        password.as_str()
    ));
    if let Err(error) = session.execute(&create_login).await {
        let cause = sql_error("create database user", &error);
        // A single-user CREATE reporting a duplicate has not claimed the login.
        if server_code(&error) == Some(1396) {
            pending.phase = Phase::CreateSchema;
            pending.store(fs)?;
        }
        return finish_failed_create(
            fs,
            session,
            &pending,
            cause,
            matches!(error, Error::Server(_)),
        )
        .await;
    }

    let result = async {
        check_deadline(deadline).map_err(|error| (error, true))?;
        // Database-level grants interpret unescaped underscores as wildcards.
        let grant_name = exact_grant_name(db);
        let privileges = privileges
            .as_ref()
            .map_or_else(|| "ALL PRIVILEGES".to_owned(), |list| list.join(", "));
        session
            .execute(&format!("GRANT {privileges} ON `{grant_name}`.* TO {user}"))
            .await
            .map_err(|error| {
                (
                    sql_error("grant database privileges", &error),
                    matches!(error, Error::Server(_)),
                )
            })?;
        check_deadline(deadline).map_err(|error| (error, true))
    }
    .await;
    if let Err((cause, can_cleanup)) = result {
        return finish_failed_create(fs, session, &pending, cause, can_cleanup).await;
    }
    // A normal create commits before enabling access. A recipe retains this
    // ownership record until the install commits or compensates the create.
    pending.phase = Phase::CreateReady;
    pending.store(fs)?;
    if pending.app_id.is_some() {
        unlock_login(session, db).await
    } else {
        finish_create(fs, session, &pending).await
    }
}

async fn finish_create(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    pending: &Pending,
) -> Result<(), ResponseError> {
    pending.store_receipt(fs)?;
    unlock_login(session, &pending.identity()).await?;
    pending.clear(fs)
}

async fn unlock_login(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    session
        .execute(&format!(
            "ALTER USER {} ACCOUNT UNLOCK",
            local_user(db.db_user)
        ))
        .await
        .map_err(|error| sql_error("unlock database user", &error))
}

async fn finish_failed_create(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    pending: &Pending,
    cause: ResponseError,
    can_cleanup: bool,
) -> Result<(), ResponseError> {
    if can_cleanup {
        let db = pending.identity();
        let cleanup = if pending.phase == Phase::CreateLogin {
            remove_login_and_schema(session, &db).await
        } else {
            drop_schema(session, db.name).await
        };
        if cleanup.is_ok() {
            pending.clear(fs)?;
            return Err(cause);
        }
    }
    Err(ResponseError::new(
        cause.code,
        format!("{}; database creation recovery is pending", cause.message),
    ))
}

async fn delete_database(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    request_id: Option<&str>,
    deadline: Instant,
    removal: Option<&remote::ParentRemoval>,
) -> Result<(), ResponseError> {
    check_deadline(deadline)?;
    let receipt_matches = if let Some(id) = request_id {
        check_effective_grants(fs, session, db).await?;
        journal::matches_receipt(fs, db, id)?
    } else {
        true
    };
    let schema = schema_exists(session, db).await?;
    let login = login_exists(session, db).await?;
    if !schema && !login && !has_grant(session, &grants_for_pair(db)).await? {
        return if receipt_matches {
            journal::clear_receipt(fs, db.name)
        } else {
            Ok(())
        };
    }
    if !receipt_matches {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database and login do not match the original provisioning request",
        ));
    }
    if !login || !is_paired(fs, session, db).await? {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database and login are not an exclusive pair",
        ));
    }

    remote::stage_parent_sql(fs, session, removal).await?;
    let pending = Pending::new(db, Phase::DeleteCommitted)?;
    lock_operation(session, pending.lock()).await?;
    check_deadline(deadline)?;
    // The drop can remove some tables before failing. Commit to finishing the
    // delete before restricting access or attempting any destructive SQL.
    pending.store(fs)?;
    finish_delete(fs, session, db).await?;
    journal::clear_receipt(fs, db.name)?;
    pending.clear(fs)
}

async fn finish_delete(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    lock_login(session, db.db_user).await?;
    drain_sessions(session, db.db_user).await?;
    temporary::revoke_for_schema(fs, session, db.name).await?;
    drop_schema(session, db.name).await?;
    let (user, _) = db.name.split_once('_').ok_or_else(invalid_inventory)?;
    remote::drop_unused_definers(fs, session, user, Some(db.name)).await?;
    drop_login(session, db.db_user).await
}

async fn set_password_with_limit(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    password: &str,
    deadline: Instant,
    limit: Option<u16>,
    removal: Option<&remote::ParentRemoval>,
) -> Result<(), ResponseError> {
    check_deadline(deadline)?;
    if !schema_exists(session, db).await? || !login_exists(session, db).await? {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            "database or local login not found",
        ));
    }
    if !is_paired(fs, session, db).await? {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database and login are not an exclusive pair",
        ));
    }
    check_deadline(deadline)?;
    remote::stage_parent_sql(fs, session, removal).await?;
    if let Some(limit) = limit {
        set_connection_limit(session, db.db_user, limit.into()).await?;
        check_deadline(deadline)?;
    }
    let password = Zeroizing::new(SqlValue::from(password).as_sql(true));
    let user = local_user(db.db_user);
    let sql = Zeroizing::new(match session.provider() {
        Provider::MariaDb => format!("SET PASSWORD FOR {user} = PASSWORD({})", password.as_str()),
        Provider::Percona => format!("ALTER USER {user} IDENTIFIED BY {}", password.as_str()),
    });
    session
        .execute(&sql)
        .await
        .map_err(|error| sql_error("change database password", &error))
}

async fn set_connection_limit(
    session: &mut impl SqlSession,
    login: &str,
    limit: u32,
) -> Result<(), ResponseError> {
    session
        .execute(&format!(
            "ALTER USER {} WITH MAX_USER_CONNECTIONS {limit}",
            local_user(login)
        ))
        .await
        .map_err(|error| sql_error("set database user connection limit", &error))
}

async fn set_account_connection_limit(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    login: &str,
    limit: u32,
    verify: bool,
) -> Result<(), ResponseError> {
    let (limit, partitioned) = if session.provider() == Provider::MariaDb {
        remote::plan_share(fs, login, limit)?
    } else {
        (limit, false)
    };
    set_connection_limit(session, login, limit).await?;
    if partitioned && verify {
        remote::verify_partition_capacity(session, login, limit).await?;
    }
    Ok(())
}

async fn connection_limits(
    session: &mut impl SqlSession,
    user: &str,
    deadline: Instant,
) -> Result<BTreeMap<String, u32>, ResponseError> {
    check_deadline(deadline)?;
    let provider = session.provider();
    let managed = managed_name(provider, "User", user);
    let logins = provider.logins();
    let limit = match provider {
        Provider::MariaDb => "COALESCE(JSON_VALUE(Priv, '$.max_user_connections'), 0)",
        Provider::Percona => "max_user_connections",
    };
    let rows = session
        .names(&format!(
            "SELECT CAST({limit} AS CHAR), User
             FROM {logins} WHERE Host = 'localhost' AND {managed} ORDER BY User"
        ))
        .await
        .map_err(|error| sql_error("inspect account database logins", &error))?;
    rows.into_iter()
        .map(|(limit, login)| {
            validate::db_identifier(user, &login).map_err(|_| invalid_inventory())?;
            let limit = limit.parse().map_err(|_| invalid_inventory())?;
            Ok((login, limit))
        })
        .collect()
}

fn namespace(column: &str, user: &str) -> String {
    // The underscore is a literal separator, and hosting usernames cannot contain it.
    format!(
        "LEFT(BINARY {column}, {}) = BINARY '{user}_'",
        user.len() + 1
    )
}

fn permanent_login_namespace(provider: Provider, user: &str) -> String {
    if provider == Provider::Percona {
        return namespace("User", user);
    }
    // A temporary login starts with pma_ regardless of the account that owns its schema.
    format!(
        "({} AND NOT ({}))",
        namespace("User", user),
        temporary::local_login_filter("")
    )
}

fn namespace_grants_filter(provider: Provider, user: &str) -> String {
    format!(
        "{} OR {} OR LEFT(BINARY Db, {}) = CONCAT('{user}', X'5c5f')",
        namespace("Db", user),
        permanent_login_namespace(provider, user),
        user.len() + 2,
    )
}

pub(crate) async fn check_namespace_available(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    validate::account_name(user)?;
    timeout_at(deadline, async {
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return check_namespace_with_session(&mut *session.lock().await, user).await;
        }
        check_namespace_with_session(&mut connect(&ops.fs).await?, user).await
    })
    .await
    .map_err(|_| timed_out())??;

    if Pending::load(&ops.fs, user)?.is_some() || Pending::load_app(&ops.fs, user)?.is_some() {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "username has pending database recovery",
        ));
    }
    Ok(())
}

async fn check_namespace_with_session(
    session: &mut impl SqlSession,
    user: &str,
) -> Result<(), ResponseError> {
    let provider = session.provider();
    let logins = provider.logins();
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM information_schema.SCHEMATA WHERE {})
         OR EXISTS(SELECT 1 FROM {logins} WHERE {})
         OR EXISTS(SELECT 1 FROM mysql.db WHERE {})",
        namespace("SCHEMA_NAME", user),
        permanent_login_namespace(provider, user),
        namespace_grants_filter(provider, user),
    );
    if session
        .predicate(&sql)
        .await
        .map_err(|error| sql_error("verify database namespace availability", &error))?
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "username has unresolved databases, logins or grants",
        ));
    }
    Ok(())
}

async fn list_databases(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
) -> Result<Vec<Names>, ResponseError> {
    let provider = session.provider();
    let logins = provider.logins();
    let remote = if provider == Provider::MariaDb {
        remote::inventory_filter(fs, user)?
    } else {
        String::new()
    };
    let sql = format!(
        "SELECT s.SCHEMA_NAME, g.User
         FROM information_schema.SCHEMATA AS s
         JOIN mysql.db AS g ON BINARY g.Db = BINARY REPLACE(s.SCHEMA_NAME, '_', X'5c5f')
         JOIN {logins} AS p ON BINARY p.User = BINARY g.User AND p.Host = g.Host
         WHERE g.Host = 'localhost' AND {} AND {}
         AND NOT EXISTS (
             SELECT 1 FROM mysql.db AS other
             WHERE (BINARY other.User = BINARY g.User AND other.Host = g.Host
                    AND BINARY other.Db <> BINARY g.Db)
                OR (BINARY other.Db = BINARY g.Db
                    AND (BINARY other.User <> BINARY g.User OR other.Host <> g.Host)
                    AND NOT ({}){remote})
         )
         ORDER BY BINARY s.SCHEMA_NAME, BINARY g.User",
        namespace("s.SCHEMA_NAME", user),
        namespace("g.User", user),
        temporary::schema_login_filter(
            provider,
            "other.",
            "LEFT(SHA2(BINARY s.SCHEMA_NAME, 256), 32)"
        ),
    );
    let rows = session
        .names(&sql)
        .await
        .map_err(|error| sql_error("list databases", &error))?;
    Ok(rows
        .into_iter()
        .filter(|(name, db_user)| {
            validate::db_identifier(user, name).is_ok()
                && validate::db_identifier(user, db_user).is_ok()
        })
        .map(|(name, db_user)| Names { name, db_user })
        .collect())
}

pub(crate) async fn revoke_account_logins(
    ops: &Operations,
    user: &str,
    lock: &str,
    after: Option<String>,
    deadline: Instant,
    record_revoked: impl FnMut(String) -> Result<(), ResponseError>,
) -> Result<(), ResponseError> {
    validate::account_name(user)?;
    timeout_at(deadline, async {
        let _service = ops.database_service.read().await;
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return revoke_with_session(
                &ops.fs,
                &mut *session.lock().await,
                user,
                lock,
                after,
                record_revoked,
            )
            .await;
        }
        let mut session = connect(&ops.fs).await?;
        revoke_with_session(&ops.fs, &mut session, user, lock, after, record_revoked).await
    })
    .await
    .map_err(|_| timed_out())?
}

async fn revoke_with_session(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
    lock: &str,
    mut after: Option<String>,
    mut record_revoked: impl FnMut(String) -> Result<(), ResponseError>,
) -> Result<(), ResponseError> {
    lock_operation(session, lock).await?;
    // Only CreateReady could have an unlock still running after agent exit.
    // Fence that statement without waiting for any old schema drop.
    for pending in [Pending::load(fs, user)?, Pending::load_app(fs, user)?]
        .into_iter()
        .flatten()
        .filter(|p| p.phase == Phase::CreateReady)
    {
        lock_operation(session, pending.lock()).await?;
    }
    let provider = session.provider();
    let managed = managed_name(provider, "User", user);
    let logins = provider.logins();
    let prefix = format!("{user}_");
    loop {
        if let Some(name) = &after {
            validate::db_identifier(user, name).map_err(|_| invalid_inventory())?;
        }
        let cursor = after.as_deref().unwrap_or(&prefix);
        // Both grant tables have a binary User collation and a primary key on
        // (Host, User). The backtick is immediately after '_' in that order.
        let rows = session
            .names(&format!(
                "SELECT 'login', User FROM {logins}
                 WHERE Host = 'localhost' AND User > '{cursor}' AND User < '{user}`' AND {managed}
                 ORDER BY User LIMIT {CLEANUP_BATCH}",
            ))
            .await
            .map_err(|error| sql_error("inspect account database logins", &error))?;
        if rows.is_empty() {
            return temporary::revoke_for_account(fs, session, user).await;
        }
        for (_, name) in rows {
            validate::db_identifier(user, &name).map_err(|_| invalid_inventory())?;
            lock_login(session, &name).await?;
            kill_sessions(session, &name).await?;
            record_revoked(name.clone())?;
            after = Some(name);
        }
    }
}

pub(crate) async fn cleanup_account(
    ops: &Operations,
    user: &str,
    lock: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    validate::account_name(user)?;
    let _service = timeout_at(deadline, ops.database_service.read())
        .await
        .map_err(|_| timed_out())?;
    #[cfg(test)]
    if let Some(session) = &ops.database_session {
        return cleanup_with_session(&ops.fs, &mut *session.lock().await, user, lock, deadline)
            .await;
    }
    let mut session = connect_before_deadline(&ops.fs, deadline).await?;
    cleanup_with_session(&ops.fs, &mut session, user, lock, deadline).await
}

async fn cleanup_with_session(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
    lock: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    check_deadline(deadline)?;
    lock_operation(session, lock).await?;
    // Also cover deletion records already marked revoked by an earlier agent.
    temporary::revoke_for_account(fs, session, user).await?;
    check_deadline(deadline)?;
    for pending in [Pending::load(fs, user)?, Pending::load_app(fs, user)?]
        .into_iter()
        .flatten()
    {
        // The deletion owns the entire namespace. Once the old connection has
        // finished, discard its decision and remove the remaining objects.
        lock_operation(session, pending.lock()).await?;
        check_deadline(deadline)?;
        pending.clear(fs)?;
    }
    Pending::sync_directory(fs)?;

    let provider = session.provider();
    let logins = provider.logins();
    let sql = format!(
        "SELECT 'login' AS kind, User AS name FROM {logins} WHERE Host = 'localhost' AND {}
         UNION ALL
         SELECT 'schema', SCHEMA_NAME FROM information_schema.SCHEMATA WHERE {}
         ORDER BY kind, name LIMIT {CLEANUP_BATCH}",
        managed_name(provider, "User", user),
        managed_name(provider, "SCHEMA_NAME", user),
    );
    loop {
        check_deadline(deadline)?;
        let rows = session
            .names(&sql)
            .await
            .map_err(|error| sql_error("inspect account databases and users", &error))?;
        if rows.is_empty() {
            check_deadline(deadline)?;
            remote::drop_unused_definers(fs, session, user, None).await?;
            if has_grant(session, &namespace_grants_filter(provider, user)).await? {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "account database namespace still has grants that require administrator review",
                ));
            }
            return journal::clear_account_receipts(fs, user, deadline);
        }
        // Revocation already locked and killed the logins. Wait for the killed
        // sessions to exit before dropping schemas they could still modify.
        for (kind, name) in rows {
            check_deadline(deadline)?;
            validate::db_identifier(user, &name).map_err(|_| invalid_inventory())?;
            match kind.as_str() {
                "login" => {
                    wait_for_sessions(session, &name).await?;
                    drop_login(session, &name).await?;
                }
                "schema" => {
                    temporary::revoke_for_schema(fs, session, &name).await?;
                    journal::clear_receipt(fs, &name)?;
                    drop_schema(session, &name).await?;
                }
                _ => return Err(invalid_inventory()),
            }
        }
    }
}

fn verified_table_size(sizes: &[u64], warnings: u16) -> Option<u64> {
    // Incomplete information_schema metadata can be returned with a warning.
    sizes.first().copied().filter(|_| warnings == 0)
}

fn managed_name(provider: Provider, column: &str, user: &str) -> String {
    let suffix_start = user.len() + 2;
    let max_length = user.len() + 17;
    format!(
        "{} AND OCTET_LENGTH({column}) BETWEEN {suffix_start} AND {max_length}
         AND {}",
        namespace(column, user),
        provider.regexp(
            &format!("SUBSTRING(BINARY {column}, {suffix_start})"),
            "[^a-z0-9]",
            true
        ),
    )
}

fn invalid_inventory() -> ResponseError {
    ResponseError::new(ErrorCode::Internal, "invalid database cleanup inventory")
}

async fn lock_login(session: &mut impl SqlSession, user: &str) -> Result<(), ResponseError> {
    session
        .execute(&format!(
            "ALTER USER IF EXISTS {} ACCOUNT LOCK",
            local_user(user)
        ))
        .await
        .map_err(|error| sql_error("lock database user", &error))
}

async fn schema_exists(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<bool, ResponseError> {
    session.predicate(&format!(
        "SELECT EXISTS(SELECT 1 FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = '{}')", db.name,
    )).await.map_err(|error| sql_error("inspect database", &error))
}

async fn login_exists(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<bool, ResponseError> {
    let logins = session.provider().logins();
    session
        .predicate(&format!(
            "SELECT EXISTS(SELECT 1 FROM {logins} WHERE {})",
            local_grantee(db),
        ))
        .await
        .map_err(|error| sql_error("inspect database user", &error))
}

async fn has_grant(session: &mut impl SqlSession, condition: &str) -> Result<bool, ResponseError> {
    session
        .predicate(&format!(
            "SELECT EXISTS(SELECT 1 FROM mysql.db WHERE {condition})"
        ))
        .await
        .map_err(|error| sql_error("inspect database grants", &error))
}

async fn check_effective_grants(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    // Database grant names are patterns, including when quoted in GRANT.
    // Match them bytewise with an explicit backslash escape, following the
    // server's database name case folding when it is enabled.
    let remote = remote::grant_filter(fs, db)?;
    let condition = format!(
        "BINARY '{}' LIKE BINARY IF(@@lower_case_table_names = 0, Db, LOWER(Db)) ESCAPE X'5c'
         AND NOT ({}) AND NOT ({}){remote}",
        db.name,
        local_grantee(db),
        temporary::schema_grant_filter(session.provider(), db),
    );
    if has_grant(session, &condition).await? {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "an existing database grant for another principal matches this schema",
        ));
    }
    Ok(())
}

fn local_grantee(db: &DbIdentity<'_>) -> String {
    format!("BINARY User = '{}' AND Host = 'localhost'", db.db_user)
}

fn exact_grant_name(db: &DbIdentity<'_>) -> String {
    db.name.replace('_', "\\_")
}

fn grant_for_schema(db: &DbIdentity<'_>) -> String {
    // A hex literal compares the exact bytes stored in mysql.db regardless of SQL mode.
    format!(
        "BINARY Db = X'{}'",
        data_encoding::HEXLOWER.encode(exact_grant_name(db).as_bytes())
    )
}

fn grants_for_pair(db: &DbIdentity<'_>) -> String {
    format!("(({}) OR {})", local_grantee(db), grant_for_schema(db))
}

async fn is_paired(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<bool, ResponseError> {
    let matching = format!("({} AND {})", local_grantee(db), grant_for_schema(db));
    let related = grants_for_pair(db);
    let remote = remote::grant_filter(fs, db)?;
    Ok(has_grant(session, &matching).await?
        && !has_grant(
            session,
            &format!(
                "{related} AND NOT {matching} AND NOT ({}){remote}",
                temporary::schema_grant_filter(session.provider(), db),
            ),
        )
        .await?)
}

fn local_user(user: &str) -> String {
    format!("`{user}`@'localhost'")
}

async fn drop_schema(session: &mut impl SqlSession, name: &str) -> Result<(), ResponseError> {
    session
        .execute(&format!("DROP DATABASE IF EXISTS `{name}`"))
        .await
        .map_err(|error| sql_error("delete database", &error))
}

async fn drop_login(session: &mut impl SqlSession, user: &str) -> Result<(), ResponseError> {
    session
        .execute(&format!("DROP USER IF EXISTS {}", local_user(user)))
        .await
        .map_err(|error| sql_error("delete database user", &error))
}

async fn remove_login_and_schema(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    drop_login(session, db.db_user).await?;
    drain_sessions(session, db.db_user).await?;
    drop_schema(session, db.name).await
}

async fn drain_sessions(session: &mut impl SqlSession, user: &str) -> Result<(), ResponseError> {
    kill_sessions(session, user).await?;
    wait_for_sessions(session, user).await
}

async fn kill_sessions(session: &mut impl SqlSession, user: &str) -> Result<(), ResponseError> {
    if session.provider() == Provider::Percona {
        let condition = local_session_filter(Provider::Percona, user);
        let ids = session
            .names(&format!(
                "SELECT CAST(ID AS CHAR), '' FROM information_schema.PROCESSLIST WHERE {condition}"
            ))
            .await
            .map_err(|error| sql_error("inspect database user sessions", &error))?;
        for (id, _) in ids {
            let id: u64 = id.parse().map_err(|_| invalid_inventory())?;
            if let Err(error) = session.execute(&format!("KILL CONNECTION {id}")).await
                && server_code(&error) != Some(1094)
            {
                return Err(sql_error("disconnect database user", &error));
            }
        }
        return Ok(());
    }
    session
        .execute(&format!("KILL USER {}", local_user(user)))
        .await
        .map_err(|error| sql_error("disconnect database user", &error))
}

async fn has_sessions(session: &mut impl SqlSession, user: &str) -> Result<bool, ResponseError> {
    // Ignore new authentication attempts that the account lock will reject.
    let condition = local_session_filter(session.provider(), user);
    session
        .predicate(&format!(
            "SELECT EXISTS(SELECT 1 FROM information_schema.PROCESSLIST WHERE {condition})",
        ))
        .await
        .map_err(|error| sql_error("inspect database user sessions", &error))
}

fn local_session_filter(provider: Provider, user: &str) -> String {
    let loopback = match provider {
        Provider::MariaDb => "",
        Provider::Percona => " OR HOST LIKE '127.0.0.1:%' OR HOST LIKE '::1:%'",
    };
    format!(
        "BINARY USER = '{user}' AND (HOST = 'localhost' OR HOST LIKE 'localhost:%'{loopback}) AND COMMAND <> 'Connect'"
    )
}

async fn wait_for_sessions(session: &mut impl SqlSession, user: &str) -> Result<(), ResponseError> {
    timeout(DISCONNECT_TIMEOUT, async {
        while has_sessions(session, user).await? {
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, ResponseError>(())
    })
    .await
    .map_err(|_| {
        ResponseError::new(
            ErrorCode::CommandFailed,
            "database user sessions did not disconnect",
        )
    })?
}

fn check_deadline(deadline: Instant) -> Result<(), ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    Ok(())
}

fn server_code(error: &Error) -> Option<u16> {
    match error {
        Error::Server(error) => Some(error.code),
        _ => None,
    }
}

fn sql_error(operation: &str, error: &Error) -> ResponseError {
    // Server errors can echo the password-bearing statement.
    tracing::warn!(operation, code = ?server_code(error), "MySQL operation failed");
    ResponseError::new(ErrorCode::CommandFailed, format!("could not {operation}"))
}

pub(crate) enum AppDatabaseAction<'a> {
    Create { password: &'a str, limit: u16 },
    Finish { committed: bool, legacy: bool },
}

// The caller holds the account database lock and the database service read
// lock. The SQL advisory lock fences in-flight DDL across reconnects.
pub(crate) async fn app_database(
    ops: &Operations,
    db: &DbIdentity<'_>,
    install_id: &str,
    action: AppDatabaseAction<'_>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    timeout_at(deadline, async {
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return app_database_with_session(
                &ops.fs,
                &mut *session.lock().await,
                db,
                install_id,
                action,
                deadline,
            )
            .await;
        }
        let mut session = connect(&ops.fs).await?;
        app_database_with_session(&ops.fs, &mut session, db, install_id, action, deadline).await
    })
    .await
    .map_err(|_| timed_out())?
}

async fn app_database_with_session(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    install_id: &str,
    action: AppDatabaseAction<'_>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let account = db.name.split_once('_').map_or("", |(account, _)| account);
    let (committed, legacy) = match action {
        AppDatabaseAction::Create { password, limit } => {
            recover_pending(fs, session, account).await?;
            if Pending::load_app(fs, account)?.is_some() {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "quick app database recovery is pending",
                ));
            }
            return create_database_with_owner(
                fs,
                session,
                db,
                password,
                CreateOwner::App(install_id),
                deadline,
                CreateGrant {
                    limit,
                    privileges: None,
                },
            )
            .await;
        }
        AppDatabaseAction::Finish { committed, legacy } => (committed, legacy),
    };
    let pending = Pending::load_app(fs, account)?;
    Pending::sync_directory(fs)?;
    let Some(pending) = pending else {
        if legacy
            && !committed
            && (schema_exists(session, db).await?
                || login_exists(session, db).await?
                || has_grant(session, &grants_for_pair(db)).await?)
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "legacy quick app database ownership is uncertain",
            ));
        }
        return Ok(());
    };
    if pending.app_id.as_deref() != Some(install_id) || pending.identity().name != db.name {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "quick app database ownership does not match",
        ));
    }
    lock_operation(session, pending.lock()).await?;
    check_deadline(deadline)?;
    match (committed, pending.phase) {
        (true, Phase::CreateReady) => (),
        (false, Phase::CreateSchema) => drop_schema(session, db.name).await?,
        (false, Phase::CreateLogin) => remove_login_and_schema(session, db).await?,
        (false, Phase::CreateReady) => finish_delete(fs, session, db).await?,
        _ => {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "unexpected quick app database phase",
            ));
        }
    }
    pending.clear(fs)
}

// The site copy holds the account and database-service locks. A regular
// provisioning receipt lets the copy own several independently created pairs.
pub(crate) async fn site_copy_database(
    ops: &Operations,
    user: &str,
    name: &str,
    request_id: &str,
    create: Option<(&str, u16)>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    timeout_at(deadline, async {
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return site_copy_database_with_session(
                &ops.fs,
                &mut *session.lock().await,
                user,
                name,
                request_id,
                create,
                deadline,
            )
            .await;
        }
        let mut session = connect(&ops.fs).await?;
        site_copy_database_with_session(
            &ops.fs,
            &mut session,
            user,
            name,
            request_id,
            create,
            deadline,
        )
        .await
    })
    .await
    .map_err(|_| timed_out())?
}

async fn site_copy_database_with_session(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
    name: &str,
    request_id: &str,
    create: Option<(&str, u16)>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    recover_pending(fs, session, user).await?;
    let identity = DbIdentity {
        name,
        db_user: name,
    };
    if let Some((password, limit)) = create {
        create_database_with_limit(
            fs,
            session,
            &identity,
            password,
            Some(request_id),
            deadline,
            CreateGrant {
                limit,
                privileges: None,
            },
        )
        .await?;
    } else if journal::matches_receipt(fs, &identity, request_id)? {
        delete_database(fs, session, &identity, Some(request_id), deadline, None).await?;
    }
    Ok(())
}
