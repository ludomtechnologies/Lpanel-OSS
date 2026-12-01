use std::{future::Future, time::Duration};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, DbIdentity},
};
use mysql_async::{Conn, Error, OptsBuilder, Value as SqlValue, prelude::Queryable};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use zeroize::Zeroizing;

use crate::{
    fs_root::FsRoot,
    operations::{Operations, timed_out},
};
use journal::{Pending, Phase};

mod journal;
#[cfg(test)]
mod tests;

const SOCKET: &str = "/run/mysqld/mysqld.sock";
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);

trait SqlSession {
    fn execute(&mut self, sql: &str) -> impl Future<Output = Result<(), Error>> + Send;
    fn predicate(&mut self, sql: &str) -> impl Future<Output = Result<bool, Error>> + Send;
    fn authenticates(
        &self,
        db: &DbIdentity<'_>,
        password: &str,
        deadline: Instant,
    ) -> impl Future<Output = Result<bool, ResponseError>> + Send;
}

impl SqlSession for Conn {
    async fn execute(&mut self, sql: &str) -> Result<(), Error> {
        self.query_drop(sql).await
    }

    async fn predicate(&mut self, sql: &str) -> Result<bool, Error> {
        Ok(self.query_first::<u8, _>(sql).await? == Some(1))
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
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let passwd = ops.fs.system_path("/etc/passwd");
    let (db, password) = match action {
        Action::Create => {
            let (db, password) = validate::db_create_params(params, &passwd)?;
            (db, Some(Zeroizing::new(password.to_owned())))
        }
        Action::Delete => (validate::db_delete_params(params, &passwd)?, None),
    };
    let (lock, mut session) = timeout_at(deadline, async {
        let lock = ops.database_lock.clone().lock_owned().await;
        Ok::<_, ResponseError>((lock, connect(&ops.fs).await?))
    })
    .await
    .map_err(|_| timed_out())??;
    let (name, db_user) = (db.name.to_owned(), db.db_user.to_owned());
    let fs = ops.fs.clone();
    // Keep the session and the local lock while resolving a timed-out request.
    let worker = tokio::spawn(async move {
        let _lock = lock;
        let db = DbIdentity {
            name: &name,
            db_user: &db_user,
        };
        recover(&fs, &mut session).await?;
        match password {
            Some(password) => {
                create_database(&fs, &mut session, &db, &password, deadline).await?;
                Ok(json!({"name": name, "db_user": db_user}))
            }
            None => {
                delete_database(&fs, &mut session, &db, deadline).await?;
                Ok(json!({"deleted": true}))
            }
        }
    });
    timeout_at(deadline, worker)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "database operation interrupted"))?
}

async fn connect(fs: &FsRoot) -> Result<Conn, ResponseError> {
    let socket = fs.system_path(SOCKET);
    let socket = socket
        .to_str()
        .ok_or_else(|| ResponseError::new(ErrorCode::Internal, "invalid MariaDB socket path"))?;
    let opts = OptsBuilder::default()
        .socket(Some(socket))
        .user(Some("root"))
        .init(vec![
            "SET SESSION lock_wait_timeout = 5, max_statement_time = 30",
        ]);
    Conn::new(opts)
        .await
        .map_err(|error| sql_error("connect to MariaDB", &error))
}

async fn lock_operation(
    session: &mut impl SqlSession,
    pending: &Pending,
) -> Result<(), ResponseError> {
    // MariaDB holds this random lock until the connection finishes, including
    // any in-flight DDL after the agent exits or loses its connection.
    if session
        .predicate(&format!(
            "SELECT COALESCE(GET_LOCK('{}', 5), 0)",
            pending.lock_name()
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

async fn recover(fs: &FsRoot, session: &mut impl SqlSession) -> Result<(), ResponseError> {
    let Some(pending) = Pending::load(fs)? else {
        return Pending::sync_directory(fs);
    };
    lock_operation(session, &pending).await?;
    // A failed journal write can leave its rename visible without making it
    // durable. Persist the observed decision before taking action on it.
    Pending::sync_directory(fs)?;
    let db = pending.identity();
    match pending.phase {
        Phase::CreateSchema => drop_schema(session, &db).await?,
        Phase::CreateLogin | Phase::DeleteLogin => remove_login_and_schema(session, &db).await?,
        Phase::CreateReady => {
            if !schema_exists(session, &db).await? || !is_paired(session, &db).await? {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "cannot recover database creation without its schema and grant",
                ));
            }
            unlock_login(session, &db).await?;
        }
        Phase::DeleteCommitted => finish_delete(session, &db).await?,
        Phase::DeleteSchema => {
            // Older agents could interrupt DROP DATABASE after dropping some
            // of its tables. A surviving schema cannot establish the outcome.
            if schema_exists(session, &db).await? {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "interrupted database deletion may have removed tables; recovery requires administrator review",
                ));
            }
            let mut pending = pending;
            pending.phase = Phase::DeleteLogin;
            pending.store(fs)?;
            remove_login_and_schema(session, &pending.identity()).await?;
        }
    }
    Pending::clear(fs)
}

async fn create_database(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    password: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    check_deadline(deadline)?;
    let schema = schema_exists(session, db).await?;
    let login = login_exists(session, db).await?;
    if schema || login || has_grant(session, &grants_for_pair(db)).await? {
        // A response can be lost after a completed create. Only the exact
        // existing pair and working credentials can acknowledge such a retry.
        if schema
            && login
            && is_paired(session, db).await?
            && session.authenticates(db, password, deadline).await?
        {
            return Ok(());
        }
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database, login or grant already exists",
        ));
    }

    let mut pending = Pending::new(db, Phase::CreateSchema)?;
    lock_operation(session, &pending).await?;
    pending.store(fs)?;
    if let Err(error) = check_deadline(deadline) {
        Pending::clear(fs)?;
        return Err(error);
    }
    if let Err(error) = session
        .execute(&format!("CREATE DATABASE `{}`", db.name))
        .await
    {
        // 1007 specifically means CREATE did not claim the existing schema.
        if server_code(&error) == Some(1007) {
            Pending::clear(fs)?;
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "database already exists",
            ));
        }
        let cause = sql_error("create database", &error);
        return finish_failed_create(
            fs,
            session,
            db,
            pending.phase,
            cause,
            matches!(error, Error::Server(_)),
        )
        .await;
    }

    if let Err(cause) = check_deadline(deadline) {
        return finish_failed_create(fs, session, db, pending.phase, cause, true).await;
    }
    pending.phase = Phase::CreateLogin;
    pending.store(fs)?;
    let user = local_user(db);
    let password = Zeroizing::new(SqlValue::from(password).as_sql(true));
    let create_login = Zeroizing::new(format!(
        "CREATE USER {user} IDENTIFIED BY {} ACCOUNT LOCK",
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
            db,
            pending.phase,
            cause,
            matches!(error, Error::Server(_)),
        )
        .await;
    }

    let result = async {
        check_deadline(deadline).map_err(|error| (error, true))?;
        // MariaDB treats underscores in database-level grants as wildcards.
        let grant_name = exact_grant_name(db);
        session
            .execute(&format!(
                "GRANT ALL PRIVILEGES ON `{grant_name}`.* TO {user}"
            ))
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
        return finish_failed_create(fs, session, db, pending.phase, cause, can_cleanup).await;
    }
    // Commit before enabling access. Recovery completes the unlock once this
    // phase is durable, so a client that connected can never lose its data to
    // create rollback.
    pending.phase = Phase::CreateReady;
    pending.store(fs)?;
    unlock_login(session, db).await?;
    Pending::clear(fs)
}

async fn unlock_login(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    session
        .execute(&format!("ALTER USER {} ACCOUNT UNLOCK", local_user(db)))
        .await
        .map_err(|error| sql_error("unlock database user", &error))
}

async fn finish_failed_create(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    phase: Phase,
    cause: ResponseError,
    can_cleanup: bool,
) -> Result<(), ResponseError> {
    if can_cleanup {
        let cleanup = if phase == Phase::CreateLogin {
            remove_login_and_schema(session, db).await
        } else {
            drop_schema(session, db).await
        };
        if cleanup.is_ok() {
            Pending::clear(fs)?;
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
    deadline: Instant,
) -> Result<(), ResponseError> {
    check_deadline(deadline)?;
    let schema = schema_exists(session, db).await?;
    let login = login_exists(session, db).await?;
    if !schema && !login && !has_grant(session, &grants_for_pair(db)).await? {
        return Ok(());
    }
    if !login || !is_paired(session, db).await? {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database and login are not an exclusive pair",
        ));
    }

    let pending = Pending::new(db, Phase::DeleteCommitted)?;
    lock_operation(session, &pending).await?;
    check_deadline(deadline)?;
    // The drop can remove some tables before failing. Commit to finishing the
    // delete before restricting access or attempting any destructive SQL.
    pending.store(fs)?;
    finish_delete(session, db).await?;
    Pending::clear(fs)
}

async fn finish_delete(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    session
        .execute(&format!(
            "ALTER USER IF EXISTS {} ACCOUNT LOCK",
            local_user(db)
        ))
        .await
        .map_err(|error| sql_error("lock database user", &error))?;
    drain_sessions(session, db).await?;
    drop_schema(session, db).await?;
    drop_login(session, db).await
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
    session
        .predicate(&format!(
            "SELECT EXISTS(SELECT 1 FROM mysql.global_priv WHERE {})",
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
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<bool, ResponseError> {
    let matching = format!("({} AND {})", local_grantee(db), grant_for_schema(db));
    let related = grants_for_pair(db);
    Ok(has_grant(session, &matching).await?
        && !has_grant(session, &format!("{related} AND NOT {matching}")).await?)
}

fn local_user(db: &DbIdentity<'_>) -> String {
    format!("`{}`@'localhost'", db.db_user)
}

async fn drop_schema(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    session
        .execute(&format!("DROP DATABASE IF EXISTS `{}`", db.name))
        .await
        .map_err(|error| sql_error("delete database", &error))
}

async fn drop_login(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    session
        .execute(&format!("DROP USER IF EXISTS {}", local_user(db)))
        .await
        .map_err(|error| sql_error("delete database user", &error))
}

async fn remove_login_and_schema(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    drop_login(session, db).await?;
    drain_sessions(session, db).await?;
    drop_schema(session, db).await
}

async fn drain_sessions(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    session
        .execute(&format!("KILL USER {}", local_user(db)))
        .await
        .map_err(|error| sql_error("disconnect database user", &error))?;
    // KILL USER signals existing connections. Wait for their cleanup without
    // counting new authentication attempts that the account lock will reject.
    let sessions = format!(
        "SELECT EXISTS(SELECT 1 FROM information_schema.PROCESSLIST WHERE BINARY USER = '{}' AND (HOST = 'localhost' OR HOST LIKE 'localhost:%') AND COMMAND <> 'Connect')",
        db.db_user,
    );
    timeout(DISCONNECT_TIMEOUT, async {
        while session
            .predicate(&sessions)
            .await
            .map_err(|error| sql_error("inspect database user sessions", &error))?
        {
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
    tracing::warn!(operation, code = ?server_code(error), "MariaDB operation failed");
    ResponseError::new(ErrorCode::CommandFailed, format!("could not {operation}"))
}
