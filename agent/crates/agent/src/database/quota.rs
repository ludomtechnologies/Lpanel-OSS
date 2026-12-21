use std::{
    collections::VecDeque,
    io::{self, Read},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::{
    Duration, ErrorCode, FsRoot, Instant, Map, Operations, ResponseError, SqlSession, Value,
    account, connect_before_deadline, invalid_inventory, json, managed_name, sql_error, timed_out,
    timeout_at, validate,
};
use crate::fs_root::Owner;

const DIRECTORY: &str = "/var/lib/lpanel-agent/database-usage";
const MAX_STATE_BYTES: u64 = 64 * 1024;
const BATCH: usize = 16;
const MAX_DEFERRED: usize = 64;

pub(crate) async fn refresh(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let user = validate::db_list_params(params, &ops.fs.system_path("/etc/passwd"))?;
    let deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    let _lock = ops.lock_account_database(user, deadline).await?;
    let _service = timeout_at(deadline, ops.database_service.read())
        .await
        .map_err(|_| timed_out())?;
    let (owner, _) = account::ready_account(&ops.fs, user)?;
    let files = account::measure_database_quota_files(&ops.fs, user, owner, deadline).await;
    #[cfg(test)]
    if let Some(session) = &ops.database_session {
        let mut session = timeout_at(deadline, session.lock())
            .await
            .map_err(|_| timed_out())?;
        return sample(&ops.fs, &mut *session, user, owner.uid, files, deadline).await;
    }
    let mut session = connect_before_deadline(&ops.fs, deadline).await?;
    let (reading, postgres) = tokio::join!(
        sample(&ops.fs, &mut session, user, owner.uid, files, deadline),
        crate::postgresql::quota_bytes(ops, user, deadline),
    );
    let mut reading = reading?;
    let (bytes, complete) = postgres.unwrap_or_else(|error| {
        tracing::warn!(reason = %error.message, "PostgreSQL usage reading incomplete");
        (0, false)
    });
    reading["database_bytes"] = json!(
        reading["database_bytes"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(bytes)
    );
    reading["database_complete"] =
        json!(reading["database_complete"].as_bool() == Some(true) && complete);
    Ok(reading)
}

// Copy admission needs a complete reading started within the current request.
pub(crate) async fn site_copy_quota_bytes(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<u64, ResponseError> {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    let result = async {
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return fresh_bytes(&mut *session.lock().await, user, deadline).await;
        }
        let mut session = connect_before_deadline(&ops.fs, deadline).await?;
        let (mysql, postgres) = tokio::try_join!(
            fresh_bytes(&mut session, user, deadline),
            crate::postgresql::quota_bytes(ops, user, deadline),
        )?;
        if !postgres.1 {
            return Err(incomplete());
        }
        Ok(mysql.saturating_add(postgres.0))
    };
    timeout_at(deadline, result)
        .await
        .map_err(|_| incomplete())?
}

pub(crate) async fn site_copy_database_bytes(
    ops: &Operations,
    user: &str,
    name: &str,
    engine: validate::DatabaseEngine,
    deadline: Instant,
) -> Result<u64, ResponseError> {
    validate::db_identifier(user, name)?;
    let deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    let result = async {
        if engine == validate::DatabaseEngine::Postgresql {
            return crate::postgresql::site_copy_database_bytes(ops, user, name, deadline).await;
        }
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return mysql_database_bytes(&mut *session.lock().await, name).await;
        }
        let mut session = connect_before_deadline(&ops.fs, deadline).await?;
        mysql_database_bytes(&mut session, name).await
    };
    timeout_at(deadline, result)
        .await
        .map_err(|_| incomplete())?
}

async fn mysql_database_bytes(
    session: &mut impl SqlSession,
    name: &str,
) -> Result<u64, ResponseError> {
    session
        .execute("SET SESSION lock_wait_timeout = 1")
        .await
        .map_err(|_| incomplete())?;
    if session.provider() == super::Provider::Percona {
        session
            .execute("SET SESSION information_schema_stats_expiry = 0")
            .await
            .map_err(|_| incomplete())?;
    }
    let select = session.provider().bounded_select();
    session.bytes(&format!(
        "{select} CAST(COALESCE(SUM(COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0)), 0) AS UNSIGNED)
         FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{name}'
         AND CAST(TABLE_SCHEMA AS BINARY) = CAST('{name}' AS BINARY)"
    )).await.map_err(|_| incomplete())?.ok_or_else(incomplete)
}

fn incomplete() -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        "Current database disk usage could not be verified.",
    )
}

async fn fresh_bytes(
    session: &mut impl SqlSession,
    user: &str,
    deadline: Instant,
) -> Result<u64, ResponseError> {
    session
        .execute("SET SESSION lock_wait_timeout = 1")
        .await
        .map_err(|_| incomplete())?;
    if session.provider() == super::Provider::Percona {
        session
            .execute("SET SESSION information_schema_stats_expiry = 0")
            .await
            .map_err(|_| incomplete())?;
    }
    let mut scan = Scan::default();
    for _ in 0..256 {
        if scan
            .measure(session, user, deadline)
            .await
            .map_err(|_| incomplete())?
        {
            return Ok(scan.bytes);
        }
        if scan.skipped_tables || !scan.deferred.is_empty() || Instant::now() >= deadline {
            break;
        }
    }
    Err(incomplete())
}

pub(super) async fn sample(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
    uid: u32,
    files: Option<u64>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut scan = Scan::load(fs, user, uid)?;
    timeout_at(
        deadline,
        session.execute("SET SESSION lock_wait_timeout = 1"),
    )
    .await
    .map_err(|_| timed_out())?
    .map_err(|error| sql_error("set database usage lock timeout", &error))?;
    let scan_deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let complete = scan.measure(session, user, scan_deadline).await?;
    let bytes = scan.bytes;
    // A table that repeatedly fails must not freeze measurements of other tables.
    // Start a fresh pass after the bounded retries and report this one as incomplete.
    if complete || (scan.listed_all && scan.retry_passes >= 2) {
        scan = Scan {
            uid,
            ..Scan::default()
        };
    }
    scan.store(fs, user)?;
    Ok(json!({
        "database_bytes": bytes,
        "database_complete": complete,
        "file_bytes": files,
    }))
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    uid: u32,
    schema: Option<String>,
    table: Option<String>,
    bytes: u64,
    deferred: VecDeque<(String, String)>,
    listed_all: bool,
    skipped_tables: bool,
    retry_passes: u8,
}

impl Scan {
    fn load(fs: &FsRoot, user: &str, uid: u32) -> Result<Self, ResponseError> {
        let file = match fs.open_trusted_file(&path(user), 0o7177) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    uid,
                    ..Self::default()
                });
            }
            Err(error) => return Err(state_error(error)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(state_error)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(invalid_state());
        }
        let scan: Self = serde_json::from_slice(&bytes).map_err(|_| invalid_state())?;
        if scan.uid != uid {
            return Ok(Self {
                uid,
                ..Self::default()
            });
        }
        for schema in scan
            .schema
            .iter()
            .chain(scan.deferred.iter().map(|(schema, _)| schema))
        {
            validate::db_identifier(user, schema)?;
        }
        if scan.deferred.len() > MAX_DEFERRED
            || scan.table.as_ref().is_some_and(|table| {
                scan.schema.is_none() || (!table.is_empty() && !valid_table(table))
            })
            || scan.deferred.iter().any(|(_, table)| !valid_table(table))
        {
            return Err(invalid_state());
        }
        Ok(scan)
    }

    fn store(&self, fs: &FsRoot, user: &str) -> Result<(), ResponseError> {
        fs.durable_private_directory(Path::new(DIRECTORY))
            .map_err(state_error)?;
        let bytes = serde_json::to_vec(self).map_err(|error| state_error(error.into()))?;
        fs.write_atomic(
            path(user),
            &bytes,
            0o600,
            Owner {
                uid: nix::unistd::geteuid().as_raw(),
                gid: nix::unistd::getegid().as_raw(),
            },
        )
        .map_err(state_error)
    }

    async fn measure(
        &mut self,
        session: &mut impl SqlSession,
        user: &str,
        deadline: Instant,
    ) -> Result<bool, ResponseError> {
        let provider = session.provider();
        let select = provider.bounded_select();
        let mut budget = BATCH;
        if self.listed_all {
            self.retry_passes = self.retry_passes.saturating_add(1);
        }
        let retries = if self.listed_all { BATCH } else { BATCH / 2 };
        for _ in 0..self.deferred.len().min(retries) {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            let Some((schema, table)) = self.deferred.pop_front() else {
                break;
            };
            if !self.measure_table(session, &schema, &table, deadline).await {
                self.deferred.push_back((schema, table));
            }
            budget -= 1;
        }
        while budget > 0 && !self.listed_all && Instant::now() < deadline {
            if self.table.is_none() {
                let prefix = format!("{user}_");
                let after = self.schema.as_deref().unwrap_or(&prefix);
                let sql = format!(
                    "{select} SCHEMA_NAME, '' FROM information_schema.SCHEMATA
                     WHERE BINARY SCHEMA_NAME > BINARY '{after}' AND {}
                     ORDER BY BINARY SCHEMA_NAME LIMIT 1",
                    managed_name(provider, "SCHEMA_NAME", user),
                );
                let Ok(Ok(rows)) = timeout_at(deadline, session.names(&sql)).await else {
                    break;
                };
                let Some((schema, _)) = rows.into_iter().next() else {
                    self.listed_all = true;
                    break;
                };
                validate::db_identifier(user, &schema)?;
                self.schema = Some(schema);
                self.table = Some(String::new());
            }
            let schema = self.schema.clone().ok_or_else(invalid_state)?;
            let after = self.table.as_deref().ok_or_else(invalid_state)?;
            let sql = format!(
                "{select} HEX(TABLE_NAME), '' FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = '{schema}' AND BINARY TABLE_SCHEMA = '{schema}'
                 AND BINARY HEX(TABLE_NAME) > BINARY '{after}'
                 ORDER BY BINARY HEX(TABLE_NAME) LIMIT {budget}",
            );
            let Ok(Ok(rows)) = timeout_at(deadline, session.names(&sql)).await else {
                break;
            };
            let items = rows.len();
            for (table, _) in rows {
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                if !valid_table(&table) {
                    return Err(invalid_inventory());
                }
                if !self.measure_table(session, &schema, &table, deadline).await {
                    if self.deferred.len() < MAX_DEFERRED {
                        self.deferred.push_back((schema.clone(), table.clone()));
                    } else {
                        self.skipped_tables = true;
                    }
                }
                self.table = Some(table);
            }
            if items < budget {
                self.table = None;
            }
            // Bound enumeration of empty schemas as well as table measurement.
            budget -= items.max(1);
        }
        Ok(self.listed_all && self.deferred.is_empty() && !self.skipped_tables)
    }

    async fn measure_table(
        &mut self,
        session: &mut impl SqlSession,
        schema: &str,
        table: &str,
        deadline: Instant,
    ) -> bool {
        // Exact predicates avoid requesting size metadata for unrelated tables.
        // Keep the plain equality predicates for metadata lookup and use explicit
        // binary casts to disambiguate names without MySQL's unary BINARY warning.
        // A table removed since enumeration contributes zero.
        let select = session.provider().bounded_select();
        let sql = format!(
            "{select} COALESCE((
             SELECT CAST(COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS UNSIGNED)
             FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{schema}'
             AND CAST(TABLE_SCHEMA AS BINARY) = CAST('{schema}' AS BINARY)
             AND TABLE_NAME = _utf8mb4 X'{table}'
             AND CAST(HEX(TABLE_NAME) AS BINARY) = CAST('{table}' AS BINARY) LIMIT 1
             ), 0)",
        );
        if let Ok(Ok(Some(bytes))) = timeout_at(deadline, session.bytes(&sql)).await {
            self.bytes = self.bytes.saturating_add(bytes);
            return true;
        }
        false
    }
}

fn valid_table(table: &str) -> bool {
    !table.is_empty()
        && table.len() <= 512
        && table.len().is_multiple_of(2)
        && table.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn path(user: &str) -> PathBuf {
    Path::new(DIRECTORY).join(format!("{user}.json"))
}

fn invalid_state() -> ResponseError {
    state_error(io::Error::other("invalid measurement state"))
}

fn state_error(error: io::Error) -> ResponseError {
    tracing::warn!(%error, "database usage state unavailable");
    ResponseError::new(ErrorCode::Internal, "database usage state unavailable")
}
