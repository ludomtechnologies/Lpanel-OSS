use std::{
    collections::BTreeMap,
    fs::File,
    io,
    path::{Path, PathBuf},
    process::Output,
    time::Duration,
};

use data_encoding::{BASE64, HEXLOWER};
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, DbIdentity},
};
use ring::{
    digest, hmac, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::{
    account,
    command::{Command, CommandRunner},
    database,
    fs_root::{FsRoot, Owner},
    operations::{Operations, timed_out},
    site::agent_owner,
};

mod backup;
pub(crate) mod component;
#[cfg(test)]
mod tests;

pub(crate) use backup::{STORAGE_PATHS, TEMP_STORAGE_PATH, check_dump, dump, restore};

const DIRECTORY: &str = "/var/lib/lpanel-agent/postgresql";
const SOCKET: &str = "/run/postgresql";
pub(crate) const PORT: &str = "55432";
const CLUSTER: &str = "lpanel";
const ADMIN_DB: &str = "postgres";
const MAX_CONNECTIONS: u16 = 128;
const SUPERUSER_CONNECTIONS: u16 = 3;
const BACKUP_CONNECTIONS: u16 = 1;
const TENANT_CONNECTIONS: u16 = MAX_CONNECTIONS - SUPERUSER_CONNECTIONS - BACKUP_CONNECTIONS;
const MAX_LOCKS_PER_TRANSACTION: u16 = 64;
const STATEMENT_TIMEOUT_MS: u32 = 60_000;
const IDLE_TRANSACTION_TIMEOUT_MS: u32 = 30_000;
const LOCK_TIMEOUT_MS: u32 = 5_000;
const TEMP_FILE_LIMIT_KB: u32 = 8192;
const BACKUP_ROLE_PREFIX: &str = "lpanel_dump_";

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Create,
    Delete,
    Reconcile,
    SetPassword,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Creating,
    Ready,
    Deleting,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    db_user: String,
    request_id: String,
    phase: Phase,
}

struct Cluster<'a> {
    fs: &'a FsRoot,
    runner: &'a dyn CommandRunner,
    major: String,
    account: Option<&'a str>,
    owner: Owner,
    deadline: Instant,
}

impl<'a> Cluster<'a> {
    fn new(
        ops: &'a Operations,
        account: &'a str,
        deadline: Instant,
    ) -> Result<Self, ResponseError> {
        validate::account_name(account)?;
        let major = component::installed(&ops.fs)?
            .ok_or_else(|| conflict("PostgreSQL has not been enabled"))?;
        Ok(Self {
            fs: &ops.fs,
            runner: ops.runner.as_ref(),
            major,
            account: Some(account),
            owner: system_owner(&ops.fs)?,
            deadline,
        })
    }

    fn executable(&self, tool: &str) -> String {
        format!("/usr/lib/postgresql/{}/bin/{tool}", self.major)
    }

    fn client(&self, tool: &str, db: &str, login: &str) -> Result<Command, ResponseError> {
        Ok(
            Command::new(self.executable(tool), remaining(self.deadline)?)
                .args([
                    "--host",
                    SOCKET,
                    "--port",
                    PORT,
                    "--username",
                    login,
                    "--no-password",
                    "--dbname",
                    db,
                ])
                .clear_environment()
                .wait_for_exit_on_failure(),
        )
    }

    async fn sql(&self, db: &str, sql: &str) -> Result<String, ResponseError> {
        let timeout = remaining(self.deadline)?
            .as_millis()
            .saturating_sub(250)
            .max(1);
        // The agent's account lock serializes RPCs. A server-side lock also
        // fences a backend whose psql client disconnected during a mutation.
        let fence = match self.account {
            Some(account) if db == ADMIN_DB => format!(
                "SELECT pg_advisory_lock(hashtextextended('lpanel-postgresql:{account}', 0)) AS lpanel_lock \\gset"
            ),
            _ => String::new(),
        };
        let input = Zeroizing::new(
            format!(
                "SET statement_timeout = '{timeout}ms'; SET client_connection_check_interval = '100ms'; SET search_path = pg_catalog;
                 DO $$ BEGIN
                   IF current_setting('data_directory') <> '{}' THEN
                     RAISE EXCEPTION 'Unexpected PostgreSQL cluster';
                   END IF;
                 END $$;\n{fence}\n{sql}\n",
                component::DATA
            )
            .into_bytes(),
        );
        let command = self
            .client("psql", db, "postgres")?
            .args([
                "--no-psqlrc",
                "--quiet",
                "--no-align",
                "--tuples-only",
                "--set=ON_ERROR_STOP=1",
                "--file=-",
            ])
            .wrap(
                "/usr/bin/setpriv",
                [
                    format!("--reuid={}", self.owner.uid),
                    format!("--regid={}", self.owner.gid),
                    "--clear-groups".into(),
                    "--no-new-privs".into(),
                    "--".into(),
                ],
                remaining(self.deadline)?,
            )
            .input(input);
        let output = run(self.runner, &command, "PostgreSQL operation failed").await?;
        if output.stdout.len() >= crate::command::MAX_CAPTURE_BYTES {
            return Err(internal("PostgreSQL response exceeded the limit"));
        }
        Ok(String::from_utf8(output.stdout)
            .map_err(|_| internal("Invalid PostgreSQL response"))?
            .trim()
            .to_owned())
    }

    async fn exists(&self, db: &DbIdentity<'_>) -> Result<Presence, ResponseError> {
        let output = self
            .sql(
                ADMIN_DB,
                &format!(
                    "SELECT EXISTS (SELECT FROM pg_database WHERE datname = '{name}'),
                    EXISTS (SELECT FROM pg_roles WHERE rolname = '{login}'),
                    EXISTS (SELECT FROM pg_roles WHERE rolname = '{backup}'),
                    EXISTS (SELECT FROM pg_roles WHERE rolname = '{login}' AND rolcanlogin);",
                    name = db.name,
                    login = db.db_user,
                    backup = backup_role(db.name)
                ),
            )
            .await?;
        match output.split('|').collect::<Vec<_>>().as_slice() {
            [
                db @ ("t" | "f"),
                login @ ("t" | "f"),
                backup @ ("t" | "f"),
                active @ ("t" | "f"),
            ] => Ok(Presence {
                db: *db == "t",
                login: *login == "t",
                backup: *backup == "t",
                active: *active == "t",
            }),
            _ => Err(internal("Could not verify PostgreSQL database state")),
        }
    }

    async fn password(
        &self,
        login: &str,
        password: &str,
        limit: Option<u16>,
        activate: bool,
    ) -> Result<(), ResponseError> {
        let verifier = scram(password)?;
        let alter = format!("ALTER ROLE \"{login}\"");
        if let Some(limit) = limit {
            let login_option = if activate { " LOGIN" } else { "" };
            let sql = Zeroizing::new(format!(
                "{alter}{login_option} PASSWORD '{}' CONNECTION LIMIT {limit};",
                verifier.as_str()
            ));
            if self.change_connection_limits(&[login], limit, &sql).await? {
                return Ok(());
            }
            if activate {
                return Err(connection_budget_exhausted());
            }
        }
        // Password rotation remains available when a higher plan limit cannot be admitted.
        let sql = Zeroizing::new(format!("{alter} PASSWORD '{}';", verifier.as_str()));
        self.sql(ADMIN_DB, &sql).await?;
        Ok(())
    }

    async fn change_connection_limits(
        &self,
        logins: &[&str],
        limit: u16,
        changes: &str,
    ) -> Result<bool, ResponseError> {
        let logins = logins
            .iter()
            .map(|login| format!("'{login}'"))
            .collect::<Vec<_>>()
            .join(",");
        let projection = format!("CASE WHEN rolname IN ({logins}) THEN {limit} END");
        self.apply_limits(&projection, changes, false).await
    }

    async fn apply_limits(
        &self,
        projection: &str,
        changes: &str,
        restoring: bool,
    ) -> Result<bool, ResponseError> {
        // Reserve space for lingering sessions when admitting new allocations.
        // Compensation restores the prior configured budget even if a tenant
        // opened sessions while a temporary higher limit was in effect.
        let admission = if restoring {
            "COALESCE(sum(COALESCE(requested, configured)), 0)"
        } else {
            "COALESCE(sum(GREATEST(existing, requested)), 0)"
        };
        let allow_reduction = if restoring {
            "false"
        } else {
            "NOT COALESCE(bool_or(requested > existing), false)"
        };
        let sql = Zeroizing::new(format!(
            "BEGIN ISOLATION LEVEL READ COMMITTED;
             SELECT pg_advisory_xact_lock(hashtextextended('lpanel-postgresql:connection-budget', 0)) AS budget_lock \\gset
             WITH sessions AS (
                 SELECT usesysid, count(*) AS connected FROM pg_stat_activity
                 WHERE backend_type = 'client backend' GROUP BY usesysid
             ), demand AS (
                 SELECT CASE
                     WHEN NOT rolcanlogin THEN 0
                     WHEN rolconnlimit < 0 THEN {MAX_CONNECTIONS}
                     ELSE rolconnlimit END AS configured,
                     COALESCE(connected, 0) AS connected,
                     {projection} AS requested
                 FROM pg_roles LEFT JOIN sessions ON usesysid = oid
                 WHERE NOT rolsuper AND NOT starts_with(rolname, '{BACKUP_ROLE_PREFIX}')
             ), counted AS (
                 SELECT configured, requested, GREATEST(connected, configured) AS existing FROM demand
             )
             SELECT {allow_reduction} OR
                 {admission} <= LEAST({TENANT_CONNECTIONS},
                     current_setting('max_connections')::int
                     - current_setting('superuser_reserved_connections')::int
                     - GREATEST(COALESCE(current_setting('reserved_connections', true)::int, 0),
                                {BACKUP_CONNECTIONS})) AS budget_available FROM counted \\gset
             \\if :budget_available
             {changes}
             COMMIT;
             SELECT true;
             \\else
             ROLLBACK;
             SELECT false;
             \\endif"
        ));
        match self.sql(ADMIN_DB, &sql).await?.as_str() {
            "t" => Ok(true),
            "f" => Ok(false),
            _ => Err(internal(
                "Could not verify the PostgreSQL connection budget",
            )),
        }
    }
}

fn connection_budget_exhausted() -> ResponseError {
    conflict("The PostgreSQL server has insufficient tenant connection capacity")
}

fn supports_reserved_connections(major: &str) -> bool {
    major.parse::<u16>().is_ok_and(|version| version >= 16)
}

struct Presence {
    db: bool,
    login: bool,
    backup: bool,
    active: bool,
}

fn receipt_dir(user: &str) -> PathBuf {
    Path::new(DIRECTORY).join("accounts").join(user)
}

fn receipt_path(user: &str, db: &str) -> PathBuf {
    receipt_dir(user).join(db)
}

fn receipt(fs: &FsRoot, user: &str, db: &str) -> Result<Option<Receipt>, ResponseError> {
    validate::db_identifier(user, db)?;
    let Some(bytes) = read_private(fs, &receipt_path(user, db), 1024)? else {
        return Ok(None);
    };
    let receipt: Receipt = serde_json::from_slice(&bytes)
        .map_err(|_| internal("Invalid PostgreSQL database record"))?;
    validate::db_identifier(user, &receipt.db_user)?;
    if receipt.request_id.len() != 32 || HEXLOWER.decode(receipt.request_id.as_bytes()).is_err() {
        return Err(internal("Invalid PostgreSQL provisioning ID"));
    }
    Ok(Some(receipt))
}

fn store(fs: &FsRoot, user: &str, name: &str, receipt: &Receipt) -> Result<(), ResponseError> {
    fs.durable_private_directory(&receipt_dir(user))
        .map_err(fs_error)?;
    let bytes = serde_json::to_vec(receipt)
        .map_err(|_| internal("Could not encode PostgreSQL database record"))?;
    fs.write_atomic(receipt_path(user, name), &bytes, 0o600, agent_owner())
        .map_err(fs_error)
}

fn inventory(fs: &FsRoot, user: &str) -> Result<Vec<(String, Receipt)>, ResponseError> {
    // All inventory callers hold the account database lock. An interrupted write
    // can leave unpublished staging beside a receipt, including after its rename.
    fs.private_names_recovering_atomic_writes(&receipt_dir(user))
        .map_err(fs_error)?
        .into_iter()
        .map(|name| {
            let name = name
                .into_string()
                .map_err(|_| internal("Invalid PostgreSQL database name"))?;
            let saved = receipt(fs, user, &name)?
                .ok_or_else(|| internal("Missing PostgreSQL database record"))?;
            Ok((name, saved))
        })
        .collect()
}

fn backup_role(name: &str) -> String {
    format!("{BACKUP_ROLE_PREFIX}{name}")
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let deadline = database::dispatch_deadline(&mut params, deadline)?;
    let passwd = ops.fs.system_path("/etc/passwd");
    let limit = if matches!(action, Action::Create | Action::SetPassword) {
        let limit = validate::db_user_connections_param(&params)?;
        params.remove("max_user_connections");
        limit
    } else {
        None
    };
    let user = validate::account_user_param(&params, &passwd)?;
    let (db, password, request_id) = match action {
        Action::Create => {
            let (db, password, id) = validate::db_create_params(&params, &passwd)?;
            let id = id.ok_or_else(|| {
                ResponseError::new(
                    ErrorCode::Validation,
                    "PostgreSQL creation requires a request ID",
                )
            })?;
            (db, Some(password), Some(id))
        }
        Action::SetPassword => {
            let (db, password) = validate::db_set_password_params(&params, &passwd)?;
            (db, Some(password), None)
        }
        Action::Delete | Action::Reconcile => {
            let (db, id) = validate::db_receipt_params(&params, &passwd)?;
            (db, None, id)
        }
    };
    let _lock = ops.lock_account_database(user, deadline).await?;
    account::check_database_access(&ops.fs, user, matches!(action, Action::Delete))?;
    if matches!(action, Action::Create) && account::ready_account(&ops.fs, user)?.1 {
        return Err(conflict("Hosting account is suspended"));
    }
    let cluster = Cluster::new(ops, user, deadline)?;
    let saved = receipt(&ops.fs, user, db.name)?;
    if let Some(saved) = &saved
        && (saved.db_user != db.db_user || request_id.is_some_and(|id| id != saved.request_id))
    {
        return Err(conflict("PostgreSQL database identity does not match"));
    }
    let pair = json!({"name": db.name, "db_user": db.db_user});
    match action {
        Action::Create => {
            let request_id =
                request_id.ok_or_else(|| internal("Missing validated provisioning ID"))?;
            let password = password.ok_or_else(|| internal("Missing validated password"))?;
            create(
                &cluster,
                user,
                &db,
                saved,
                request_id,
                password,
                limit.unwrap_or(validate::DEFAULT_DB_USER_CONNECTIONS),
            )
            .await?;
            Ok(pair)
        }
        Action::SetPassword => {
            if !saved.is_some_and(|saved| saved.phase == Phase::Ready) {
                return Err(conflict("PostgreSQL database is not ready"));
            }
            cluster
                .password(
                    db.db_user,
                    password.ok_or_else(|| internal("Missing validated password"))?,
                    limit,
                    false,
                )
                .await?;
            Ok(pair)
        }
        Action::Delete => {
            if let Some(saved) = saved {
                delete(&cluster, user, &db, saved).await?;
            }
            Ok(json!({"deleted": true}))
        }
        Action::Reconcile => {
            let created = match saved {
                Some(saved) if request_id.is_some() && saved.phase == Phase::Ready => true,
                Some(mut saved) if request_id.is_some() && saved.phase == Phase::Creating => {
                    let state = cluster.exists(&db).await?;
                    if state.db && state.login && state.backup && state.active {
                        saved.phase = Phase::Ready;
                        store(cluster.fs, user, db.name, &saved)?;
                        true
                    } else {
                        delete(&cluster, user, &db, saved).await?;
                        false
                    }
                }
                Some(_) => return Err(conflict("PostgreSQL provisioning receipt does not match")),
                None => false,
            };
            Ok(json!({"name": db.name, "db_user": db.db_user, "created": created}))
        }
    }
}

// These helpers run while site copy owns the account database lock.
pub(crate) async fn create_site_copy_database(
    ops: &Operations,
    user: &str,
    db: &DbIdentity<'_>,
    request_id: &str,
    password: &str,
    limit: u16,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let cluster = Cluster::new(ops, user, deadline)?;
    let saved = receipt(&ops.fs, user, db.name)?;
    if saved
        .as_ref()
        .is_some_and(|saved| saved.request_id != request_id || saved.db_user != db.db_user)
    {
        return Err(conflict("PostgreSQL database name or login is occupied"));
    }
    create(&cluster, user, db, saved, request_id, password, limit).await
}

pub(crate) async fn rollback_site_copy_database(
    ops: &Operations,
    user: &str,
    db: &DbIdentity<'_>,
    request_id: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if let Some(saved) = receipt(&ops.fs, user, db.name)?
        && saved.request_id == request_id
        && saved.db_user == db.db_user
    {
        let cluster = Cluster::new(ops, user, deadline)?;
        delete(&cluster, user, db, saved).await?;
    }
    Ok(())
}

async fn create(
    cluster: &Cluster<'_>,
    user: &str,
    db: &DbIdentity<'_>,
    saved: Option<Receipt>,
    request_id: &str,
    password: &str,
    limit: u16,
) -> Result<(), ResponseError> {
    let state = cluster.exists(db).await?;
    let mut saved = match saved {
        Some(saved) if saved.phase != Phase::Deleting => saved,
        Some(_) => return Err(conflict("PostgreSQL deletion is pending")),
        None => {
            if state.db
                || state.login
                || state.backup
                || inventory(cluster.fs, user)?
                    .iter()
                    .any(|(_, saved)| saved.db_user == db.db_user)
            {
                return Err(conflict("PostgreSQL database name or login is occupied"));
            }
            let saved = Receipt {
                db_user: db.db_user.to_owned(),
                request_id: request_id.to_owned(),
                phase: Phase::Creating,
            };
            store(cluster.fs, user, db.name, &saved)?;
            saved
        }
    };
    let (name, login, backup) = (db.name, db.db_user, backup_role(db.name));
    if saved.phase == Phase::Ready {
        if !state.db || !state.login || !state.backup || !state.active {
            return Err(internal("PostgreSQL database or login disappeared"));
        }
        return cluster.password(login, password, Some(limit), false).await;
    }
    if !state.login {
        cluster.sql(ADMIN_DB, &format!("CREATE ROLE \"{login}\" NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS;")).await?;
    }
    if !state.backup {
        cluster.sql(ADMIN_DB, &format!("CREATE ROLE \"{backup}\" NOLOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 1;")).await?;
    }
    if !state.db {
        cluster
            .sql(
                ADMIN_DB,
                &format!(
                    "CREATE DATABASE \"{name}\" WITH TEMPLATE template0 ALLOW_CONNECTIONS false;"
                ),
            )
            .await?;
    }
    let grant_reserved = if supports_reserved_connections(&cluster.major) {
        format!("GRANT pg_use_reserved_connections TO \"{backup}\";")
    } else {
        String::new()
    };
    cluster
        .sql(
            ADMIN_DB,
            &format!(
                "BEGIN;
         REVOKE ALL ON DATABASE \"{name}\" FROM PUBLIC;
         REVOKE TEMPORARY ON DATABASE \"{name}\" FROM \"{login}\";
         GRANT CONNECT, CREATE ON DATABASE \"{name}\" TO \"{login}\";
         GRANT CONNECT ON DATABASE \"{name}\" TO \"{backup}\";
         REVOKE \"{login}\" FROM \"{backup}\";
         GRANT pg_read_all_data TO \"{backup}\";
         {grant_reserved}
         ALTER ROLE \"{backup}\" SET default_transaction_read_only = on;
         ALTER ROLE \"{login}\" SET statement_timeout = '{STATEMENT_TIMEOUT_MS}ms';
         ALTER ROLE \"{login}\" SET idle_in_transaction_session_timeout = '{IDLE_TRANSACTION_TIMEOUT_MS}ms';
         ALTER ROLE \"{login}\" SET lock_timeout = '{LOCK_TIMEOUT_MS}ms';
         ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS true;
         COMMIT;"
            ),
        )
        .await?;
    if !state.active {
        cluster
            .sql(
                name,
                &format!(
                    "BEGIN;
             REVOKE ALL ON SCHEMA public FROM PUBLIC;
             ALTER SCHEMA public OWNER TO \"{login}\";
             COMMIT;"
                ),
            )
            .await?;
    }
    match cluster
        .password(login, password, Some(limit), !state.active)
        .await
    {
        Err(error) if matches!(error.code, ErrorCode::Conflict) => {
            // The API treats a conflict as a definitive refusal and removes its pending row.
            // Clear our provisional resources first, or leave an uncertain error for retry.
            delete(cluster, user, db, saved).await?;
            return Err(error);
        }
        result => result?,
    }
    saved.phase = Phase::Ready;
    store(cluster.fs, user, name, &saved)
}

async fn revoke(
    cluster: &Cluster<'_>,
    db: &DbIdentity<'_>,
    state: &Presence,
) -> Result<(), ResponseError> {
    let (login, backup) = (db.db_user, backup_role(db.name));
    let mut sql = String::from("BEGIN;\n");
    use std::fmt::Write;
    if state.login {
        let _ = writeln!(sql, "ALTER ROLE \"{login}\" NOLOGIN PASSWORD NULL;");
    }
    if state.backup {
        let _ = writeln!(
            sql,
            "ALTER ROLE \"{backup}\" NOLOGIN NOBYPASSRLS PASSWORD NULL;"
        );
    }
    sql.push_str("COMMIT;");
    cluster.sql(ADMIN_DB, &sql).await?;
    Ok(())
}

async fn remove_role_dependencies(
    cluster: &Cluster<'_>,
    db: &DbIdentity<'_>,
    state: &Presence,
) -> Result<String, ResponseError> {
    let mut roles = Vec::new();
    let backup = backup_role(db.name);
    roles.extend(state.login.then_some(db.db_user));
    roles.extend(state.backup.then_some(backup.as_str()));
    if roles.is_empty() {
        return Ok(String::new());
    }
    let quoted = roles
        .iter()
        .map(|role| format!("\"{role}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let names = roles
        .iter()
        .map(|role| format!("'{role}'"))
        .collect::<Vec<_>>()
        .join(", ");
    // Close existing sessions after NOLOGIN commits. The role can no longer
    // alter its objects while we remove its dependencies.
    cluster
        .sql(
            ADMIN_DB,
            &format!(
                "DO $$ DECLARE session_pid integer; BEGIN
            FOR session_pid IN SELECT pid FROM pg_stat_activity
                WHERE usename IN ({names}) AND backend_type = 'client backend' LOOP
                IF NOT pg_terminate_backend(session_pid, 5000) THEN
                    RAISE EXCEPTION 'could not stop PostgreSQL tenant sessions';
                END IF;
            END LOOP;
         END $$;"
            ),
        )
        .await?;
    let databases = cluster
        .sql(
            ADMIN_DB,
            &format!(
                "SELECT DISTINCT d.datname FROM pg_shdepend s
         JOIN pg_roles r ON r.oid = s.refobjid
         JOIN pg_database d ON d.oid = s.dbid
         WHERE s.refclassid = 'pg_authid'::regclass AND r.rolname IN ({names})
         AND d.datname <> '{}' ORDER BY 1;",
                db.name
            ),
        )
        .await?;
    // DROP OWNED revokes grants TO these roles and removes policy references
    // in the current database. RESTRICT avoids deleting unrelated objects.
    for name in databases.lines() {
        let (account, _) = name
            .split_once('_')
            .ok_or_else(|| conflict("PostgreSQL login has an unmanaged database dependency"))?;
        validate::account_name(account)?;
        validate::db_identifier(account, name)?;
        if receipt(cluster.fs, account, name)?.is_none() {
            return Err(conflict(
                "PostgreSQL login has an unmanaged database dependency",
            ));
        }
        cluster
            .sql(name, &format!("DROP OWNED BY {quoted} RESTRICT;"))
            .await?;
    }
    if state.db {
        let name = db.name;
        // Also permits recovery of a partially created or previously fenced DB.
        cluster
            .sql(
                ADMIN_DB,
                &format!(
                    "BEGIN;
             REVOKE ALL ON DATABASE \"{name}\" FROM PUBLIC, {quoted};
             ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS true;
             COMMIT;"
                ),
            )
            .await?;
        // Preserve the database contents until the roles can be removed.
        cluster
            .sql(
                name,
                &format!(
                    "BEGIN;
             REASSIGN OWNED BY {quoted} TO postgres;
             DROP OWNED BY {quoted} RESTRICT;
             COMMIT;"
                ),
            )
            .await?;
    } else {
        cluster
            .sql(ADMIN_DB, &format!("DROP OWNED BY {quoted} RESTRICT;"))
            .await?;
    }
    Ok(quoted)
}

async fn drop_logins(cluster: &Cluster<'_>, roles: &str) -> Result<(), ResponseError> {
    if !roles.is_empty() {
        cluster
            .sql(ADMIN_DB, &format!("DROP ROLE {roles};"))
            .await?;
    }
    Ok(())
}

fn mark_deleting(
    fs: &FsRoot,
    user: &str,
    name: &str,
    saved: &mut Receipt,
) -> Result<(), ResponseError> {
    if saved.phase != Phase::Deleting {
        saved.phase = Phase::Deleting;
        store(fs, user, name, saved)?;
    }
    Ok(())
}

async fn drop_database(
    cluster: &Cluster<'_>,
    user: &str,
    name: &str,
    exists: bool,
) -> Result<(), ResponseError> {
    if exists {
        cluster
            .sql(
                ADMIN_DB,
                &format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE);"),
            )
            .await?;
    }
    cluster
        .fs
        .remove_file(&receipt_path(user, name))
        .map_err(fs_error)
}

async fn delete(
    cluster: &Cluster<'_>,
    user: &str,
    db: &DbIdentity<'_>,
    mut saved: Receipt,
) -> Result<(), ResponseError> {
    mark_deleting(cluster.fs, user, db.name, &mut saved)?;
    let state = cluster.exists(db).await?;
    revoke(cluster, db, &state).await?;
    let roles = remove_role_dependencies(cluster, db, &state).await?;
    drop_logins(cluster, &roles).await?;
    drop_database(cluster, user, db.name, state.db).await
}

pub(crate) async fn cleanup_account(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut rows = inventory(&ops.fs, user)?;
    if rows.is_empty() {
        return Ok(());
    }
    let cluster = Cluster::new(ops, user, deadline)?;
    let mut states = Vec::with_capacity(rows.len());
    for (name, saved) in &mut rows {
        mark_deleting(cluster.fs, user, name, saved)?;
        let db = DbIdentity {
            name,
            db_user: &saved.db_user,
        };
        let state = cluster.exists(&db).await?;
        revoke(&cluster, &db, &state).await?;
        states.push(state);
    }
    // Resolve dependencies for the entire account before dropping any of its
    // logins in one statement and then removing the databases.
    let mut logins = Vec::with_capacity(rows.len());
    for ((name, saved), state) in rows.iter().zip(&states) {
        let roles = remove_role_dependencies(
            &cluster,
            &DbIdentity {
                name,
                db_user: &saved.db_user,
            },
            state,
        )
        .await?;
        if !roles.is_empty() {
            logins.push(roles);
        }
    }
    drop_logins(&cluster, &logins.join(", ")).await?;
    for ((name, _), state) in rows.iter().zip(&states) {
        drop_database(&cluster, user, name, state.db).await?;
    }
    Ok(())
}

pub(crate) async fn validate_connection_limits(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let (users, limit) =
        validate::postgresql_connection_budget(params, &ops.fs.system_path("/etc/passwd"))?;
    let mut logins = Vec::new();
    for user in users {
        let _lock = ops.lock_account_database(user, deadline).await?;
        logins.extend(
            inventory(&ops.fs, user)?
                .into_iter()
                .filter(|(_, saved)| saved.phase == Phase::Ready)
                .map(|(_, saved)| saved.db_user),
        );
    }
    if !logins.is_empty() {
        let major = component::installed(&ops.fs)?
            .ok_or_else(|| conflict("PostgreSQL has not been enabled"))?;
        let cluster = Cluster {
            fs: &ops.fs,
            runner: ops.runner.as_ref(),
            major,
            account: None,
            owner: system_owner(&ops.fs)?,
            deadline,
        };
        let logins: Vec<_> = logins.iter().map(String::as_str).collect();
        if !cluster.change_connection_limits(&logins, limit, "").await? {
            return Err(connection_budget_exhausted());
        }
    }
    Ok(json!({"available": true}))
}

fn connection_logins(fs: &FsRoot, user: &str) -> Result<Vec<String>, ResponseError> {
    Ok(inventory(fs, user)?
        .into_iter()
        .filter(|(_, saved)| saved.phase == Phase::Ready)
        .map(|(_, saved)| saved.db_user)
        .collect())
}

pub(crate) async fn connection_limits(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<BTreeMap<String, u16>, ResponseError> {
    let logins = connection_logins(&ops.fs, user)?;
    if logins.is_empty() {
        return Ok(BTreeMap::new());
    }
    let cluster = Cluster::new(ops, user, deadline)?;
    let names = logins
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(",");
    let output = cluster
        .sql(
            ADMIN_DB,
            &format!("SELECT rolname, rolconnlimit FROM pg_roles WHERE rolname IN ({names});",),
        )
        .await?;
    let mut limits = BTreeMap::new();
    for row in output.lines() {
        let (login, limit) = row
            .split_once('|')
            .ok_or_else(|| internal("Invalid PostgreSQL connection limit reading"))?;
        if !logins.iter().any(|name| name == login) {
            return Err(internal(
                "Unexpected PostgreSQL login in connection limit reading",
            ));
        }
        limits.insert(
            login.to_owned(),
            limit
                .parse()
                .map_err(|_| internal("Invalid PostgreSQL connection limit reading"))?,
        );
    }
    if limits.len() != logins.len() {
        return Err(internal(
            "PostgreSQL login missing during connection limit reading",
        ));
    }
    Ok(limits)
}

pub(crate) async fn apply_connection_limit(
    ops: &Operations,
    user: &str,
    limit: u16,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let logins = connection_logins(&ops.fs, user)?;
    if logins.is_empty() {
        return Ok(());
    }
    let cluster = Cluster::new(ops, user, deadline)?;
    use std::fmt::Write;
    let mut sql = String::new();
    for login in &logins {
        let _ = writeln!(sql, "ALTER ROLE \"{login}\" CONNECTION LIMIT {limit};");
    }
    let logins: Vec<_> = logins.iter().map(String::as_str).collect();
    if !cluster
        .change_connection_limits(&logins, limit, &sql)
        .await?
    {
        return Err(connection_budget_exhausted());
    }
    Ok(())
}

pub(crate) async fn restore_connection_limits(
    ops: &Operations,
    user: &str,
    previous: &BTreeMap<String, u16>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let logins = connection_logins(&ops.fs, user)?;
    if logins.len() != previous.len() || logins.iter().any(|login| !previous.contains_key(login)) {
        return Err(conflict("PostgreSQL logins changed during the plan update"));
    }
    if logins.is_empty() {
        return Ok(());
    }
    let cluster = Cluster::new(ops, user, deadline)?;
    use std::fmt::Write;
    let mut projection = String::from("CASE rolname");
    let mut sql = String::new();
    for (login, limit) in previous {
        let _ = write!(projection, " WHEN '{login}' THEN {limit}");
        let _ = writeln!(sql, "ALTER ROLE \"{login}\" CONNECTION LIMIT {limit};");
    }
    projection.push_str(" END");
    if !cluster.apply_limits(&projection, &sql, true).await? {
        return Err(connection_budget_exhausted());
    }
    Ok(())
}

pub(crate) async fn site_copy_database_bytes(
    ops: &Operations,
    user: &str,
    name: &str,
    deadline: Instant,
) -> Result<u64, ResponseError> {
    validate::db_identifier(user, name)?;
    let cluster = Cluster::new(ops, user, deadline)?;
    cluster
        .sql(
            ADMIN_DB,
            &format!("SELECT pg_database_size(oid) FROM pg_database WHERE datname = '{name}';"),
        )
        .await?
        .parse()
        .map_err(|_| internal("Invalid PostgreSQL database size"))
}

pub(crate) async fn quota_bytes(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<(u64, bool), ResponseError> {
    let rows = inventory(&ops.fs, user)?;
    if rows.is_empty() {
        return Ok((0, true));
    }
    let cluster = Cluster::new(ops, user, deadline)?;
    let names = rows
        .iter()
        .map(|(name, _)| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(",");
    let query = format!(
        "SELECT COALESCE(sum(pg_database_size(oid)), 0)
         FROM pg_database WHERE datname IN ({names}) HAVING count(*) = {};",
        rows.len()
    );
    let bytes = cluster
        .sql(ADMIN_DB, &query)
        .await?
        .parse()
        .map_err(|_| internal("Invalid PostgreSQL usage reading"))?;
    Ok((
        bytes,
        rows.iter().all(|(_, saved)| saved.phase == Phase::Ready),
    ))
}

fn scram(password: &str) -> Result<Zeroizing<String>, ResponseError> {
    let mut salt = [0; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| internal("Random generation unavailable"))?;
    let mut salted = Zeroizing::new([0; 32]);
    let rounds =
        std::num::NonZeroU32::new(4096).ok_or_else(|| internal("Invalid SCRAM iterations"))?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        &salt,
        password.as_bytes(),
        &mut *salted,
    );
    let key = hmac::Key::new(hmac::HMAC_SHA256, &*salted);
    let client = hmac::sign(&key, b"Client Key");
    let server = hmac::sign(&key, b"Server Key");
    let stored = digest::digest(&digest::SHA256, client.as_ref());
    Ok(Zeroizing::new(format!(
        "SCRAM-SHA-256${rounds}:{}${}:{}",
        BASE64.encode(&salt),
        BASE64.encode(stored.as_ref()),
        BASE64.encode(server.as_ref())
    )))
}

fn system_owner(fs: &FsRoot) -> Result<Owner, ResponseError> {
    account::postgresql_system_owner(fs)?
        .ok_or_else(|| internal("PostgreSQL system user is unavailable"))
}

fn read_private(fs: &FsRoot, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ResponseError> {
    use std::io::Read;
    let file = match fs.open_trusted_file(path, 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(fs_error)?;
    if bytes.len() as u64 > max {
        return Err(internal("PostgreSQL state exceeds the size limit"));
    }
    Ok(Some(bytes))
}

fn remaining(deadline: Instant) -> Result<Duration, ResponseError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(timed_out)
}

async fn run(
    runner: &dyn CommandRunner,
    command: &Command,
    message: &str,
) -> Result<Output, ResponseError> {
    match runner.run(command).await {
        Ok(output) if output.status.success() => Ok(output),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(timed_out()),
        _ => Err(ResponseError::new(ErrorCode::CommandFailed, message)),
    }
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn internal(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, message)
}

fn fs_error(error: io::Error) -> ResponseError {
    tracing::warn!(kind = ?error.kind(), "PostgreSQL state operation failed");
    internal("PostgreSQL state operation failed")
}
