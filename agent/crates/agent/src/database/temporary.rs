use std::time::{SystemTime, UNIX_EPOCH};

use ring::digest::{SHA256, digest};

use super::*;

const LIFETIME: u64 = 60 * 60;
const MAX_USER_CONNECTIONS: u16 = 2;
const NAME_PATTERN: &str = "^pma_[0-9]{10}_[0-9a-f]{32}_[0-9a-fxy][0-9a-f]{31}$";
const PERCONA_PREFIX: &str = "pma$";
const PERCONA_NAME_PATTERN: &str = "^pma[$][0-9a-f]{28}$";
const PERCONA_REGISTRY: &str = "lpanel_internal.phpmyadmin_logins";
const CLIENTS_PER_SCHEMA: usize = 32;
const ADMINS_PER_SCHEMA: usize = 8;
const RELEASE_LOCK_SCOPE: &str = "*";
const PRIVILEGES: &[&str] = &[
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE",
    "DROP",
    "REFERENCES",
    "INDEX",
    "ALTER",
    "CREATE TEMPORARY TABLES",
    "LOCK TABLES",
    "EXECUTE",
    "CREATE VIEW",
    "SHOW VIEW",
    "CREATE ROUTINE",
    "ALTER ROUTINE",
    "EVENT",
    "TRIGGER",
    "DELETE HISTORY",
    "SHOW CREATE ROUTINE",
];
// These statements can create or alter persistent objects that depend on
// a MariaDB definer. Use a permanent database login to manage those objects.
const DEFINER_PRIVILEGES: &[&str] = &[
    "CREATE VIEW",
    "CREATE ROUTINE",
    "ALTER ROUTINE",
    "EVENT",
    "TRIGGER",
];

pub(super) async fn schema_privileges(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<Vec<(String, String)>, ResponseError> {
    let name_hex = data_encoding::HEXLOWER.encode(exact_grant_name(db).as_bytes());
    let grantee = format!("'{}'@'localhost'", db.db_user);
    let grantee_hex = data_encoding::HEXLOWER.encode(grantee.as_bytes());
    session
        .names(&format!(
            "SELECT PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.SCHEMA_PRIVILEGES
             WHERE BINARY TABLE_SCHEMA = X'{name_hex}' AND BINARY GRANTEE = X'{grantee_hex}'",
        ))
        .await
        .map_err(|error| sql_error("read schema privileges", &error))
}

fn unix_time() -> Result<u64, ResponseError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|now| now.as_secs())
        .map_err(|_| ResponseError::new(ErrorCode::Internal, "invalid system clock"))
}

fn schema_tag(schema: &str) -> String {
    data_encoding::HEXLOWER.encode(&digest(&SHA256, schema.as_bytes()).as_ref()[..16])
}

pub(super) fn local_login_filter(alias: &str) -> String {
    format!("{alias}Host = 'localhost' AND BINARY {alias}User REGEXP '{NAME_PATTERN}'")
}

fn login_name_column(provider: Provider, owner: &str) -> String {
    match provider {
        Provider::MariaDb => "BINARY User".into(),
        Provider::Percona => format!(
            "(SELECT pma.logical_name FROM {PERCONA_REGISTRY} AS pma WHERE pma.username = BINARY {owner}.User)"
        ),
    }
}

fn login_filter(provider: Provider, owner: &str) -> String {
    match provider {
        Provider::MariaDb => local_login_filter(""),
        Provider::Percona => format!(
            "Host = 'localhost' AND {} AND {}",
            provider.regexp("User", PERCONA_NAME_PATTERN, false),
            provider.regexp(&login_name_column(provider, owner), NAME_PATTERN, false),
        ),
    }
}

fn login_schema_filter(provider: Provider, owner: &str, tag_expr: &str) -> String {
    format!(
        "{} AND SUBSTRING({}, 16, 32) = {tag_expr}",
        login_filter(provider, owner),
        login_name_column(provider, owner)
    )
}

pub(super) fn schema_login_filter(provider: Provider, alias: &str, tag_expr: &str) -> String {
    if provider == Provider::Percona {
        let filter = login_schema_filter(provider, "pma_login", tag_expr);
        // Resolve the logical PMA name from the SQL admin's registry.
        // No privileges flow from a prefix match on the physical login.
        return format!(
            "{alias}Host = 'localhost' AND EXISTS (
                SELECT 1 FROM mysql.user AS pma_login
                WHERE BINARY pma_login.User = BINARY {alias}User AND {filter}
            )"
        );
    }
    format!(
        "{} AND SUBSTRING(BINARY {alias}User, 16, 32) = {tag_expr}",
        local_login_filter(alias),
    )
}

pub(super) fn schema_grant_filter(provider: Provider, db: &DbIdentity<'_>) -> String {
    let alias = if provider == Provider::Percona {
        "db."
    } else {
        ""
    };
    format!(
        "{} AND {}",
        grant_for_schema(db),
        schema_login_filter(provider, alias, &format!("'{}'", schema_tag(db.name))),
    )
}

pub(super) async fn create(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
    browser: &str,
    admin: bool,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let provider = session.provider();
    let stored_name = login_name_column(provider, "mysql.user");
    let tag = schema_tag(db.name);
    let (account, _) = db.name.split_once('_').ok_or_else(invalid_inventory)?;
    lock_named_operation(session, "pma", &journal::phpmyadmin_lock(fs, account)?).await?;
    // Fence schema deletion against an in-flight grant or unlock, including
    // statements still running in MariaDB after an agent interruption.
    lock_named_operation(session, "pma", &journal::phpmyadmin_lock(fs, db.name)?).await?;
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
    lock_named_operation(
        session,
        "pma",
        &journal::phpmyadmin_lock(fs, &format!("browser-lock:{browser}"))?,
    )
    .await?;
    let role = if admin { 'y' } else { 'x' };
    let browser_tag = journal::phpmyadmin_lock(fs, &format!("browser-tag:{browser}"))?;
    let browser_tag = &browser_tag[..24];
    // The schema quota counts other browsers. Legacy temporary logins
    // use a hexadecimal suffix and count against the client quota.
    let schema_filter = login_schema_filter(provider, "mysql.user", &format!("'{tag}'"));
    let comparison = if admin { "=" } else { "<>" };
    let quota_filter = format!(
        "{schema_filter} AND SUBSTRING({stored_name}, 49, 1) {comparison} 'y'
         AND SUBSTRING({stored_name}, 50, 24) <> '{browser_tag}'",
    );
    let limit = if admin {
        ADMINS_PER_SCHEMA
    } else {
        CLIENTS_PER_SCHEMA
    };
    if logins(session, &quota_filter, None).await?.len() >= limit {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "too many phpMyAdmin sessions for this database",
        ));
    }

    let rows = schema_privileges(session, db).await?;
    // Copy only recognized, non-delegable schema privileges. The permanent
    // managed login has no global, role or grant-option privileges.
    if rows.is_empty()
        || rows.iter().any(|(privilege, grantable)| {
            !PRIVILEGES.contains(&privilege.as_str()) || grantable != "NO"
        })
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database login has unsupported schema privileges",
        ));
    }
    let grants = rows
        .iter()
        .map(|(privilege, _)| privilege.as_str())
        .filter(|privilege| !DEFINER_PRIVILEGES.contains(privilege))
        .collect::<Vec<_>>()
        .join(", ");
    if grants.is_empty() {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database login has no privileges suitable for phpMyAdmin",
        ));
    }

    check_deadline(deadline)?;
    let previous = format!(
        "{} AND SUBSTRING({stored_name}, 49, 1) IN ('x', 'y')
         AND SUBSTRING({stored_name}, 50, 24) = '{browser_tag}'",
        login_filter(provider, "mysql.user")
    );
    retire_matching_logins(session, &previous).await?;
    // Activation stops the API and agent before taking the same fence. Hold
    // it only for SQL that can leave an active login after agent interruption.
    lock_named_operation(
        session,
        "pma",
        &journal::phpmyadmin_lock(fs, RELEASE_LOCK_SCOPE)?,
    )
    .await?;
    let expires_at = unix_time()? + LIFETIME;
    let nonce = new_operation_lock()?;
    let login_name = format!(
        "pma_{expires_at:010}_{tag}_{role}{browser_tag}{}",
        &nonce[..7]
    );
    let username = match provider {
        Provider::MariaDb => login_name,
        Provider::Percona => {
            // Persist the scope before CREATE USER. A lost reply can leave a
            // locked login, which the expiry sweep must still recognize.
            let username = format!("{PERCONA_PREFIX}{}", &nonce[..28]);
            session
                .execute(&format!(
                    "INSERT INTO {PERCONA_REGISTRY} (username, logical_name, expires_at)
                     VALUES ('{username}', '{login_name}', {expires_at})"
                ))
                .await
                .map_err(|error| sql_error("register temporary database user", &error))?;
            username
        }
    };
    let password = Zeroizing::new(new_operation_lock()?);
    let user = local_user(&username);
    check_deadline(deadline)?;
    let sql = Zeroizing::new(format!(
        "CREATE USER {user} IDENTIFIED BY '{}' WITH MAX_USER_CONNECTIONS {MAX_USER_CONNECTIONS} ACCOUNT LOCK",
        password.as_str(),
    ));
    // The timer can retire a locked login left by an ambiguous CREATE.
    session
        .execute(&sql)
        .await
        .map_err(|error| sql_error("create temporary database user", &error))?;
    let result = async {
        session
            .execute(&format!(
                "GRANT {grants} ON `{}`.* TO {user}",
                exact_grant_name(db)
            ))
            .await
            .map_err(|error| sql_error("grant temporary database privileges", &error))?;
        check_deadline(deadline)?;
        unlock_login(
            session,
            &DbIdentity {
                name: db.name,
                db_user: &username,
            },
        )
        .await
    }
    .await;
    if let Err(error) = result {
        // The expiry sweep can retry after a lost connection.
        let _ = retire(session, &username).await;
        return Err(error);
    }
    Ok(json!({
        "username": username,
        "password": password.as_str(),
        "database": db.name,
        "expires_at": expires_at,
    }))
}

fn valid_login_name(provider: Provider, name: &str) -> bool {
    if provider == Provider::Percona {
        return name.strip_prefix(PERCONA_PREFIX).is_some_and(|tail| {
            tail.len() == 28 && data_encoding::HEXLOWER.decode(tail.as_bytes()).is_ok()
        });
    }
    name.strip_prefix("pma_")
        .and_then(|tail| {
            let (expiry, tail) = tail.split_once('_')?;
            let (tag, suffix) = tail.split_once('_')?;
            let valid_suffix = valid_operation_lock(suffix)
                || (suffix.len() == 32
                    && suffix.starts_with(['x', 'y'])
                    && suffix.as_bytes()[1..]
                        .iter()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
            (expiry.len() == 10
                && expiry.bytes().all(|byte| byte.is_ascii_digit())
                && valid_operation_lock(tag)
                && valid_suffix)
                .then_some(())
        })
        .is_some()
}

async fn login_rows(
    session: &mut impl SqlSession,
    filter: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<(bool, String)>, ResponseError> {
    let provider = session.provider();
    if after.is_some_and(|name| !valid_login_name(provider, name)) {
        return Err(invalid_inventory());
    }
    let (start, end, locked) = match provider {
        Provider::MariaDb => (
            "pma_",
            "pma`",
            "JSON_EXTRACT(Priv, '$.account_locked') = 'true'",
        ),
        Provider::Percona => (PERCONA_PREFIX, "pma%", "account_locked = 'Y'"),
    };
    let after = after.unwrap_or(start);
    let logins = provider.logins();
    session
        .names(&format!(
            "SELECT IF({locked}, 'locked', 'pma'), User
         FROM {logins}
         WHERE Host = 'localhost' AND User > '{after}' AND User < '{end}' AND {filter}
         ORDER BY User LIMIT {limit}",
        ))
        .await
        .map_err(|error| sql_error("inspect temporary database users", &error))?
        .into_iter()
        .map(|(state, name)| {
            if !valid_login_name(provider, &name) {
                return Err(invalid_inventory());
            }
            Ok((state == "locked", name))
        })
        .collect()
}

async fn logins(
    session: &mut impl SqlSession,
    filter: &str,
    after: Option<&str>,
) -> Result<Vec<String>, ResponseError> {
    Ok(login_rows(session, filter, after, CLEANUP_BATCH)
        .await?
        .into_iter()
        .map(|(_, name)| name)
        .collect())
}

async fn retire(session: &mut impl SqlSession, username: &str) -> Result<(), ResponseError> {
    lock_login(session, username).await?;
    drain_sessions(session, username).await?;
    drop_login(session, username).await
}

pub(super) async fn revoke_for_schema(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    schema: &str,
) -> Result<(), ResponseError> {
    let tag = schema_tag(schema);
    lock_named_operation(session, "pma", &journal::phpmyadmin_lock(fs, schema)?).await?;
    retire_matching_logins(
        session,
        &login_schema_filter(session.provider(), "mysql.user", &format!("'{tag}'")),
    )
    .await
}

pub(super) async fn revoke_for_account(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    account: &str,
) -> Result<(), ResponseError> {
    lock_named_operation(session, "pma", &journal::phpmyadmin_lock(fs, account)?).await?;
    // mysql.db retains the exact grant even if the schema has been dropped.
    // Match both the account namespace and the schema tag in the login name.
    let schema = "REPLACE(BINARY g.Db, X'5c5f', '_')";
    let provider = session.provider();
    let managed = managed_name(provider, schema, account);
    let table = match provider {
        Provider::MariaDb => "global_priv",
        Provider::Percona => "user",
    };
    let stored_name = match provider {
        Provider::MariaDb => "BINARY global_priv.User".into(),
        Provider::Percona => login_name_column(provider, "mysql.user"),
    };
    let filter = format!(
        "{} AND EXISTS (
            SELECT 1 FROM mysql.db AS g
            WHERE g.Host = 'localhost' AND BINARY g.User = BINARY {table}.User
              AND {managed}
              AND BINARY g.Db = REPLACE({schema}, '_', X'5c5f')
              AND SUBSTRING({stored_name}, 16, 32) = LEFT(SHA2({schema}, 256), 32)
        )",
        login_filter(provider, "mysql.user"),
    );
    retire_matching_logins(session, &filter).await
}

async fn retire_matching_logins(
    session: &mut impl SqlSession,
    filter: &str,
) -> Result<(), ResponseError> {
    loop {
        let names = logins(session, filter, None).await?;
        if names.is_empty() {
            return Ok(());
        }
        for name in names {
            retire(session, &name).await?;
        }
    }
}

const EXPIRY_BATCH: usize = 16;
const EXPIRY_LOGIN_TIMEOUT: Duration = Duration::from_secs(2);

pub async fn cleanup_expired(fs: &FsRoot) -> Result<(), ResponseError> {
    timeout(Duration::from_secs(45), async {
        let cutoff = unix_time()?;
        let mut session = connect(fs).await?;
        lock_named_operation(
            &mut session,
            "pma",
            &journal::phpmyadmin_lock(fs, "expiry-sweep")?,
        )
        .await?;
        cleanup_expired_at(fs, &mut session, cutoff, async |_, name, locked| {
            // A canceled query can leave a response pending on its connection.
            let mut worker = connect(fs).await?;
            retire_expired(&mut worker, name, locked).await
        })
        .await
    })
    .await
    .map_err(|_| timed_out())?
}

pub(super) async fn retire_expired(
    session: &mut impl SqlSession,
    name: &str,
    locked: bool,
) -> Result<(), ResponseError> {
    if !locked {
        lock_login(session, name).await?;
    }
    kill_sessions(session, name).await?;
    // A killed transaction can still be rolling back. Leave the principal
    // locked and retry the disconnect and drop on the next pass.
    if has_sessions(session, name).await? {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "temporary database user sessions did not disconnect",
        ));
    }
    drop_login(session, name).await
}

pub(super) async fn cleanup_expired_at<S: SqlSession>(
    fs: &FsRoot,
    session: &mut S,
    cutoff: u64,
    mut retire: impl AsyncFnMut(&mut S, &str, bool) -> Result<(), ResponseError>,
) -> Result<(), ResponseError> {
    let provider = session.provider();
    let filter = format!(
        "{} AND SUBSTRING({}, 5, 10) <= '{cutoff:010}'",
        login_filter(provider, "mysql.user"),
        login_name_column(provider, "mysql.user"),
    );
    let mut failure = None;
    let mut after = journal::phpmyadmin_sweep_cursor(fs)?;
    loop {
        let batch = login_rows(session, &filter, after.as_deref(), EXPIRY_BATCH).await?;
        if batch.is_empty() {
            journal::save_phpmyadmin_sweep_cursor(fs, None)?;
            if provider == Provider::Percona {
                // Keep metadata for any login whose retirement still needs retry.
                session
                    .execute(&format!(
                        "DELETE FROM {PERCONA_REGISTRY} WHERE expires_at <= {cutoff}
                     AND NOT EXISTS (SELECT 1 FROM mysql.user AS u
                         WHERE u.Host = 'localhost' AND BINARY u.User = username)
                     ORDER BY expires_at LIMIT 1024"
                    ))
                    .await
                    .map_err(|error| {
                        sql_error("prune temporary database login registry", &error)
                    })?;
            }
            return failure.map_or(Ok(()), Err);
        }
        for (locked, name) in batch {
            let result = timeout(EXPIRY_LOGIN_TIMEOUT, retire(session, &name, locked))
                .await
                .unwrap_or_else(|_| Err(timed_out()));
            if let Err(error) = result {
                tracing::warn!(
                    login = name,
                    message = error.message,
                    "temporary database login retirement deferred"
                );
                failure.get_or_insert(error);
            }
            // Persist even on failure. A timed-out sweep resumes here, and
            // failed logins are retried after the cursor wraps.
            journal::save_phpmyadmin_sweep_cursor(fs, Some(&name))?;
            after = Some(name);
        }
    }
}

pub async fn revoke_all(fs: &FsRoot) -> Result<(), ResponseError> {
    timeout(Duration::from_secs(45), async {
        let mut session = connect(fs).await?;
        revoke_all_with_session(fs, &mut session).await
    })
    .await
    .map_err(|_| timed_out())?
}

pub async fn recover_revocation(fs: &FsRoot) -> Result<(), ResponseError> {
    // Serialize with activation. Once a capable release is active its own
    // timer handles expiry and this one-off revoker must leave its logins alone.
    let _lock = fs.lock_configuration().map_err(|error| {
        tracing::warn!(%error, "could not lock configuration for phpMyAdmin recovery");
        ResponseError::new(ErrorCode::Conflict, "panel configuration is in use")
    })?;
    let timer = fs
        .system_path("/opt/lpanel/current/packaging/systemd/panel/lpanel-phpmyadmin-cleanup.timer");
    match timer.try_exists() {
        Ok(true) => Ok(()),
        Ok(false) => revoke_all(fs).await,
        Err(error) => {
            tracing::warn!(%error, "could not check the active phpMyAdmin cleanup timer");
            Err(ResponseError::new(
                ErrorCode::Internal,
                "could not inspect the active release",
            ))
        }
    }?;
    fs.remove_file(std::path::Path::new(
        "/var/lib/lpanel-agent/phpmyadmin-recovery/agent",
    ))
    .map_err(|error| {
        tracing::warn!(%error, "could not clear the phpMyAdmin recovery executable");
        ResponseError::new(ErrorCode::Internal, "could not clear phpMyAdmin recovery")
    })
}

pub(super) async fn revoke_all_with_session(
    fs: &FsRoot,
    session: &mut impl SqlSession,
) -> Result<(), ResponseError> {
    lock_named_operation(
        session,
        "pma",
        &journal::phpmyadmin_lock(fs, RELEASE_LOCK_SCOPE)?,
    )
    .await?;
    let filter = login_filter(session.provider(), "mysql.user");
    let mut failure = None;
    let mut after = None;
    loop {
        let rows = login_rows(session, &filter, after.as_deref(), CLEANUP_BATCH).await?;
        if rows.is_empty() {
            return failure.map_or(Ok(()), Err);
        }
        for (locked, name) in rows {
            if let Err(error) = retire_expired(session, &name, locked).await {
                tracing::warn!(
                    login = name,
                    message = error.message,
                    "temporary database login revocation deferred"
                );
                failure.get_or_insert(error);
            }
            after = Some(name);
        }
    }
}
