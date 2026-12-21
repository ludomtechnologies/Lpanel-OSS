use std::{
    collections::BTreeSet,
    io::{self, Read},
    path::Path,
    sync::Arc,
};

use super::*;
use crate::backup::{blocking, cpanel::RestoreReceipt};

mod space;
pub(crate) use space::backup_restore_storage_status;

const STATE: &str = "/var/lib/lpanel-agent/backup-database";
const PREFIX: &str = "lpanelr2stage";
const MAX_TABLES: usize = 1024;

pub(crate) async fn restore<F, Fut>(
    ops: &Operations,
    db: &validate::BackupDatabase,
    password: &str,
    uid: u32,
    (sql_bytes, deadline): (u64, Instant),
    receipt: Option<RestoreReceipt>,
    import: F,
) -> Result<(), ResponseError>
where
    F: FnOnce(String, Zeroizing<String>) -> Fut,
    Fut: Future<Output = Result<(), ResponseError>>,
{
    let cleanup_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
    cleanup_account(&ops.fs, uid, cleanup_deadline).await?;
    // Reclaim quota left by interrupted restores even if those accounts
    // never retry. An unrelated cleanup failure cannot reject this restore.
    if let Err(error) = cleanup_before(&ops.fs, cleanup_deadline).await {
        tracing::warn!(error = %error.message, "could not scan interrupted database restores");
    }
    let identity = DbIdentity {
        name: &db.name,
        db_user: &db.db_user,
    };
    let mut admin = connect_before_deadline(&ops.fs, deadline).await?;
    let schema = format!("{PREFIX}{uid}");
    let lock = new_operation_lock()?;
    let marker = Path::new(STATE).join(uid.to_string());
    let storage = Arc::new(space::Storage::check(&mut admin, &ops.fs, sql_bytes, deadline).await?);
    timeout_at(deadline, async {
        staging_lock(&mut admin, &lock).await?;
        if !schema_exists(&mut admin, &identity).await?
            || !login_exists(&mut admin, &identity).await?
            || !is_paired(&ops.fs, &mut admin, &identity).await?
            || !admin.authenticates(&identity, password, deadline).await?
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "database or restore credential could not be verified",
            ));
        }
        let staged_identity = DbIdentity {
            name: &schema,
            db_user: &schema,
        };
        if schema_exists(&mut admin, &staged_identity).await?
            || login_exists(&mut admin, &staged_identity).await?
        {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "database restore staging name is occupied",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| timed_out())??;
    let fs = ops.fs.clone();
    let saved_lock = lock.clone();
    blocking(move || {
        check_deadline(deadline)?;
        let dir = fs
            .durable_private_directory(Path::new(STATE))
            .map_err(state_error)?;
        let owner = crate::fs_root::Owner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let marker = Path::new(STATE).join(uid.to_string());
        fs.write_atomic(&marker, saved_lock.as_bytes(), 0o600, owner)
            .map_err(state_error)?;
        dir.sync_all().map_err(state_error)
    })
    .await?;

    let result = async {
        check_deadline(deadline)?;
        timeout_at(deadline, async {
            let (charset, collation): (String, String) = admin.exec_first(
                "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ?",
                (&db.name,),
            ).await.map_err(restore_error)?.ok_or_else(unsupported)?;
            if ![&charset, &collation].iter().all(|v| v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')) {
                return Err(unsupported());
            }
            admin.execute(&format!("CREATE DATABASE `{schema}` CHARACTER SET `{charset}` COLLATE `{collation}`"))
                .await.map_err(restore_error)
        }).await.map_err(|_| timed_out())??;
        let stage = schema.clone();
        let stage_storage = Arc::clone(&storage);
        blocking(move || {
            check_deadline(deadline)?;
            stage_storage.limit_schema(&stage)
        }).await?;
        check_deadline(deadline)?;
        let import_password = timeout_at(deadline, async {
            let password = create_login(&mut admin, &schema).await?;
            let privileges = if receipt.is_some() {
                "INSERT, CREATE"
            } else {
                "SELECT, INSERT, CREATE, DROP, ALTER, INDEX, REFERENCES"
            };
            admin.execute(&format!(
                "GRANT {privileges} ON `{schema}`.* TO {}",
                local_user(&schema),
            )).await.map_err(restore_error)?;
            Ok(password)
        }).await.map_err(|_| timed_out())??;
        import(schema.clone(), import_password).await?;
        // The Unix worker only receives the import login. Drain its sessions
        // before issuing a new credential for the publication connection.
        timeout_at(deadline, async {
            drop_login(&mut admin, &schema).await?;
            drain_sessions(&mut admin, &schema).await
        }).await.map_err(|_| timed_out())??;
        publish(&mut admin, storage, &schema, &db.name, deadline, receipt.as_ref().map(|receipt| (&ops.fs, receipt))).await?;
        if let Some(receipt) = receipt {
            let fs = ops.fs.clone();
            blocking(move || receipt.store(&fs, true)).await?;
        }
        Ok(())
    }.await;

    // Use a fresh connection after any interrupted query. The staged schema
    // never contains the sole copy of any live rows.
    drop(admin);
    if let Err(error) = async {
        let _cleanup = timeout(Duration::from_secs(15), async {
            let mut cleanup = connect(&ops.fs).await?;
            staging_lock(&mut cleanup, &lock).await?;
            discard(&mut cleanup, &schema).await?;
            Ok(cleanup)
        })
        .await
        .map_err(|_| timed_out())??;
        remove_marker(&ops.fs, marker).await
    }
    .await
    {
        tracing::warn!(uid, error = %error.message, "backup database staging cleanup is pending");
    }
    result
}

async fn publish(
    admin: &mut Conn,
    storage: Arc<space::Storage>,
    schema: &str,
    live: &str,
    deadline: Instant,
    receipt: Option<(&FsRoot, &RestoreReceipt)>,
) -> Result<(), ResponseError> {
    let provider = admin.provider();
    let (tables, existing) = timeout_at(deadline, async {
        let tables = table_inventory(admin, schema).await?;
        if tables.is_empty() {
            return Ok((tables, 0));
        }
        if tables
            .iter()
            .any(|(_, kind, engine, _)| !is_innodb(kind, engine.as_deref()))
        {
            return Err(unsupported());
        }
        ensure_no_foreign_keys(admin, schema).await?;
        ensure_local_tablespaces(admin, schema).await?;
        let live_tables: BTreeSet<String> = table_inventory(admin, live)
            .await?
            .into_iter()
            .map(|(name, _, _, _)| name)
            .collect();
        if receipt.is_some() && !live_tables.is_empty() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "cPanel imports require an empty destination database",
            ));
        }
        let existing = tables
            .iter()
            .filter(|(table, _, _, _)| live_tables.contains(table))
            .count();
        Ok((tables, existing))
    })
    .await
    .map_err(|_| timed_out())??;
    if tables.is_empty() {
        return Ok(());
    }
    if existing == 0 {
        if provider == Provider::MariaDb && admin.server_version() < (10, 6, 1) {
            return Err(unsupported());
        }
        // The database checks that every destination is absent and moves all
        // InnoDB tables in one crash-safe statement.
        let renames = tables
            .iter()
            .map(|(table, _, _, _)| {
                format!("{} TO {}", qualified(schema, table), qualified(live, table))
            })
            .collect::<Vec<_>>();
        let schema = schema.to_owned();
        blocking(move || {
            check_deadline(deadline)?;
            storage.release_for_rename(&schema)
        })
        .await?;
        check_deadline(deadline)?;
        if let Some((fs, receipt)) = receipt {
            let fs = fs.clone();
            let receipt = receipt.clone();
            blocking(move || {
                check_deadline(deadline)?;
                receipt.store(&fs, false)
            })
            .await?;
        }
        return timeout_at(deadline, async {
            admin
                .execute(&format!("RENAME TABLE {}", renames.join(", ")))
                .await
                .map_err(restore_error)
        })
        .await
        .map_err(|_| timed_out())?;
    }
    if existing != tables.len() {
        return Err(unsupported());
    }

    let (mut writer, replacements) = timeout_at(deadline, async {
    let write_password = create_login(admin, schema).await?;
    admin
        .execute(&format!(
            "GRANT SELECT ON `{schema}`.* TO {}",
            local_user(schema)
        ))
        .await
        .map_err(restore_error)?;
    // Table-level grants bound the publication login to the archived tables.
    for (table, _, _, _) in &tables {
        admin
            .execute(&format!(
                "GRANT SELECT, DELETE, INSERT ON {} TO {}",
                qualified(live, table),
                local_user(schema),
            ))
            .await
            .map_err(restore_error)?;
    }
    let settings = match provider {
        Provider::MariaDb => "SET SESSION lock_wait_timeout = 5, max_statement_time = 30, sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,NO_AUTO_VALUE_ON_ZERO'",
        Provider::Percona => "SET SESSION lock_wait_timeout = 5, innodb_lock_wait_timeout = 5, max_execution_time = 30000, sql_mode = 'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION,NO_AUTO_VALUE_ON_ZERO'",
    };
    let mut writer = Conn::new(
        OptsBuilder::default()
            .socket(admin.opts().socket())
            .user(Some(schema))
            .pass(Some(write_password.as_str()))
            .init(vec![settings]),
    ).await.map_err(restore_error)?;
    writer
        .execute("START TRANSACTION")
        .await
        .map_err(restore_error)?;
    let replacements = async {
        for (table, _, _, _) in &tables {
            // Keep the live definition stable through verification and commit.
            writer.execute(&format!("SELECT 1 FROM {} LIMIT 0", qualified(live, table))).await.map_err(restore_error)?;
        }
        ensure_no_foreign_keys(admin, live).await?;
        let triggers: Vec<String> = admin.exec(
            "SELECT EVENT_OBJECT_TABLE FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = ?",
            (live,),
        ).await.map_err(restore_error)?;
        let live_inventory = table_inventory(admin, live).await?;
        let mut replacements = Vec::with_capacity(tables.len());
        for (table, _, _, saved_counter) in &tables {
            let (_, kind, engine, live_counter) = live_inventory.iter()
                .find(|(name, _, _, _)| name == table).ok_or_else(unsupported)?;
            if triggers.contains(table) || !is_innodb(kind, engine.as_deref()) {
                return Err(unsupported());
            }
            // InnoDB can persist an increased counter even if a later insert
            // fails and the row changes roll back.
            if saved_counter > live_counter {
                return Err(ResponseError::new(ErrorCode::Conflict, "the backup would advance a live auto-increment counter"));
            }
            let target = qualified(live, table);
            let source = qualified(schema, table);
            let current = definition(&mut writer, &target).await?;
            let saved = definition(&mut writer, &source).await?;
            if current != saved {
                return Err(unsupported());
            }
            let generated_column = match provider {
                Provider::MariaDb => "IS_GENERATED = 'NEVER'",
                Provider::Percona => "GENERATION_EXPRESSION = ''",
            };
            let columns: Vec<String> = writer.exec(
                format!("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND {generated_column} ORDER BY ORDINAL_POSITION"),
                (schema, table),
            ).await.map_err(restore_error)?;
            if columns.is_empty() {
                return Err(unsupported());
            }
            let columns = columns.iter().map(|name| identifier(name)).collect::<Vec<_>>().join(", ");
            replacements.push((target, source, columns));
        }
        Ok::<_, ResponseError>(replacements)
    }.await?;
    ensure_local_tablespaces(admin, live).await?;
    Ok((writer, replacements))
    }).await.map_err(|_| timed_out())??;
    let live = live.to_owned();
    blocking(move || storage.check_publication_space(&live)).await?;
    timeout_at(deadline, replace_rows(&mut writer, &replacements, deadline))
        .await
        .map_err(|_| timed_out())?
}

async fn replace_rows(
    session: &mut impl SqlSession,
    tables: &[(String, String, String)],
    deadline: Instant,
) -> Result<(), ResponseError> {
    let result = async {
        for (target, source, columns) in tables {
            check_deadline(deadline)?;
            session
                .execute(&format!("DELETE FROM {target}"))
                .await
                .map_err(restore_error)?;
            check_deadline(deadline)?;
            session
                .execute(&format!(
                    "INSERT INTO {target} ({columns}) SELECT {columns} FROM {source}"
                ))
                .await
                .map_err(restore_error)?;
        }
        check_deadline(deadline)?;
        session.execute("COMMIT").await.map_err(restore_error)
    }
    .await;
    if result.is_err() {
        // Dropping the connection also rolls back if it can no longer answer.
        let _ = session.execute("ROLLBACK").await;
    }
    result
}

async fn create_login(admin: &mut Conn, schema: &str) -> Result<Zeroizing<String>, ResponseError> {
    let password = Zeroizing::new(new_operation_lock()?);
    let statement_limit = match admin.provider() {
        Provider::MariaDb => " MAX_STATEMENT_TIME 30",
        Provider::Percona => "",
    };
    admin
        .execute(&format!(
            "CREATE USER {} IDENTIFIED BY '{}' WITH MAX_USER_CONNECTIONS 1{statement_limit}",
            local_user(schema),
            password.as_str(),
        ))
        .await
        .map_err(restore_error)?;
    Ok(password)
}

type Table = (String, String, Option<String>, Option<u64>);

async fn table_inventory(admin: &mut Conn, schema: &str) -> Result<Vec<Table>, ResponseError> {
    let tables: Vec<Table> = admin.exec(
        "SELECT TABLE_NAME, TABLE_TYPE, ENGINE, AUTO_INCREMENT FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME LIMIT 1025",
        (schema,),
    ).await.map_err(restore_error)?;
    if tables.len() > MAX_TABLES {
        return Err(unsupported());
    }
    Ok(tables)
}

fn is_innodb(kind: &str, engine: Option<&str>) -> bool {
    kind == "BASE TABLE" && engine == Some("InnoDB")
}

async fn ensure_no_foreign_keys(admin: &mut Conn, schema: &str) -> Result<(), ResponseError> {
    let has_foreign_keys: Option<u8> = admin.exec_first(
        "SELECT EXISTS(SELECT 1 FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_NAME IS NOT NULL AND (TABLE_SCHEMA = ? OR REFERENCED_TABLE_SCHEMA = ?))",
        (schema, schema),
    ).await.map_err(restore_error)?;
    if has_foreign_keys != Some(0) {
        return Err(unsupported());
    }
    Ok(())
}

async fn ensure_local_tablespaces(admin: &mut Conn, schema: &str) -> Result<(), ResponseError> {
    // The volume check measures schema files. A legacy table in the
    // system tablespace or created with DATA DIRECTORY can evade it.
    let query = match admin.provider() {
        Provider::MariaDb => "SELECT EXISTS(SELECT 1 FROM information_schema.INNODB_SYS_TABLES WHERE SUBSTRING_INDEX(NAME, '/', 1) = ? AND (SPACE = 0 OR (FLAG & 64) <> 0))",
        Provider::Percona => "SELECT EXISTS(
            SELECT 1 FROM information_schema.INNODB_TABLES AS t
            LEFT JOIN information_schema.INNODB_TABLESPACES AS s ON s.SPACE = t.SPACE
            LEFT JOIN information_schema.INNODB_DATAFILES AS d ON d.SPACE = t.SPACE
            WHERE SUBSTRING_INDEX(t.NAME, '/', 1) = ?
              AND (s.SPACE_TYPE IS NULL OR s.SPACE_TYPE <> 'Single' OR d.PATH IS NULL
                   OR BINARY d.PATH NOT IN (CONCAT('./', t.NAME, '.ibd'), CONCAT('/var/lib/mysql/', t.NAME, '.ibd')))
        )",
    };
    let external: Option<u8> = admin
        .exec_first(query, (schema,))
        .await
        .map_err(restore_error)?;
    if external != Some(0) {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database restore requires local InnoDB file-per-table tablespaces",
        ));
    }
    Ok(())
}

async fn definition(session: &mut Conn, table: &str) -> Result<String, ResponseError> {
    let (_, ddl): (String, String) = session
        .query_first(format!("SHOW CREATE TABLE {table}"))
        .await
        .map_err(restore_error)?
        .ok_or_else(unsupported)?;
    Ok(without_counter(ddl))
}

fn without_counter(mut ddl: String) -> String {
    if let Some(start) = ddl.rfind("\n) ENGINE=InnoDB AUTO_INCREMENT=") {
        let option = start + "\n) ENGINE=InnoDB".len();
        let suffix = &ddl[option + " AUTO_INCREMENT=".len()..];
        let digits = suffix.bytes().take_while(u8::is_ascii_digit).count();
        if digits != 0 && suffix.as_bytes().get(digits).is_none_or(|&c| c == b' ') {
            ddl.replace_range(option..option + " AUTO_INCREMENT=".len() + digits, "");
        }
    }
    ddl
}

fn identifier(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn qualified(schema: &str, table: &str) -> String {
    format!("{}.{}", identifier(schema), identifier(table))
}

async fn discard(admin: &mut Conn, schema: &str) -> Result<(), ResponseError> {
    drop_login(admin, schema).await?;
    drain_sessions(admin, schema).await?;
    drop_schema(admin, schema).await
}

async fn staging_lock(session: &mut impl SqlSession, lock: &str) -> Result<(), ResponseError> {
    if !session
        .predicate(&format!(
            "SELECT COALESCE(GET_LOCK('lpanel.backup.{lock}', 0), 0)"
        ))
        .await
        .map_err(restore_error)?
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "database restore cleanup is still running for this account",
        ));
    }
    Ok(())
}

fn marker_lock(fs: &FsRoot, uid: u32) -> io::Result<Option<String>> {
    let marker = Path::new(STATE).join(uid.to_string());
    let mut journal = String::new();
    fs.open_trusted_file(&marker, 0o177)?
        .take(33)
        .read_to_string(&mut journal)?;
    if journal.is_empty() {
        // Only the original implementation wrote an empty recovery marker.
        return Ok(None);
    }
    if valid_operation_lock(&journal) {
        Ok(Some(journal))
    } else {
        Err(io::Error::other("invalid database restore recovery marker"))
    }
}

async fn cleanup_account(fs: &FsRoot, uid: u32, deadline: Instant) -> Result<(), ResponseError> {
    let marker_fs = fs.clone();
    let lock = blocking(move || {
        check_deadline(deadline)?;
        match marker_lock(&marker_fs, uid) {
            Ok(lock) => Ok(Some(lock)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(state_error(error)),
        }
    })
    .await?;
    let Some(lock) = lock else {
        return Ok(());
    };
    let _admin = timeout_at(deadline, async {
        let mut admin = connect(fs).await?;
        if let Some(lock) = lock {
            staging_lock(&mut admin, &lock).await?;
        } else {
            // A prior agent may have disconnected while its MariaDB query
            // was still running. Only its root connection could be that
            // writer. Ignore a tenant holding the old public lock name.
            let running: Option<u8> = admin.exec_first(
                "SELECT EXISTS(SELECT 1 FROM information_schema.PROCESSLIST WHERE ID = IS_USED_LOCK(?) AND USER = 'root')",
                (format!("lpanel.backup.{uid:032x}"),),
            ).await.map_err(restore_error)?;
            if running != Some(0) {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "legacy database restore cleanup is still running for this account",
                ));
            }
        }
        discard(&mut admin, &format!("{PREFIX}{uid}")).await?;
        Ok(admin)
    })
    .await
    .map_err(|_| timed_out())??;
    remove_marker(fs, Path::new(STATE).join(uid.to_string())).await
}

async fn remove_marker(fs: &FsRoot, marker: std::path::PathBuf) -> Result<(), ResponseError> {
    let fs = fs.clone();
    blocking(move || fs.remove_file(&marker).map_err(state_error)).await
}

async fn clean_each<F, Fut>(names: Vec<std::ffi::OsString>, mut clean: F)
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<(), ResponseError>>,
{
    for name in names {
        let Some(uid) = name.to_str().and_then(|name| {
            let uid = name.parse::<u32>().ok()?;
            (uid >= 1000 && uid.to_string() == name).then_some(uid)
        }) else {
            continue;
        };
        if let Err(error) = clean(uid).await {
            tracing::warn!(uid, error = %error.message, "backup database staging cleanup is pending");
        }
    }
}

pub async fn cleanup_staging(fs: &FsRoot) -> Result<(), ResponseError> {
    cleanup_before(fs, Instant::now() + Duration::from_secs(15)).await
}

async fn cleanup_before(fs: &FsRoot, deadline: Instant) -> Result<(), ResponseError> {
    let marker_fs = fs.clone();
    let names = match blocking(move || Ok(marker_fs.protected_names(Path::new(STATE)))).await? {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(state_error(error)),
    };
    clean_each(names, |uid| async move {
        if Instant::now() >= deadline {
            return Ok(());
        }
        cleanup_account(
            fs,
            uid,
            deadline.min(Instant::now() + Duration::from_secs(2)),
        )
        .await
    })
    .await;
    Ok(())
}

fn unsupported() -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        "database restore requires compatible InnoDB tables without foreign keys or triggers, or all restored table names to be absent",
    )
}

fn restore_error(error: Error) -> ResponseError {
    sql_error("restore database backup", &error)
}

fn state_error(error: std::io::Error) -> ResponseError {
    tracing::warn!(%error, "database backup staging state error");
    ResponseError::new(
        ErrorCode::Internal,
        "could not access database backup staging state",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::tests::FakeSession;

    #[test]
    fn staging_marker_persists_private_lock_and_recognizes_legacy_markers() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(dir.path()).unwrap();
        fs.durable_private_directory(Path::new(STATE)).unwrap();
        let marker = Path::new(STATE).join("1001");
        let owner = crate::fs_root::Owner {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        };
        let lock = new_operation_lock().unwrap();
        fs.write_atomic(&marker, lock.as_bytes(), 0o600, owner)
            .unwrap();
        assert_eq!(marker_lock(&fs, 1001).unwrap(), Some(lock.clone()));
        assert_ne!(lock, format!("{:032x}", 1001));
        fs.write_atomic(&marker, b"", 0o600, owner).unwrap();
        assert_eq!(marker_lock(&fs, 1001).unwrap(), None);
        fs.write_atomic(&marker, b"invalid", 0o600, owner).unwrap();
        assert!(marker_lock(&fs, 1001).is_err());
    }

    #[tokio::test]
    async fn a_blocked_marker_does_not_prevent_cleanup_for_the_next_account() {
        let mut attempts = Vec::new();
        clean_each(vec!["1001".into(), "1002".into()], |uid| {
            attempts.push(uid);
            std::future::ready(if uid == 1001 {
                Err(ResponseError::new(ErrorCode::Conflict, "staging lock held"))
            } else {
                Ok(())
            })
        })
        .await;
        assert_eq!(attempts, [1001, 1002]);
    }

    #[tokio::test]
    async fn a_late_database_write_failure_rolls_back_the_entire_restore() {
        let replacements = [
            ("alice_blog.first".into(), "stage.first".into(), "id".into()),
            (
                "alice_blog.second".into(),
                "stage.second".into(),
                "id".into(),
            ),
        ];
        const LATE_FAILURE: &str = "INSERT INTO alice_blog.second (id) SELECT id FROM stage.second";
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut failed = FakeSession::default();
        failed.backup_restore = true;
        failed.rejected = Some((LATE_FAILURE, 1062));
        assert!(
            replace_rows(&mut failed, &replacements, deadline)
                .await
                .is_err()
        );
        assert_eq!(
            failed.statements,
            [
                "DELETE FROM alice_blog.first",
                "INSERT INTO alice_blog.first (id) SELECT id FROM stage.first",
                "DELETE FROM alice_blog.second",
                LATE_FAILURE,
                "ROLLBACK",
            ]
        );

        let mut successful = FakeSession::default();
        successful.backup_restore = true;
        replace_rows(&mut successful, &replacements, deadline)
            .await
            .unwrap();
        assert_eq!(
            successful.statements.last().map(String::as_str),
            Some("COMMIT")
        );
    }

    #[test]
    fn table_comparison_ignores_only_the_live_auto_increment_counter() {
        let live = "CREATE TABLE `notes` (\n  `id` int AUTO_INCREMENT\n) ENGINE=InnoDB AUTO_INCREMENT=42 DEFAULT CHARSET=utf8mb4";
        let saved = "CREATE TABLE `notes` (\n  `id` int AUTO_INCREMENT\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";
        assert_eq!(without_counter(live.into()), saved);
        assert_eq!(qualified("alice_db", "a`b"), "`alice_db`.`a``b`");
        assert!(!is_innodb("BASE TABLE", Some("MyISAM")));
    }
}
