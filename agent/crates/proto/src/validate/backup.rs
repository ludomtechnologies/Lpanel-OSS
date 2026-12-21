use super::*;

pub fn backup_database_restore_status(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "backup.database_restore_status takes no parameters")
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupKey {
    pub account_id: i64,
    pub archive: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseEngine {
    #[default]
    Mariadb,
    Postgresql,
}

impl DatabaseEngine {
    fn is_mariadb(&self) -> bool {
        *self == Self::Mariadb
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupDatabase {
    pub id: i64,
    pub name: String,
    pub db_user: String,
    #[serde(default, skip_serializing_if = "DatabaseEngine::is_mariadb")]
    pub engine: DatabaseEngine,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSite {
    pub domain: String,
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointers: Vec<String>,
    pub php_version: String,
    pub ssl_enabled: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCreate {
    pub account_id: i64,
    pub archive: String,
    pub user: String,
    pub account_uid: u32,
    pub plan_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_archive: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_site: Option<String>,
    // The current quota is an RPC input.
    #[serde(default, skip_serializing)]
    pub disk_mb: u32,
    pub sites: Vec<BackupSite>,
    pub databases: Vec<BackupDatabase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRestore<'a> {
    pub account_id: i64,
    pub archive: String,
    pub user: String,
    pub account_uid: u32,
    pub database: Option<BackupDatabase>,
    pub password: Option<&'a str>,
}

pub fn backup_key(account_id: i64, archive: &str) -> Result<(), ResponseError> {
    if account_id > 0
        && archive.len() == 32
        && archive
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(invalid("invalid backup identity"))
    }
}

pub fn backup_create(
    params: &Map<String, Value>,
    passwd: &Path,
) -> Result<BackupCreate, ResponseError> {
    backup_create_with_env(params, passwd, |name| std::env::var(name))
}

pub fn backup_create_with_env(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<BackupCreate, ResponseError> {
    let input: BackupCreate = backup_params(params)?;
    backup_key(input.account_id, &input.archive)?;
    if let Some(base) = &input.base_archive {
        backup_key(input.account_id, base)?;
        if base == &input.archive {
            return Err(invalid("a backup cannot depend on itself"));
        }
    }
    username_at(&input.user, passwd)?;
    if input.account_uid < 1000
        || input.plan_id < 1
        || input.disk_mb == 0
        || input.sites.len() > 2048
        || input.databases.len() > 256
    {
        return Err(invalid("invalid backup inventory"));
    }
    for site in &input.sites {
        domain_with_env(&site.domain, &read_env)?;
        if site.aliases.len() > 256 {
            return Err(invalid("too many backup site aliases"));
        }
        if site.pointers.len() > 256 {
            return Err(invalid("too many backup parked domains"));
        }
        for alias in site.aliases.iter().chain(&site.pointers) {
            domain_with_env(alias, &read_env)?;
        }
        php_version_name(&site.php_version)?;
    }
    if let Some(site) = &input.snapshot_site
        && !input.sites.iter().any(|entry| &entry.domain == site)
    {
        return Err(invalid(
            "backup snapshot site must belong to the account inventory",
        ));
    }
    let mut ids = std::collections::HashSet::new();
    for db in &input.databases {
        backup_database(&input.user, db)?;
        if !ids.insert(db.id) {
            return Err(invalid("duplicate backup database"));
        }
    }
    Ok(input)
}

pub fn backup_restore<'a>(
    params: &'a Map<String, Value>,
    passwd: &Path,
) -> Result<BackupRestore<'a>, ResponseError> {
    let input: BackupRestore<'a> = backup_params(params)?;
    backup_key(input.account_id, &input.archive)?;
    username_at(&input.user, passwd)?;
    if input.account_uid < 1000 {
        return Err(invalid("invalid hosting account identity"));
    }
    match (&input.database, &input.password) {
        (Some(db), Some(password)) => {
            backup_database(&input.user, db)?;
            db_password(password)?;
        }
        (None, None) => (),
        _ => return Err(invalid("database restore requires a database and password")),
    }
    Ok(input)
}

pub fn backup_delete(params: &Map<String, Value>) -> Result<BackupKey, ResponseError> {
    let input: BackupKey = backup_params(params)?;
    backup_key(input.account_id, &input.archive)?;
    Ok(input)
}

fn backup_params<'a, T: Deserialize<'a>>(
    params: &'a Map<String, Value>,
) -> Result<T, ResponseError> {
    let map = serde::de::value::MapDeserializer::new(params.iter().map(|(k, v)| (k.as_str(), v)));
    T::deserialize(map).map_err(|_: serde_json::Error| invalid("invalid backup parameters"))
}

fn backup_database(user: &str, db: &BackupDatabase) -> Result<(), ResponseError> {
    if db.id <= 0 {
        return Err(invalid("invalid database identity"));
    }
    db_identifier(user, &db.name)?;
    db_identifier(user, &db.db_user)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn backup_create_validates_the_optional_full_base() {
        let passwd = tempfile::NamedTempFile::new().unwrap();
        let archive = "64ef1459562c47ac90a0a1ae35bd3d1c";
        let base = "0123456789abcdef0123456789abcdef";
        let params = json!({
            "account_id": 42,
            "archive": archive,
            "base_archive": base,
            "user": "alice",
            "account_uid": 1200,
            "plan_id": 1,
            "disk_mb": 16,
            "sites": [],
            "databases": [],
        });
        let mut params = params.as_object().unwrap().clone();
        let input = backup_create(&params, passwd.path()).unwrap();
        assert_eq!(input.base_archive.as_deref(), Some(base));
        for invalid in [archive, "../outside", "ABCDEF0123456789ABCDEF0123456789"] {
            params.insert("base_archive".into(), json!(invalid));
            assert!(backup_create(&params, passwd.path()).is_err());
        }
        params.remove("base_archive");
        assert!(
            backup_create(&params, passwd.path())
                .unwrap()
                .base_archive
                .is_none()
        );
    }

    #[test]
    fn backup_restore_validates_the_archive_and_database_identity() {
        let passwd = tempfile::NamedTempFile::new().unwrap();
        let passwd = passwd.path();
        let password = "a test database password";
        let params = json!({
            "account_id": 42,
            "archive": "64ef1459562c47ac90a0a1ae35bd3d1c",
            "user": "alice",
            "account_uid": 1200,
            "database": {"id": 5, "name": "alice_blog", "db_user": "alice_writer"},
            "password": password,
        });
        let params = params.as_object().unwrap();
        let valid = backup_restore(params, passwd).unwrap_or_else(|error| {
            panic!("valid restore was refused: {}", error.message);
        });
        assert_eq!(valid.password, Some(password));

        let mut wrong_database = params.clone();
        wrong_database.get_mut("database").unwrap()["name"] = json!("bob_blog");
        assert!(backup_restore(&wrong_database, passwd).is_err());

        let mut outside_archive = params.clone();
        outside_archive.insert("archive".into(), json!("../outside.tar.gz"));
        assert!(backup_restore(&outside_archive, passwd).is_err());

        let mut missing_password = params.clone();
        missing_password.remove("password");
        assert!(backup_restore(&missing_password, passwd).is_err());
    }
}
