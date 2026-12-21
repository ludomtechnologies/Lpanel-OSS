use super::*;
use std::collections::BTreeSet;

// Schema-level privileges shared by MariaDB and Percona. Never accept
// delegation, global privileges, or arbitrary SQL from an archive or caller.
pub const SCHEMA_PRIVILEGES: &[&str] = &[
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
];

pub fn db_privileges(value: Value) -> Result<Vec<&'static str>, ResponseError> {
    let Value::Array(values) = value else {
        return Err(invalid("database privileges must be an array"));
    };
    if values.is_empty() || values.len() > SCHEMA_PRIVILEGES.len() {
        return Err(invalid("invalid database privileges"));
    }
    let mut privileges = BTreeSet::new();
    for value in &values {
        let privilege = SCHEMA_PRIVILEGES
            .iter()
            .copied()
            .find(|&name| value.as_str() == Some(name));
        if !privilege.is_some_and(|name| privileges.insert(name)) {
            return Err(invalid("unsupported or duplicate database privilege"));
        }
    }
    Ok(privileges.into_iter().collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inspect {
    pub archive: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    pub archive: String,
    pub digest: String,
    pub user: String,
    pub account_uid: u32,
    pub check_only: bool,
    pub import_id: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub archive: String,
    pub digest: String,
    pub user: String,
    pub account_uid: u32,
}

pub fn access(params: &Map<String, Value>, passwd: &Path) -> Result<Access, ResponseError> {
    let input: Access = decode(params)?;
    target(
        &input.archive,
        &input.digest,
        &input.user,
        input.account_uid,
        passwd,
    )?;
    Ok(input)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub archive: String,
    pub digest: String,
    pub user: String,
    pub account_uid: u32,
    pub domain: String,
}

pub fn service(params: &Map<String, Value>, passwd: &Path) -> Result<Service, ResponseError> {
    let mut input: Service = decode(params)?;
    target(
        &input.archive,
        &input.digest,
        &input.user,
        input.account_uid,
        passwd,
    )?;
    input.domain = super::domain_with_env(&input.domain, |key| std::env::var(key))?;
    Ok(input)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub archive: String,
    pub digest: String,
    pub user: String,
    pub account_uid: u32,
    pub source: String,
    pub database: BackupDatabase,
    pub password: String,
}

pub fn inspect(params: &Map<String, Value>) -> Result<Inspect, ResponseError> {
    let input: Inspect = decode(params)?;
    backup_key(1, &input.archive)?;
    Ok(input)
}

pub fn files(params: &Map<String, Value>, passwd: &Path) -> Result<Files, ResponseError> {
    let input: Files = decode(params)?;
    target(
        &input.archive,
        &input.digest,
        &input.user,
        input.account_uid,
        passwd,
    )?;
    if input.check_only != input.import_id.is_none() || input.import_id.is_some_and(|id| id <= 0) {
        return Err(invalid("invalid cPanel publication ID"));
    }
    Ok(input)
}

pub fn database(params: &Map<String, Value>, passwd: &Path) -> Result<Database, ResponseError> {
    let input: Database = decode(params)?;
    target(
        &input.archive,
        &input.digest,
        &input.user,
        input.account_uid,
        passwd,
    )?;
    if !source_identifier(&input.source)
        || input.database.id <= 0
        || input.database.engine != DatabaseEngine::Mariadb
    {
        return Err(invalid("invalid cPanel database identity"));
    }
    db_identifier(&input.user, &input.database.name)?;
    db_identifier(&input.user, &input.database.db_user)?;
    db_password(&input.password)?;
    Ok(input)
}

pub fn source_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn target(
    archive: &str,
    digest: &str,
    user: &str,
    uid: u32,
    passwd: &Path,
) -> Result<(), ResponseError> {
    backup_key(1, archive)?;
    if uid < 1000 || !valid_digest(digest) {
        return Err(invalid("invalid cPanel import identity"));
    }
    username_at(user, passwd)
}

pub fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode<'a, T: Deserialize<'a>>(params: &'a Map<String, Value>) -> Result<T, ResponseError> {
    let map = serde::de::value::MapDeserializer::new(params.iter().map(|(k, v)| (k.as_str(), v)));
    T::deserialize(map).map_err(|_: serde_json::Error| invalid("invalid cPanel import parameters"))
}

#[cfg(test)]
#[test]
fn db_privileges_accept_only_canonical_nondelegable_schema_privileges() {
    use serde_json::json;
    assert_eq!(db_privileges(json!(["SELECT"])).unwrap(), ["SELECT"]);
    for privileges in [
        json!([]),
        json!(["SELECT", "SELECT"]),
        json!(["SELECT", "FILE"]),
        json!(["SELECT", "GRANT OPTION"]),
        json!(["ALL PRIVILEGES"]),
        json!("SELECT"),
    ] {
        assert!(db_privileges(privileges).is_err());
    }
}
