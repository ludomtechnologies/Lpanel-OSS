use std::{collections::BTreeSet, env, num::NonZeroU64, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{
    AppInstallSite, DatabaseEngine, appinstall_request_id, db_identifier, invalid,
    validate_app_site, validate_db_user_connections,
};
use crate::ResponseError;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Clone,
    Staging,
    Push,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Parts {
    Files,
    Database,
    Both,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub source: String,
    pub source_user: String,
    pub engine: DatabaseEngine,
    pub live: Option<String>,
    pub live_user: Option<String>,
    pub destination: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteCopy {
    pub user: String,
    pub source: String,
    pub destination: String,
    pub mode: Mode,
    pub parts: Parts,
    pub request_id: String,
    pub dispatch_deadline_ns: NonZeroU64,
    pub disk_bytes: NonZeroU64,
    pub max_user_connections: u16,
    pub databases: Vec<Database>,
    pub backup: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub site_id: AppInstallSite,
    pub request_id: String,
}

pub fn status(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Status, ResponseError> {
    let mut input: Status = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid site.copy_status parameters"))?;
    validate_app_site(&mut input.site_id, "/", passwd, &read_env)?;
    appinstall_request_id(&input.request_id)?;
    Ok(input)
}

pub fn validate(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<SiteCopy, ResponseError> {
    let mut input: SiteCopy = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid site.copy parameters"))?;
    for domain in [&mut input.source, &mut input.destination] {
        let mut site = AppInstallSite {
            user: input.user.clone(),
            domain: std::mem::take(domain),
        };
        validate_app_site(&mut site, "/", passwd, &read_env)?;
        *domain = site.domain;
    }
    appinstall_request_id(&input.request_id)?;
    validate_db_user_connections(u64::from(input.max_user_connections))?;
    let subdomain = |child: &str, parent: &str| {
        child
            .strip_suffix(parent)
            .is_some_and(|prefix| prefix.ends_with('.'))
    };
    let push = input.mode == Mode::Push;
    if push != input.backup.is_some() {
        return Err(invalid("a push requires a live backup"));
    }
    if input.source == input.destination
        || input.mode == Mode::Staging && !subdomain(&input.destination, &input.source)
        || push && !subdomain(&input.source, &input.destination)
        || !push && input.parts == Parts::Files && !input.databases.is_empty()
        || !push && input.parts == Parts::Database
        || input.parts == Parts::Database && input.databases.is_empty()
        || input.databases.len() > 8
    {
        return Err(invalid("invalid site copy mode, destination or selection"));
    }
    let mut sources = BTreeSet::new();
    let mut live_names = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    for db in &input.databases {
        db_identifier(&input.user, &db.source)?;
        db_identifier(&input.user, &db.source_user)?;
        if !sources.insert(&db.source)
            || db.live.is_some() != push
            || db.live_user.is_some() != push
            || db.destination.is_some() != (input.parts != Parts::Files)
        {
            return Err(invalid("invalid site copy database mapping"));
        }
        if let Some(live) = &db.live {
            db_identifier(&input.user, live)?;
            if !live_names.insert(live) {
                return Err(invalid("duplicate live database in site copy"));
            }
        }
        if let Some(live_user) = &db.live_user {
            db_identifier(&input.user, live_user)?;
        }
        if let Some(destination) = &db.destination {
            db_identifier(&input.user, destination)?;
            if !destinations.insert(destination) {
                return Err(invalid("duplicate destination database in site copy"));
            }
        }
    }
    if !destinations.is_disjoint(&sources)
        || !destinations.is_disjoint(&live_names)
        || !sources.is_disjoint(&live_names)
    {
        return Err(invalid("site copy requires separate databases"));
    }
    Ok(input)
}
