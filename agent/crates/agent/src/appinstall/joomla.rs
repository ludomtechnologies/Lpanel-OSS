use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde_json::{Map, Value};
use tokio::time::{Instant, timeout_at};

use super::{fs_error, state};
use crate::{
    config_txn::CONFIG_LOCK,
    operations::{Operations, timed_out},
    site,
};

pub(crate) async fn update(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    update_with_env(ops, params, deadline, |name| std::env::var(name)).await
}

pub(super) async fn update_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Value, ResponseError> {
    let fs = &ops.fs;
    let input = validate::appupdate_params(params, &fs.system_path("/etc/passwd"), read_env)?;
    let user = &input.site_id.user;
    let domain = &input.site_id.domain;
    let _lock = timeout_at(deadline, CONFIG_LOCK.lock())
        .await
        .map_err(|_| timed_out())?;
    let (site, _) = site::active_app_site(fs, user, domain)?;
    let identity = site.app_site_identity(fs).map_err(fs_error)?;
    let not_found = || ResponseError::new(ErrorCode::NotFound, "Joomla install was not found");
    let installed = state::read(fs, &state::install_file(user, domain, &input.path))?
        .filter(|app| app.site == identity)
        .ok_or_else(not_found)?;
    if !installed.is_joomla(fs)? {
        return Err(not_found());
    }

    // Joomla's CLI can modify both files and the database before reporting failure.
    Err(ResponseError::new(
        ErrorCode::Conflict,
        "Managed Joomla updates are disabled pending file and database rollback and verified update packages",
    ))
}
