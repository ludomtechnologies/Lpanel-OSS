use std::{
    collections::{BTreeMap, HashMap, HashSet},
    env,
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, RebuildInput, RebuildState},
};
use serde_json::{Map, Value, json};
use tokio::{
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{
    account::verify_rebuild_accounts,
    config_txn::CONFIG_LOCK,
    fs_root::FsRoot,
    operations::{Operations, timed_out},
    site::{hosted_names_overlap, server_names},
    system_info::PHP_ROOT,
    templates::{
        MANAGED_MARKER, POOL_MARKER, RenderedConfig, SITES_DIR, SiteTemplates, pool_directory,
        vhost_owned_by,
    },
};

mod nginx;
mod session;
#[cfg(test)]
mod tests;

pub(crate) use session::Sessions;

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let input = validate::rebuild_input_params(params)?;
    let fs = ops.fs.clone();
    let lock = timeout_at(deadline, CONFIG_LOCK.lock())
        .await
        .map_err(|_| timed_out())?;
    let (state, session_id) = match input {
        RebuildInput::Inline(state) => (Arc::new(state), None),
        RebuildInput::Session(id) => (ops.rebuild_sessions.complete(id, deadline).await?, Some(id)),
    };
    let result = timeout_at(
        deadline,
        spawn_blocking(move || {
            let _lock = lock;
            let _activation_lock = fs.lock_configuration_for_read().map_err(|error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    return ResponseError::new(ErrorCode::Conflict, error.to_string());
                }
                fs_error(error)
            })?;
            plan(&fs, &state, deadline, |key| env::var(key))
        }),
    )
    .await
    .map_err(|_| timed_out())?
    .map_err(|error| fs_error(error.into()))??;
    // A replacement or expiry while the planner was working invalidates its result.
    if let Some(id) = session_id {
        ops.rebuild_sessions.complete(id, deadline).await?;
    }
    Ok(result)
}

#[derive(Default)]
struct Desired<'a> {
    files: BTreeMap<PathBuf, DesiredFile<'a>>,
    names: HashSet<String>,
    pool_users: HashSet<&'a str>,
}

struct DesiredFile<'a> {
    contents: String,
    vhost_owner: Option<&'a str>,
}

impl<'a> Desired<'a> {
    fn add(
        &mut self,
        config: RenderedConfig,
        vhost_owner: Option<&'a str>,
    ) -> Result<(), ResponseError> {
        let file = DesiredFile {
            contents: config.contents,
            vhost_owner,
        };
        if self.files.insert(config.path, file).is_some() {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "duplicate configuration path",
            ));
        }
        Ok(())
    }
}

fn render_desired<'a>(
    fs: &FsRoot,
    state: &'a RebuildState,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Desired<'a>, ResponseError> {
    verify_rebuild_accounts(fs, &state.accounts, deadline)?;
    let mut accounts: HashMap<_, _> = state
        .accounts
        .iter()
        .map(|account| (account.user.as_str(), (account.suspended, None)))
        .collect();

    let mut desired = Desired::default();
    for site in &state.sites {
        check_deadline(deadline)?;
        let (suspended, account_php) = accounts.get_mut(site.user.as_str()).ok_or_else(|| {
            ResponseError::new(
                ErrorCode::Validation,
                "site refers to an account missing from desired state",
            )
        })?;
        let templates = SiteTemplates::with_validated_user(
            fs,
            &site.user,
            &site.domain,
            &site.aliases,
            &site.php,
            &read_env,
        )?;
        for name in templates.names() {
            if !desired.names.insert(name.to_owned()) {
                return Err(ResponseError::new(
                    ErrorCode::Validation,
                    format!("duplicate site name or alias: {name}"),
                ));
            }
        }
        match *account_php {
            None => {
                let mut pool = templates.render_pool()?;
                if *suspended {
                    pool.path.set_extension("off");
                }
                desired.add(pool, None)?;
                desired.pool_users.insert(&site.user);
                *account_php = Some(site.php.as_str());
            }
            Some(php) if php == site.php => (),
            Some(_) => {
                return Err(ResponseError::new(
                    ErrorCode::Validation,
                    "sites on one account must use the same PHP version",
                ));
            }
        }
        let mut normal = templates.render_vhost(false)?;
        if *suspended {
            desired.add(templates.render_vhost(true)?, Some(&site.user))?;
            normal.path.set_extension("off");
        }
        desired.add(normal, Some(&site.user))?;
    }
    Ok(desired)
}

#[derive(Default)]
struct Plan {
    change: Vec<PathBuf>,
    delete: Vec<PathBuf>,
    unmanaged: Vec<String>,
    retained_vhosts: Vec<PathBuf>,
    changed_vhosts: BTreeMap<PathBuf, String>,
}

#[derive(Clone, Copy)]
enum ConfigKind {
    Vhost,
    Pool,
}

fn plan(
    fs: &FsRoot,
    state: &RebuildState,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let mut desired = render_desired(fs, state, deadline, read_env)?;
    let mut plan = Plan::default();
    plan.compare_directory(
        fs,
        Path::new(SITES_DIR),
        ConfigKind::Vhost,
        &mut desired,
        deadline,
    )?;
    for version in config_names(fs, Path::new(PHP_ROOT))? {
        check_deadline(deadline)?;
        if let Some(version) = version
            .to_str()
            .filter(|name| validate::php_version_name(name).is_ok())
        {
            // Removed versions can leave stale pool files behind.
            plan.compare_directory(
                fs,
                &pool_directory(version),
                ConfigKind::Pool,
                &mut desired,
                deadline,
            )?;
        }
    }
    if !plan.delete.is_empty() {
        let rendered_vhosts = plan
            .changed_vhosts
            .iter()
            .map(|(path, contents)| (path.as_path(), contents.as_str()))
            .chain(desired.files.iter().filter_map(|(path, file)| {
                file.vhost_owner
                    .is_some()
                    .then_some((path.as_path(), file.contents.as_str()))
            }))
            .collect();
        nginx::check_includes(
            fs,
            &plan.retained_vhosts,
            &rendered_vhosts,
            &plan.delete,
            deadline,
        )?;
    }
    check_deadline(deadline)?;
    Ok(json!({
        "create": desired.files.into_keys().collect::<Vec<_>>(),
        "change": plan.change,
        "delete": plan.delete,
        "unmanaged": plan.unmanaged,
    }))
}

impl Plan {
    fn compare_directory(
        &mut self,
        fs: &FsRoot,
        directory: &Path,
        kind: ConfigKind,
        desired: &mut Desired<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let marker = match kind {
            ConfigKind::Vhost => MANAGED_MARKER,
            ConfigKind::Pool => POOL_MARKER,
        };
        for name in config_names(fs, directory)? {
            check_deadline(deadline)?;
            let path = directory.join(&name);
            let extension = path.extension().and_then(|ext| ext.to_str());
            if !matches!(extension, Some("conf" | "off"))
                || (matches!(kind, ConfigKind::Pool)
                    && !name.as_encoded_bytes().starts_with(b"lp-"))
            {
                continue;
            }
            let mut file = match fs.open_trusted_file(&path, 0o022) {
                Ok(file) => Some(BufReader::new(file)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
                    ) || matches!(
                        error.raw_os_error(),
                        Some(nix::libc::ELOOP | nix::libc::ENXIO)
                    ) =>
                {
                    None
                }
                Err(error) => return Err(fs_error(error)),
            };
            let candidate = desired.files.remove(&path);
            if let Some(file) = &mut file
                && path.to_str().is_some()
            {
                let header = file.fill_buf().map_err(fs_error)?;
                // Legacy ownership is sufficient only at an expected path for that account.
                if header.starts_with(marker)
                    || candidate
                        .as_ref()
                        .and_then(|candidate| candidate.vhost_owner)
                        .is_some_and(|user| vhost_owned_by(header, user))
                {
                    match candidate {
                        Some(candidate) => {
                            let contents = candidate.contents.as_bytes();
                            let mut existing = Vec::new();
                            file.take(contents.len() as u64 + 1)
                                .read_to_end(&mut existing)
                                .map_err(fs_error)?;
                            if existing != contents {
                                if candidate.vhost_owner.is_some() {
                                    self.changed_vhosts.insert(path.clone(), candidate.contents);
                                }
                                self.change.push(path);
                            } else if matches!(kind, ConfigKind::Vhost) && extension == Some("conf")
                            {
                                self.retained_vhosts.push(path);
                            }
                        }
                        None => self.delete.push(path),
                    }
                    continue;
                }
            }

            let live_account_pool = matches!(kind, ConfigKind::Pool)
                && name
                    .to_str()
                    .and_then(|name| name.strip_prefix("lp-"))
                    .and_then(|name| name.strip_suffix(".conf"))
                    .is_some_and(|user| desired.pool_users.contains(user));
            if candidate.is_some() || live_account_pool {
                return Err(unmanaged_conflict(&path));
            }
            if matches!(kind, ConfigKind::Vhost) && extension == Some("conf") {
                self.retained_vhosts.push(path.clone());
            }
            if matches!(kind, ConfigKind::Vhost)
                && !desired.names.is_empty()
                && let Some(mut file) = file
            {
                let mut contents = Vec::new();
                file.read_to_end(&mut contents).map_err(fs_error)?;
                for name in server_names(&String::from_utf8_lossy(&contents)) {
                    check_deadline(deadline)?;
                    if desired
                        .names
                        .iter()
                        .any(|requested| hosted_names_overlap(&name, requested))
                    {
                        return Err(unmanaged_conflict(&path));
                    }
                }
            }
            self.unmanaged.push(path.display().to_string());
        }
        Ok(())
    }
}

fn config_names(fs: &FsRoot, directory: &Path) -> Result<Vec<std::ffi::OsString>, ResponseError> {
    match fs.protected_names(directory) {
        Ok(names) => Ok(names),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(fs_error(error)),
    }
}

fn unmanaged_conflict(path: &Path) -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        format!(
            "desired configuration conflicts with unmanaged file {}",
            path.display()
        ),
    )
}

fn check_deadline(deadline: Instant) -> Result<(), ResponseError> {
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    Ok(())
}

fn fs_error(error: io::Error) -> ResponseError {
    ResponseError::new(
        ErrorCode::Internal,
        format!("cannot plan configuration rebuild: {error}"),
    )
}
