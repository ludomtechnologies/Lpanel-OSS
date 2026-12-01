use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde_json::{Map, Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::Instant,
};

use super::{
    CONFIG_TIMEOUT, Vhost, agent_owner, alias_target, conflict, fs_error, hosted_vhosts,
    managed_vhost, nginx_command, prepare_aliases, read_vhost, server_names, test_nginx,
    unique_names,
};
use crate::{
    REQUEST_TIMEOUT,
    account::{config_error, ready_account},
    acme::{AcmeError, AcmeIssuer, StagedCertificate},
    config_txn::{ConfigGuard, ConfigTxn, verify_current_nginx_generation},
    fs_root::{FsRoot, Owner},
    operations::{Operations, timed_out},
    templates::{
        RenderedConfig, TLS_CERT_FILE, TLS_KEY_FILE, certificate_dir, has_tls,
        render_vhost_with_tls, vhost_path,
    },
};

mod renewal;
pub(crate) use renewal::renew_due;
#[cfg(test)]
pub(super) use renewal::renew_due_with_env;

pub(super) const ACME_ISSUANCE_TIMEOUT: Duration = Duration::from_secs(180);
pub(super) const MAX_CONCURRENT_ORDERS: usize = 4;

pub(crate) struct IssuanceReservations {
    names: Mutex<ReservedNames>,
    slots: Semaphore,
}

type ReservedNames = HashMap<String, Weak<()>>;

impl Default for IssuanceReservations {
    fn default() -> Self {
        Self {
            names: Mutex::default(),
            slots: Semaphore::new(MAX_CONCURRENT_ORDERS),
        }
    }
}

impl IssuanceReservations {
    fn acquire_slot(&self) -> Result<SemaphorePermit<'_>, ResponseError> {
        self.slots
            .try_acquire()
            .map_err(|_| conflict("certificate issuance is busy; retry later"))
    }

    // The caller holds the configuration lock through the name check and
    // any subsequent reservation or configuration change.
    pub(crate) fn check_available<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), ResponseError> {
        let reservations = self.lock()?;
        Self::check_names(&reservations, names)
    }

    fn reserve(&self, names: &[String]) -> Result<Arc<()>, ResponseError> {
        let mut reservations = self.lock()?;
        Self::check_names(&reservations, names.iter().map(String::as_str))?;
        reservations.retain(|_, reservation| reservation.strong_count() > 0);
        let reservation = Arc::new(());
        let pending = Arc::downgrade(&reservation);
        reservations.extend(names.iter().cloned().map(|name| (name, pending.clone())));
        Ok(reservation)
    }

    fn lock(&self) -> Result<MutexGuard<'_, ReservedNames>, ResponseError> {
        self.names.lock().map_err(|_| {
            ResponseError::new(ErrorCode::Internal, "certificate reservations unavailable")
        })
    }

    fn check_names<'a>(
        reservations: &ReservedNames,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), ResponseError> {
        if names.into_iter().any(|name| {
            reservations
                .get(name)
                .is_some_and(|reservation| reservation.strong_count() > 0)
        }) {
            return Err(conflict(
                "domain or alias is reserved by an in-progress certificate order",
            ));
        }
        Ok(())
    }
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    dispatch_with_env(ops, params, deadline, |key| env::var(key)).await
}

pub(super) async fn dispatch_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    preflight_deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Value, ResponseError> {
    let ops = ops.clone();
    let params = params.clone();
    tokio::spawn(async move {
        let slot = ops.issuance_reservations.acquire_slot()?;
        let order = {
            let guard = lock_config(&ops, preflight_deadline).await?;
            let fs = ops.fs.clone();
            let site = tokio::task::spawn_blocking(move || {
                let (user, domain) =
                    validate::ssl_issue_params(&params, &fs.system_path("/etc/passwd"), &read_env)?;
                let site = Site::load(&fs, user, &domain)?;
                if !site.live {
                    return Err(conflict(
                        "no live vhost matching the account suspension state",
                    ));
                }
                site.validate_names(read_env)?;
                Ok::<_, ResponseError>(site)
            })
            .await
            .map_err(|error| fs_error(error.into()))??;
            Order::prepare(&ops, &guard, site, None, slot, preflight_deadline).await?
        };
        let expires_at = order.install(&ops).await?;
        Ok(json!({"expires_at": expires_at}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

pub(crate) async fn set_aliases(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    set_aliases_with_env(ops, params, deadline, |key| env::var(key)).await
}

enum AliasUpdate {
    Reissue(Site),
    Config(Box<ConfigTxn>),
}

pub(super) async fn set_aliases_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Value, ResponseError> {
    let ops = ops.clone();
    let params = params.clone();
    tokio::spawn(async move {
        let guard = lock_config(&ops, deadline).await?;
        let fs = ops.fs.clone();
        let reservations = ops.issuance_reservations.clone();
        let (aliases, reissue) = tokio::task::spawn_blocking(move || {
            let (user, domain, aliases) = validate::site_set_aliases_params(
                &params,
                &fs.system_path("/etc/passwd"),
                read_env,
            )?;
            let vhosts = hosted_vhosts(&fs, deadline, None)?;
            let (owner, suspended, normal, page) =
                alias_target(&fs, &vhosts, user, &domain, &aliases)?;
            let old_aliases = normal.names[1..].iter().collect::<HashSet<_>>();
            let names_changed = old_aliases != aliases.iter().collect();
            let reissue =
                if names_changed && has_tls(&fs, &certificate_dir(&domain)).map_err(fs_error)? {
                    AliasUpdate::Reissue(Site::from_vhost(user, owner, suspended, normal, page)?)
                } else {
                    reservations.check_available(
                        aliases
                            .iter()
                            .filter(|alias| !old_aliases.contains(*alias))
                            .map(String::as_str),
                    )?;
                    AliasUpdate::Config(Box::new(prepare_aliases(
                        &fs, user, &domain, &aliases, normal, page,
                    )?))
                };
            Ok::<_, ResponseError>((aliases, reissue))
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        match reissue {
            AliasUpdate::Reissue(site) => {
                let slot = ops.issuance_reservations.acquire_slot()?;
                let order =
                    Order::prepare(&ops, &guard, site, Some(&aliases), slot, deadline).await?;
                // nginx's default HTTP vhost serves the shared challenge
                // directory for the new names until the change is committed.
                drop(guard);
                order.install(&ops).await?;
            }
            AliasUpdate::Config(txn) => {
                txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            }
        }
        Ok(json!({"aliases": aliases}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

async fn lock_config(ops: &Operations, deadline: Instant) -> Result<ConfigGuard, ResponseError> {
    ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

struct Order<'a> {
    site: Site,
    names: Vec<String>,
    vhosts: Vec<File>,
    issuer: Arc<dyn AcmeIssuer>,
    _reservation: Arc<()>,
    _slot: SemaphorePermit<'a>,
}

impl<'a> Order<'a> {
    async fn prepare(
        ops: &Operations,
        guard: &ConfigGuard,
        site: Site,
        aliases: Option<&[String]>,
        slot: SemaphorePermit<'a>,
        deadline: Instant,
    ) -> Result<Self, ResponseError> {
        let names = std::iter::once(&site.names[0])
            .chain(aliases.unwrap_or(&site.names[1..]))
            .cloned()
            .collect::<Vec<_>>();
        let reservation = ops.issuance_reservations.reserve(&names)?;
        let issuer = ops
            .acme
            .as_ref()
            .map_err(|error| acme_error(error))?
            .clone();
        let fs = ops.fs.clone();
        let (site, webroot_update) = tokio::task::spawn_blocking(move || {
            let update = if site.live {
                site.prepare_webroot(&fs)?
            } else {
                None
            };
            Ok::<_, ResponseError>((site, update))
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        if let Some(txn) = webroot_update {
            txn.apply_locked(guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
        } else {
            verify_current_nginx_generation(&ops.fs, deadline.min(Instant::now() + CONFIG_TIMEOUT))
                .await
                .map_err(config_error)?;
        }
        let vhosts = site.open_vhosts(&ops.fs).map_err(fs_error)?;
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        Ok(Self {
            site,
            names,
            vhosts,
            issuer,
            _reservation: reservation,
            _slot: slot,
        })
    }

    async fn install(self, ops: &Operations) -> Result<String, ResponseError> {
        // CA validation and polling run outside the configuration locks. Start
        // the install budget after issuance so even a slow order can be applied.
        let staged = self
            .issuer
            .issue(&self.names, Instant::now() + ACME_ISSUANCE_TIMEOUT)
            .await
            .map_err(|error| acme_error(&error))?;
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let guard = lock_config(ops, deadline).await?;
        if staged.expires_at <= OffsetDateTime::now_utc() {
            return Err(ResponseError::new(
                ErrorCode::CommandFailed,
                "ACME server returned an expired certificate",
            ));
        }
        let expires_at = staged.expires_at.format(&Rfc3339).map_err(|error| {
            ResponseError::new(
                ErrorCode::Internal,
                format!("invalid certificate expiry: {error}"),
            )
        })?;
        let install_fs = ops.fs.clone();
        let Self {
            site,
            names,
            vhosts,
            _reservation,
            _slot,
            ..
        } = self;
        let txn = tokio::task::spawn_blocking(move || {
            let user = &site.user;
            let domain = &site.names[0];
            let aliases = (names != site.names).then_some(&names[1..]);
            let current = if let Some(aliases) = aliases {
                let existing = hosted_vhosts(&install_fs, deadline, None)?;
                let (owner, suspended, normal, page) =
                    alias_target(&install_fs, &existing, user, domain, aliases)?;
                Site::from_vhost(user, owner, suspended, normal, page)?
            } else {
                Site::load(&install_fs, user, domain)?
            };
            if site != current
                || !current
                    .vhosts_unchanged(&install_fs, &vhosts)
                    .map_err(fs_error)?
            {
                return Err(conflict(
                    "site configuration changed during certificate issuance",
                ));
            }
            current.prepare_install(&install_fs, aliases, staged, deadline)
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        Ok(expires_at)
    }
}

#[derive(PartialEq, Eq)]
struct Site {
    user: String,
    owner: Owner,
    names: Vec<String>,
    suspended: bool,
    live: bool,
}

impl Site {
    fn load(fs: &FsRoot, user: &str, domain: &str) -> Result<Self, ResponseError> {
        let (owner, suspended) = ready_account(fs, user)?;
        let live = vhost_path(domain);
        let mut vhosts = Vec::new();
        for path in [live.with_extension("off"), live] {
            match fs.open_trusted_file(&path, 0o022) {
                Ok(file) => vhosts.push(read_vhost(file, path, Some(user))?),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(fs_error(error)),
            }
        }
        let (normal, page) = managed_vhost(&vhosts, user, domain)?;
        Self::from_vhost(user, owner, suspended, normal, page)
    }

    fn from_vhost(
        user: &str,
        owner: Owner,
        suspended: bool,
        normal: &Vhost,
        page: Option<&Vhost>,
    ) -> Result<Self, ResponseError> {
        if page.is_some() != suspended {
            return Err(conflict(
                "no live vhost matching the account suspension state",
            ));
        }
        for name in &normal.names {
            if validate::normalize_domain(name)? != *name {
                return Err(conflict("managed site has noncanonical server names"));
            }
        }
        unique_names(normal.names.iter().map(String::as_str))?;
        Ok(Self {
            user: user.to_owned(),
            owner,
            names: normal.names.clone(),
            suspended,
            live: page.is_some() || normal.path == vhost_path(&normal.names[0]),
        })
    }

    fn validate_names(
        &self,
        read_env: impl Fn(&str) -> Result<String, env::VarError>,
    ) -> Result<(), ResponseError> {
        for name in &self.names {
            validate::domain_with_env(name, &read_env)?;
        }
        Ok(())
    }

    fn open_vhosts(&self, fs: &FsRoot) -> io::Result<Vec<File>> {
        let live = vhost_path(&self.names[0]);
        let mut files = Vec::new();
        if self.live {
            files.push(fs.open_trusted_file(&live, 0o022)?);
        }
        if self.suspended || !self.live {
            files.push(fs.open_trusted_file(&live.with_extension("off"), 0o022)?);
        }
        Ok(files)
    }

    fn vhosts_unchanged(&self, fs: &FsRoot, issued_vhosts: &[File]) -> io::Result<bool> {
        // Keep the original files open across the order so a deleted site's
        // inode cannot be reused by a replacement with the same owner and names.
        for (issued, current) in issued_vhosts.iter().zip(self.open_vhosts(fs)?) {
            let issued = issued.metadata()?;
            let current = current.metadata()?;
            if (issued.dev(), issued.ino()) != (current.dev(), current.ino()) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn prepare_webroot(&self, fs: &FsRoot) -> Result<Option<ConfigTxn>, ResponseError> {
        let domain = &self.names[0];
        let mut previous = String::new();
        fs.open_trusted_file(&vhost_path(domain), 0o022)
            .and_then(|mut file| file.read_to_string(&mut previous))
            .map_err(fs_error)?;
        // Preserve the configured TLS state during the webroot migration.
        let has_tls = previous
            .lines()
            .any(|line| line.split_whitespace().next() == Some("ssl_certificate"));
        let vhost = render_vhost_with_tls(
            &self.user,
            domain,
            &self.names[1..],
            self.suspended,
            has_tls,
        )?;
        if previous == vhost.contents {
            return Ok(None);
        }
        // Verify the running generation before publishing any challenge files.
        let mut txn = ConfigTxn::new(fs.clone());
        let path = stage_vhost(&mut txn, vhost)?;
        apply_nginx(&mut txn, [path])?;
        Ok(Some(txn))
    }

    fn prepare_install(
        &self,
        fs: &FsRoot,
        aliases: Option<&[String]>,
        staged: StagedCertificate,
        deadline: Instant,
    ) -> Result<ConfigTxn, ResponseError> {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let domain = &self.names[0];
        let aliases = aliases.unwrap_or(&self.names[1..]);
        let directory = certificate_dir(domain);
        fs.durable_protected_directory(&directory)
            .map_err(fs_error)?;
        let cert_path = directory.join(TLS_CERT_FILE);
        let key_path = directory.join(TLS_KEY_FILE);
        let mut chain = Vec::new();
        staged
            .open_fullchain()
            .and_then(|mut file| file.read_to_end(&mut chain))
            .map_err(fs_error)?;
        let mut txn = ConfigTxn::new(fs.clone());
        txn.stage(&cert_path, chain, 0o644, agent_owner())
            .map_err(fs_error)?;
        txn.stage_rendered(
            &key_path,
            move |_| {
                let mut key = Vec::new();
                staged.open_private_key()?.read_to_end(&mut key)?;
                Ok(key)
            },
            0o600,
            agent_owner(),
        )
        .map_err(fs_error)?;
        let mut paths = vec![cert_path, key_path];
        if self.live {
            let live = render_vhost_with_tls(&self.user, domain, aliases, self.suspended, true)?;
            paths.push(stage_vhost(&mut txn, live)?);
        }
        if self.suspended || !self.live {
            let mut saved = render_vhost_with_tls(&self.user, domain, aliases, false, true)?;
            saved.path.set_extension("off");
            txn.stage_saved_vhost_with_live_dependencies(
                &saved.path,
                saved.contents,
                0o644,
                agent_owner(),
            )
            .map_err(fs_error)?;
            paths.push(saved.path);
        }
        apply_nginx(&mut txn, paths)?;
        Ok(txn)
    }
}

fn stage_vhost(txn: &mut ConfigTxn, vhost: RenderedConfig) -> Result<PathBuf, ResponseError> {
    txn.stage(&vhost.path, vhost.contents, 0o644, agent_owner())
        .map_err(fs_error)?;
    Ok(vhost.path)
}

fn apply_nginx(
    txn: &mut ConfigTxn,
    paths: impl IntoIterator<Item = PathBuf>,
) -> Result<(), ResponseError> {
    txn.require_active_services();
    test_nginx(txn);
    txn.reload_for(nginx_command("reload"), paths)
        .map_err(fs_error)
}

pub(super) fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    domain: &str,
    dependencies: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    let directory = certificate_dir(domain);
    for name in [TLS_CERT_FILE, TLS_KEY_FILE] {
        let path = directory.join(name);
        match fs.path_exists(&path) {
            Ok(true) => {
                txn.stage_removal(&path).map_err(fs_error)?;
                dependencies.push(path);
            }
            Ok(false) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(())
}

pub(crate) fn stage_account_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    owned_vhosts: &[PathBuf],
    dependencies: &mut Vec<PathBuf>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut domains = HashSet::new();
    for path in owned_vhosts {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let mut bytes = Vec::new();
        fs.open_trusted_file(path, 0o022)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(fs_error)?;
        if let Some(domain) = server_names(&String::from_utf8_lossy(&bytes))
            .into_iter()
            .next()
            && validate::normalize_domain(&domain).as_ref().ok() == Some(&domain)
            && vhost_path(&domain) == path.with_extension("conf")
            && domains.insert(domain.clone())
        {
            stage_removal(fs, txn, &domain, dependencies)?;
        }
    }
    Ok(())
}

fn acme_error(error: &AcmeError) -> ResponseError {
    let code = match error {
        AcmeError::Timeout => return timed_out(),
        AcmeError::Directory | AcmeError::Io(_) | AcmeError::Csr(_) => ErrorCode::Internal,
        AcmeError::Names(_) => ErrorCode::Validation,
        _ => ErrorCode::CommandFailed,
    };
    ResponseError::new(code, error.to_string())
}
