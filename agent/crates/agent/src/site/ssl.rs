use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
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
use x509_parser::pem::parse_x509_pem;

use super::{
    CONFIG_TIMEOUT, Vhost, agent_owner, alias_target, append_create_marker,
    check_dispatch_deadline, conflict, fs_error, hosted_vhosts, managed_vhost, nginx_command,
    prepare_aliases, read_vhost, server_names, test_nginx, unique_names,
};
use crate::{
    REQUEST_TIMEOUT,
    account::{config_error, ready_account},
    acme::{AcmeError, AcmeIssuer, StagedCertificate},
    config_txn::{ConfigGuard, ConfigTxn, verify_current_nginx_generation},
    fs_root::{FsRoot, Owner},
    operations::{Operations, timed_out},
    templates::{
        RenderedConfig, SiteAttachments, TLS_CERT_FILE, TLS_KEY_FILE, certificate_dir, has_tls,
        render_vhost_with_tls, vhost_path,
    },
};

mod renewal;
pub(crate) use renewal::renew_due;
#[cfg(test)]
pub(super) use renewal::renew_due_with_env;

pub(super) const ACME_ISSUANCE_TIMEOUT: Duration = Duration::from_secs(180);
pub(super) const MAX_CONCURRENT_ORDERS: usize = 4;
const ISSUE_RECEIPT: &str = "issue-receipt";
const CUSTOM_CERTIFICATE: &str = "custom-import";
const PREPARE_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) struct IssuanceReservations {
    names: Mutex<ReservedNames>,
    prepared: Mutex<HashMap<IssueAttempt, PreparedIssue>>,
    slots: Semaphore,
    renewal_batch: tokio::sync::Mutex<()>,
}

type ReservedNames = HashMap<String, Weak<()>>;

#[derive(Eq, Hash, PartialEq)]
struct IssueAttempt {
    user: String,
    domain: String,
    id: String,
}

struct PreparedIssue {
    expires_at: Instant,
    vhosts: Vec<File>,
}

impl Default for IssuanceReservations {
    fn default() -> Self {
        Self {
            names: Mutex::default(),
            prepared: Mutex::default(),
            slots: Semaphore::new(MAX_CONCURRENT_ORDERS),
            renewal_batch: tokio::sync::Mutex::const_new(()),
        }
    }
}

impl IssuanceReservations {
    fn preparations(
        &self,
    ) -> Result<MutexGuard<'_, HashMap<IssueAttempt, PreparedIssue>>, ResponseError> {
        let mut prepared = self.prepared.lock().map_err(|_| {
            ResponseError::new(ErrorCode::Internal, "certificate preparations unavailable")
        })?;
        let now = Instant::now();
        prepared.retain(|_, issue| issue.expires_at > now);
        Ok(prepared)
    }

    pub(crate) fn acquire_slot(&self) -> Result<SemaphorePermit<'_>, ResponseError> {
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

    pub(crate) fn reserve(&self, names: &[String]) -> Result<Arc<()>, ResponseError> {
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
        let (order, attempt) = {
            let guard = lock_config(&ops, preflight_deadline).await?;
            let fs = ops.fs.clone();
            let (site, attempt, installed) = tokio::task::spawn_blocking(move || {
                let (user, domain, id) =
                    validate::ssl_site_params(&params, &fs.system_path("/etc/passwd"), &read_env)?;
                let site = Site::load(&fs, user, &domain)?;
                site.require_unsuspended()?;
                if !site.live {
                    return Err(conflict(
                        "no live vhost matching the account suspension state",
                    ));
                }
                site.validate_names(read_env)?;
                let installed = match id {
                    Some(id) => recovered_certificate(&fs, user, &domain, Some(id))?,
                    None => Value::Null,
                };
                Ok::<_, ResponseError>((site, id.map(str::to_owned), installed))
            })
            .await
            .map_err(|error| fs_error(error.into()))??;
            if let Some(id) = &attempt {
                let prepared = ops
                    .issuance_reservations
                    .preparations()?
                    .remove(&site.attempt(id))
                    .ok_or_else(|| {
                        conflict("certificate issuance was not prepared or was canceled")
                    })?;
                if !site
                    .vhosts_unchanged(&ops.fs, &prepared.vhosts)
                    .map_err(fs_error)?
                {
                    return Err(conflict(
                        "site configuration changed after certificate preparation",
                    ));
                }
            }
            if installed["expires_at"].is_string() {
                return Ok(installed);
            }
            let slot = ops.issuance_reservations.acquire_slot()?;
            let order = Order::prepare(&ops, &guard, site, None, slot, preflight_deadline).await?;
            (order, attempt)
        };
        let expires_at = order.install(&ops, attempt).await?;
        Ok(json!({"expires_at": expires_at}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

pub(crate) async fn prepare_issue(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    prepare_issue_with_env(ops, params, deadline, |key| env::var(key)).await
}

pub(super) async fn prepare_issue_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Value, ResponseError> {
    let (user, domain, id) = validated_target(ops, params, read_env).await?;
    let id = id.ok_or_else(|| ResponseError::new(ErrorCode::Validation, "attempt_id required"))?;
    let _guard = lock_config(ops, deadline).await?;
    let fs = ops.fs.clone();
    let (attempt, vhosts) = tokio::task::spawn_blocking(move || {
        let site = Site::load(&fs, &user, &domain)?;
        site.require_unsuspended()?;
        let vhosts = site.open_vhosts(&fs).map_err(fs_error)?;
        Ok::<_, ResponseError>((site.attempt(&id), vhosts))
    })
    .await
    .map_err(|error| fs_error(error.into()))??;
    ops.issuance_reservations.preparations()?.insert(
        attempt,
        PreparedIssue {
            expires_at: Instant::now() + PREPARE_TIMEOUT,
            vhosts,
        },
    );
    Ok(Value::Null)
}

pub(crate) async fn recover_issue(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    recover_issue_with_env(ops, params, deadline, |key| env::var(key)).await
}

pub(super) async fn recover_issue_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Value, ResponseError> {
    let (user, domain, id) = validated_target(ops, params, read_env).await?;
    let _guard = lock_config(ops, deadline).await?;
    ops.issuance_reservations
        .check_available([domain.as_str()])?;
    if let Some(id) = &id {
        // Cancel a prepared request that has yet to acquire the config lock.
        // A running order holds its reservation until installation settles.
        ops.issuance_reservations
            .preparations()?
            .remove(&IssueAttempt {
                user: user.clone(),
                domain: domain.clone(),
                id: id.clone(),
            });
    }
    let fs = ops.fs.clone();
    tokio::task::spawn_blocking(move || recovered_certificate(&fs, &user, &domain, id.as_deref()))
        .await
        .map_err(|error| fs_error(error.into()))?
}

async fn validated_target(
    ops: &Operations,
    params: &Map<String, Value>,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<(String, String, Option<String>), ResponseError> {
    let fs = ops.fs.clone();
    let params = params.clone();
    tokio::task::spawn_blocking(move || {
        let (user, domain, id) =
            validate::ssl_site_params(&params, &fs.system_path("/etc/passwd"), read_env)?;
        Ok((user.to_owned(), domain, id.map(str::to_owned)))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

fn recovered_certificate(
    fs: &FsRoot,
    user: &str,
    domain: &str,
    id: Option<&str>,
) -> Result<Value, ResponseError> {
    let absent = || json!({"expires_at": null});
    let directory = certificate_dir(domain);
    if let Some(id) = id {
        let path = directory.join(ISSUE_RECEIPT);
        let file = match fs.open_trusted_file(&path, 0o077) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(absent()),
            Err(error) => return Err(fs_error(error)),
        };
        let mut receipt = String::new();
        file.take(128)
            .read_to_string(&mut receipt)
            .map_err(fs_error)?;
        if receipt != format!("{user}:{id}") {
            return Ok(absent());
        }
    }
    let site = match Site::load(fs, user, domain) {
        Ok(site) => site,
        Err(error) if matches!(error.code, ErrorCode::NotFound) => return Ok(absent()),
        Err(error) => return Err(error),
    };
    if !has_tls(fs, &directory).map_err(fs_error)? {
        return Ok(absent());
    }
    let path = vhost_path(domain);
    let path = if site.suspended || !site.live {
        path.with_extension("off")
    } else {
        path
    };
    let mut vhost = String::new();
    fs.open_trusted_file(&path, 0o022)
        .and_then(|mut file| file.read_to_string(&mut vhost))
        .map_err(fs_error)?;
    if !vhost_uses_certificate(&vhost, &directory) {
        return Ok(absent());
    }
    let expires_at = installed_expiry(fs, domain)?
        .map(format_expiry)
        .transpose()?;
    let mut result = json!({"expires_at": expires_at});
    if id.is_none() && expires_at.is_some() {
        // Legacy jobs have no receipt. Let the API reject a certificate
        // whose installation predates the job.
        let written = fs
            .open_trusted_file(&directory.join(TLS_CERT_FILE), 0o022)
            .and_then(|file| file.metadata()?.modified())
            .map_err(fs_error)?;
        result["installed_at"] = json!(format_expiry(written.into())?);
    }
    Ok(result)
}

fn vhost_uses_certificate(vhost: &str, directory: &Path) -> bool {
    [
        ("ssl_certificate", TLS_CERT_FILE),
        ("ssl_certificate_key", TLS_KEY_FILE),
    ]
    .into_iter()
    .all(|(directive, name)| {
        let expected = format!("{directive} {};", directory.join(name).display());
        vhost.lines().any(|line| line.trim() == expected)
    })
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
    Config {
        txn: Option<Box<ConfigTxn>>,
        expires_at: Option<String>,
    },
}

pub(super) async fn set_aliases_with_env(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Send + 'static,
) -> Result<Value, ResponseError> {
    let ops = ops.clone();
    let mut params = params.clone();
    let dispatch_deadline = validate::take_dispatch_deadline(&mut params)?;
    tokio::spawn(async move {
        let guard = lock_config(&ops, deadline).await?;
        check_dispatch_deadline(dispatch_deadline)?;
        let fs = ops.fs.clone();
        let reservations = ops.issuance_reservations.clone();
        let (aliases, pointers, replace_pointers, reissue) =
            tokio::task::spawn_blocking(move || {
                let validate::SiteSetAliasesParams {
                    user,
                    domain,
                    aliases,
                    pointers,
                    allow_reissue,
                } = validate::site_set_aliases_params(
                    &params,
                    &fs.system_path("/etc/passwd"),
                    read_env,
                )?;
                let vhosts = hosted_vhosts(&fs, deadline, None)?;
                let (owner, suspended, normal, page) =
                    alias_target(&fs, &vhosts, user, &domain, &aliases, pointers.as_deref())?;
                let replace_pointers = pointers.is_some();
                let pointers = pointers.unwrap_or_else(|| normal.attachments().pointers.to_vec());
                let attachments = SiteAttachments {
                    aliases: &aliases,
                    pointers: &pointers,
                };
                let old = normal.attachments();
                let old_names = old.names().collect::<HashSet<_>>();
                // The installed certificate still covers the remaining names after a removal.
                let adds_names = attachments.names().any(|name| !old_names.contains(name));
                let needs_certificate =
                    adds_names && has_tls(&fs, &certificate_dir(&domain)).map_err(fs_error)?;
                let reissue = if needs_certificate {
                    if !allow_reissue {
                        return Err(conflict("domain edit requires a certificate order"));
                    }
                    AliasUpdate::Reissue(Site::from_vhost(user, owner, suspended, normal, page)?)
                } else {
                    reservations.check_available(
                        attachments
                            .names()
                            .filter(|name| !old_names.contains(*name))
                            .map(String::as_str),
                    )?;
                    AliasUpdate::Config {
                        txn: prepare_aliases(&fs, user, &domain, attachments, normal, page)?
                            .map(Box::new),
                        expires_at: if replace_pointers {
                            reported_expiry(&fs, &domain)?
                        } else {
                            None
                        },
                    }
                };
                Ok::<_, ResponseError>((aliases, pointers, replace_pointers, reissue))
            })
            .await
            .map_err(|error| fs_error(error.into()))??;
        let mut result = json!({"aliases": aliases});
        if replace_pointers {
            result["pointers"] = json!(pointers);
        }
        match reissue {
            AliasUpdate::Reissue(site) => {
                let slot = ops.issuance_reservations.acquire_slot()?;
                let attachments = SiteAttachments {
                    aliases: &aliases,
                    pointers: &pointers,
                };
                let order =
                    Order::prepare(&ops, &guard, site, Some(attachments), slot, deadline).await?;
                // nginx's default HTTP vhost serves the shared challenge
                // directory for the new names until the change is committed.
                drop(guard);
                let expires_at = order.install(&ops, None).await?;
                if replace_pointers {
                    result["expires_at"] = json!(expires_at);
                }
            }
            AliasUpdate::Config { txn, expires_at } => {
                if let Some(txn) = txn {
                    txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                        .await
                        .map_err(config_error)?;
                }
                if let Some(expires_at) = expires_at {
                    result["expires_at"] = json!(expires_at);
                }
            }
        }
        Ok(result)
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

async fn lock_config(ops: &Operations, deadline: Instant) -> Result<ConfigGuard, ResponseError> {
    ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

pub(crate) async fn install_cpanel(
    ops: &Operations,
    input: &validate::cpanel::Service,
    bundle: zeroize::Zeroizing<String>,
    deadline: Instant,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Value, ResponseError> {
    let (user, domain) = (input.user.as_str(), input.domain.as_str());
    let guard = lock_config(ops, deadline).await?;
    let site = Site::load(&ops.fs, user, domain)?;
    site.require_unsuspended()?;
    if site.owner.uid != input.account_uid {
        return Err(conflict("hosting account identity changed"));
    }
    site.validate_names(read_env)?;
    ops.issuance_reservations
        .check_available(site.names.iter().map(String::as_str))?;
    let directory = certificate_dir(domain);
    let marker = directory.join(CUSTOM_CERTIFICATE);
    let identity = format!("{}:{}", input.account_uid, input.digest);
    let recovered = match ops.fs.open_trusted_file(&marker, 0o077) {
        Ok(file) => {
            let mut receipt = String::new();
            file.take(128)
                .read_to_string(&mut receipt)
                .map_err(fs_error)?;
            if receipt != identity {
                return Err(conflict("the site already has a custom certificate"));
            }
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(fs_error(error)),
    };
    if !recovered && has_tls(&ops.fs, &directory).map_err(fs_error)? {
        return Err(conflict("the site already has a certificate"));
    }
    let material = crate::backup::cpanel::services::tls::validate(
        &bundle,
        &site.names,
        &crate::backup::cpanel::services::tls::system_roots(&ops.fs),
    )
    .map_err(|()| {
        ResponseError::new(
            ErrorCode::Validation,
            "cPanel certificate, key or chain to a system trust root is invalid for this site",
        )
    })?;
    if recovered {
        return recovered_certificate(&ops.fs, user, domain, None);
    }
    let staged = ops
        .fs
        .stage_acme_certificate(
            material.certificate.as_bytes(),
            material.key.as_bytes(),
            material.expires_at,
        )
        .map_err(fs_error)?;
    let expires_at = format_expiry(material.expires_at)?;
    let txn = site.prepare_install(
        &ops.fs,
        site.attachments(),
        staged,
        None,
        Some(identity),
        deadline,
    )?;
    txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    Ok(json!({"expires_at": expires_at}))
}

struct Order<'a> {
    site: Site,
    names: Vec<String>,
    aliases_end: usize,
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
        attachments: Option<SiteAttachments<'_>>,
        slot: SemaphorePermit<'a>,
        deadline: Instant,
    ) -> Result<Self, ResponseError> {
        site.require_unsuspended()?;
        let attachments = attachments.unwrap_or_else(|| site.attachments());
        let aliases_end = 1 + attachments.aliases.len();
        let names = std::iter::once(&site.names[0])
            .chain(attachments.names())
            .cloned()
            .collect::<Vec<_>>();
        let issuer = ops
            .acme
            .as_ref()
            .map_err(|error| acme_error(error))?
            .clone();
        issuer.check_name_count(names.len())?;
        let reservation = ops.issuance_reservations.reserve(&names)?;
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
            aliases_end,
            vhosts,
            issuer,
            _reservation: reservation,
            _slot: slot,
        })
    }

    async fn install(
        self,
        ops: &Operations,
        attempt: Option<String>,
    ) -> Result<String, ResponseError> {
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
        let expires_at = format_expiry(staged.expires_at)?;
        let install_fs = ops.fs.clone();
        let Self {
            site,
            names,
            aliases_end,
            vhosts,
            _reservation,
            _slot,
            ..
        } = self;
        let txn = tokio::task::spawn_blocking(move || {
            let user = &site.user;
            let domain = &site.names[0];
            let attachments = SiteAttachments {
                aliases: &names[1..aliases_end],
                pointers: &names[aliases_end..],
            };
            let current = if names != site.names || aliases_end != site.aliases_end {
                let existing = hosted_vhosts(&install_fs, deadline, None)?;
                let (owner, suspended, normal, page) = alias_target(
                    &install_fs,
                    &existing,
                    user,
                    domain,
                    attachments.aliases,
                    Some(attachments.pointers),
                )?;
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
            current.prepare_install(&install_fs, attachments, staged, attempt, None, deadline)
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
    aliases_end: usize,
    create_request: Option<String>,
    traffic_id: Option<String>,
    suspended: bool,
    live: bool,
}

impl Site {
    fn attachments(&self) -> SiteAttachments<'_> {
        SiteAttachments {
            aliases: &self.names[1..self.aliases_end],
            pointers: &self.names[self.aliases_end..],
        }
    }

    fn require_unsuspended(&self) -> Result<(), ResponseError> {
        if self.suspended {
            return Err(conflict("certificate issuance requires an active account"));
        }
        Ok(())
    }

    fn attempt(&self, id: &str) -> IssueAttempt {
        IssueAttempt {
            user: self.user.clone(),
            domain: self.names[0].clone(),
            id: id.to_owned(),
        }
    }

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
            aliases_end: normal.aliases_end,
            create_request: normal.create_request.clone(),
            traffic_id: normal.traffic_id.clone(),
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
        let current_vhosts = self.open_vhosts(fs)?;
        if issued_vhosts.len() != current_vhosts.len() {
            return Ok(false);
        }
        for (issued, current) in issued_vhosts.iter().zip(current_vhosts) {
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
        let mut vhost = render_vhost_with_tls(
            fs,
            &self.user,
            domain,
            self.attachments(),
            self.suspended,
            has_tls,
        )?;
        if !self.suspended {
            crate::traffic::preserve_logging(
                fs,
                &mut vhost.contents,
                domain,
                self.traffic_id.as_deref(),
            )?;
            append_create_marker(&mut vhost.contents, self.create_request.as_deref());
        }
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
        attachments: SiteAttachments<'_>,
        staged: StagedCertificate,
        attempt: Option<String>,
        custom: Option<String>,
        deadline: Instant,
    ) -> Result<ConfigTxn, ResponseError> {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let domain = &self.names[0];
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
        if let Some(id) = attempt {
            txn.stage(
                directory.join(ISSUE_RECEIPT),
                format!("{}:{id}", self.user),
                0o600,
                agent_owner(),
            )
            .map_err(fs_error)?;
        }
        let marker = directory.join(CUSTOM_CERTIFICATE);
        if let Some(receipt) = custom {
            txn.stage(&marker, receipt, 0o600, agent_owner())
                .map_err(fs_error)?;
        } else if fs.path_exists(&marker).map_err(fs_error)? {
            txn.stage_removal(&marker).map_err(fs_error)?;
        }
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
            let mut live =
                render_vhost_with_tls(fs, &self.user, domain, attachments, self.suspended, true)?;
            if !self.suspended {
                crate::traffic::preserve_logging(
                    fs,
                    &mut live.contents,
                    domain,
                    self.traffic_id.as_deref(),
                )?;
                append_create_marker(&mut live.contents, self.create_request.as_deref());
            }
            paths.push(stage_vhost(&mut txn, live)?);
        }
        if self.suspended || !self.live {
            let mut saved =
                render_vhost_with_tls(fs, &self.user, domain, attachments, false, true)?;
            crate::traffic::preserve_logging(
                fs,
                &mut saved.contents,
                domain,
                self.traffic_id.as_deref(),
            )?;
            append_create_marker(&mut saved.contents, self.create_request.as_deref());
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

fn format_expiry(expiry: OffsetDateTime) -> Result<String, ResponseError> {
    expiry.format(&Rfc3339).map_err(|error| {
        ResponseError::new(
            ErrorCode::Internal,
            format!("invalid certificate expiry: {error}"),
        )
    })
}

pub(super) fn reported_expiry(fs: &FsRoot, domain: &str) -> Result<Option<String>, ResponseError> {
    // Expiry is supplemental to the vhost receipt. Renewal reports invalid certificates.
    if !matches!(has_tls(fs, &certificate_dir(domain)), Ok(true)) {
        return Ok(None);
    }
    installed_expiry(fs, domain)
        .ok()
        .flatten()
        .map(format_expiry)
        .transpose()
}

fn installed_expiry(fs: &FsRoot, domain: &str) -> Result<Option<OffsetDateTime>, ResponseError> {
    let path = certificate_dir(domain).join(TLS_CERT_FILE);
    let file = match fs.open_trusted_file(&path, 0o022) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    // The leaf is the first PEM block in the installed fullchain.
    let mut bytes = Vec::new();
    file.take(64 * 1024)
        .read_to_end(&mut bytes)
        .map_err(fs_error)?;
    let invalid = || {
        ResponseError::new(
            ErrorCode::Internal,
            "cannot read installed certificate expiry",
        )
    };
    let (_, pem) = parse_x509_pem(&bytes).map_err(|_| invalid())?;
    if pem.label != "CERTIFICATE" {
        return Err(invalid());
    }
    let leaf = pem.parse_x509().map_err(|_| invalid())?;
    Ok(Some(leaf.validity().not_after.to_datetime()))
}

pub(super) fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    domain: &str,
    dependencies: &mut Vec<PathBuf>,
) -> Result<(), ResponseError> {
    let directory = certificate_dir(domain);
    for name in [
        TLS_CERT_FILE,
        TLS_KEY_FILE,
        ISSUE_RECEIPT,
        CUSTOM_CERTIFICATE,
    ] {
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
        // ACME problem details can include arbitrary text from the issuer.
        AcmeError::Protocol(_) => {
            return ResponseError::new(ErrorCode::CommandFailed, "ACME request failed");
        }
        _ => ErrorCode::CommandFailed,
    };
    ResponseError::new(code, error.to_string())
}
