use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde_json::{Map, Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::Instant;

use super::{
    CONFIG_TIMEOUT, agent_owner, conflict, fs_error, hosted_vhosts, managed_vhost, nginx_command,
    server_names, test_nginx, unique_names,
};
use crate::{
    REQUEST_TIMEOUT,
    account::{config_error, ready_account},
    acme::{AcmeError, StagedCertificate},
    config_txn::{ConfigGuard, ConfigTxn, verify_current_nginx_generation},
    fs_root::{FsRoot, Owner},
    operations::{Operations, timed_out},
    templates::{
        RenderedConfig, TLS_CERT_FILE, TLS_KEY_FILE, certificate_dir, render_vhost_with_tls,
        vhost_path,
    },
};

pub(super) const ACME_ISSUANCE_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Default)]
pub(crate) struct IssuanceReservations(Mutex<HashMap<String, Weak<()>>>);

impl IssuanceReservations {
    fn reserve(&self, domain: &str) -> Result<Arc<()>, ResponseError> {
        let mut reservations = self.0.lock().map_err(|_| {
            ResponseError::new(ErrorCode::Internal, "certificate reservations unavailable")
        })?;
        if reservations.get(domain).and_then(Weak::upgrade).is_some() {
            return Err(conflict(
                "certificate issuance already in progress for this site",
            ));
        }
        reservations.retain(|_, reservation| reservation.strong_count() > 0);
        let reservation = Arc::new(());
        reservations.insert(domain.to_owned(), Arc::downgrade(&reservation));
        Ok(reservation)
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
    read_env: impl Fn(&str) -> Result<String, env::VarError> + Clone + Send + 'static,
) -> Result<Value, ResponseError> {
    let ops = ops.clone();
    let params = params.clone();
    tokio::spawn(async move {
        let fs = &ops.fs;
        let runner = ops.runner.as_ref();
        let recovery = &ops.recovery;
        let (site, issued_vhosts, issuer, _reservation) = {
            let guard = ConfigGuard::acquire(fs, runner, preflight_deadline, recovery)
                .await
                .map_err(config_error)?;
            let prep_fs = fs.clone();
            let prep_env = read_env.clone();
            let (site, webroot_update) = tokio::task::spawn_blocking(move || {
                let (user, domain) = validate::ssl_issue_params(
                    &params,
                    &prep_fs.system_path("/etc/passwd"),
                    &prep_env,
                )?;
                let site = Site::load(&prep_fs, user, &domain, preflight_deadline, prep_env)?;
                let update = site.prepare_webroot(&prep_fs)?;
                Ok::<_, ResponseError>((site, update))
            })
            .await
            .map_err(|error| fs_error(error.into()))??;
            let reservation = ops.issuance_reservations.reserve(&site.names[0])?;
            let issuer = ops.acme.as_ref().map_err(|error| acme_error(error))?;
            if let Some(txn) = webroot_update {
                txn.apply_locked(&guard, runner, preflight_deadline, recovery)
                    .await
                    .map_err(config_error)?;
            } else {
                verify_current_nginx_generation(
                    fs,
                    preflight_deadline.min(Instant::now() + CONFIG_TIMEOUT),
                )
                .await
                .map_err(config_error)?;
            }
            let vhosts = site.open_vhosts(fs).map_err(fs_error)?;
            if Instant::now() >= preflight_deadline {
                return Err(timed_out());
            }
            (site, vhosts, issuer, reservation)
        };
        // CA validation and polling run outside the configuration locks. Start
        // the install budget after issuance so even a slow order can be applied.
        let staged = issuer
            .issue(&site.names, Instant::now() + ACME_ISSUANCE_TIMEOUT)
            .await
            .map_err(|error| acme_error(&error))?;
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let guard = ConfigGuard::acquire(fs, runner, deadline, recovery)
            .await
            .map_err(config_error)?;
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
        let install_fs = fs.clone();
        let txn = tokio::task::spawn_blocking(move || {
            let current = Site::load(&install_fs, &site.user, &site.names[0], deadline, read_env)?;
            if site != current
                || !current
                    .vhosts_unchanged(&install_fs, &issued_vhosts)
                    .map_err(fs_error)?
            {
                return Err(conflict(
                    "site configuration changed during certificate issuance",
                ));
            }
            current.prepare_install(&install_fs, staged, deadline)
        })
        .await
        .map_err(|error| fs_error(error.into()))??;
        txn.apply_locked(&guard, runner, deadline, recovery)
            .await
            .map_err(config_error)?;
        Ok(json!({"expires_at": expires_at}))
    })
    .await
    .map_err(|error| fs_error(error.into()))?
}

#[derive(PartialEq, Eq)]
struct Site {
    user: String,
    owner: Owner,
    names: Vec<String>,
    suspended: bool,
}

impl Site {
    fn load(
        fs: &FsRoot,
        user: &str,
        domain: &str,
        deadline: Instant,
        read_env: impl Fn(&str) -> Result<String, env::VarError>,
    ) -> Result<Self, ResponseError> {
        let (owner, suspended) = ready_account(fs, user)?;
        let vhosts = hosted_vhosts(fs, deadline, Some(user))?;
        let (normal, page) = managed_vhost(&vhosts, user, domain)?;
        if page.is_some() != suspended || page.is_none() && normal.path != vhost_path(domain) {
            return Err(conflict(
                "no live vhost matching the account suspension state",
            ));
        }
        for name in &normal.names[1..] {
            if validate::domain_with_env(name, &read_env)? != *name {
                return Err(conflict("managed site has noncanonical server names"));
            }
        }
        unique_names(normal.names.iter().map(String::as_str))?;
        Ok(Self {
            user: user.to_owned(),
            owner,
            names: normal.names.clone(),
            suspended,
        })
    }

    fn open_vhosts(&self, fs: &FsRoot) -> io::Result<Vec<File>> {
        let live = vhost_path(&self.names[0]);
        let mut files = vec![fs.open_trusted_file(&live, 0o022)?];
        if self.suspended {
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
        staged: StagedCertificate,
        deadline: Instant,
    ) -> Result<ConfigTxn, ResponseError> {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let domain = &self.names[0];
        let aliases = &self.names[1..];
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
        let live = render_vhost_with_tls(&self.user, domain, aliases, self.suspended, true)?;
        let mut paths = vec![cert_path, key_path, stage_vhost(&mut txn, live)?];
        if self.suspended {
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
