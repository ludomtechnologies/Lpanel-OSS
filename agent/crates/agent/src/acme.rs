//! Hosted-site ACME issuance. The caller supplies the names of a verified site
//! and owns the separate decision to install the resulting certificate.

use std::{
    collections::BTreeSet,
    env,
    future::Future,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    pin::Pin,
    time::Duration,
};

use data_encoding::HEXLOWER;
use instant_acme::{
    Account as RegisteredAccount, AccountBuilder, AuthorizationStatus, ChallengeType, Identifier,
    Key, LetsEncrypt, NewOrder, Order, OrderStatus, RetryPolicy,
};
use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::{
    errno::Errno,
    fcntl::{Flock, FlockArg},
    unistd::{getegid, geteuid},
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PublicKeyData};
use ring::digest::{SHA256, digest};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use time::OffsetDateTime;
use tokio::{
    sync::OnceCell,
    task::spawn_blocking,
    time::{Instant, sleep_until, timeout_at},
};
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, X509Certificate},
};
use zeroize::Zeroizing;

pub use crate::fs_root::acme::StagedCertificate;
use crate::fs_root::{FsRoot, Owner, acme::HttpChallenges};

#[cfg(test)]
use account_client as Account;

const ACCOUNT_DIR: &str = "/var/lib/lpanel-agent/acme/accounts";
const MAX_ACCOUNT_KEY_BYTES: u64 = 1024;
const ACCOUNT_LOCK_RETRY: Duration = Duration::from_millis(50);
const MAX_CERTIFICATE_NAMES: usize = 100;
const DEFAULT_DIRECTORY: LetsEncrypt = if cfg!(any(test, debug_assertions)) {
    LetsEncrypt::Staging
} else {
    LetsEncrypt::Production
};

pub trait AcmeIssuer: Send + Sync {
    fn check_name_count(&self, count: usize) -> Result<(), ResponseError> {
        check_name_count(count)
    }

    fn issue<'a>(
        &'a self,
        domains: &'a [String],
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<StagedCertificate, AcmeError>> + Send + 'a>>;
}

pub struct InstantAcme {
    fs: FsRoot,
    directory_url: String,
    account: OnceCell<RegisteredAccount>,
}

#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("ACME directory configuration is invalid")]
    Directory,
    #[error("invalid ACME certificate names: {}", .0.message)]
    Names(ResponseError),
    #[error("ACME certificate issuance timed out")]
    Timeout,
    #[error("ACME filesystem operation failed: {0}")]
    Io(#[from] io::Error),
    #[error("ACME request failed: {0}")]
    Protocol(#[from] instant_acme::Error),
    #[error("ACME server did not authorize the requested names")]
    Authorization,
    #[error("ACME server did not provide an HTTP-01 challenge")]
    Challenge,
    #[error("could not generate certificate key or CSR: {0}")]
    Csr(#[from] rcgen::Error),
    #[error("issued certificate does not match the requested names and key")]
    Certificate,
}

impl InstantAcme {
    /// Set `LPANEL_ACME_DIRECTORY_URL` to override the default HTTPS directory.
    pub fn from_env(fs: FsRoot) -> Result<Self, AcmeError> {
        let directory_url = match env::var("LPANEL_ACME_DIRECTORY_URL") {
            Ok(value) => value,
            Err(env::VarError::NotPresent) => DEFAULT_DIRECTORY.url().to_owned(),
            Err(env::VarError::NotUnicode(_)) => return Err(AcmeError::Directory),
        };
        Self::new(fs, directory_url)
    }

    fn new(fs: FsRoot, directory_url: String) -> Result<Self, AcmeError> {
        if !directory_url.starts_with("https://") || directory_url.len() == "https://".len() {
            return Err(AcmeError::Directory);
        }
        Ok(Self {
            fs,
            directory_url,
            account: OnceCell::new(),
        })
    }

    async fn account_key(
        &self,
        deadline: Instant,
    ) -> Result<PrivatePkcs8KeyDer<'static>, AcmeError> {
        let directory_id = HEXLOWER.encode(digest(&SHA256, self.directory_url.as_bytes()).as_ref());
        let path = Path::new(ACCOUNT_DIR).join(format!("{directory_id}.pk8"));
        let fs = self.fs.clone();
        let mut directory =
            spawn_blocking(move || fs.durable_private_directory(Path::new(ACCOUNT_DIR)))
                .await
                .map_err(io::Error::other)??;
        let lock = loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(AcmeError::Timeout);
            }
            match Flock::lock(directory, FlockArg::LockExclusiveNonblock) {
                Ok(lock) => break lock,
                Err((file, Errno::EWOULDBLOCK | Errno::EINTR)) => directory = file,
                Err((_, error)) => return Err(io::Error::from(error).into()),
            }
            sleep_until(deadline.min(now + ACCOUNT_LOCK_RETRY)).await;
        };
        let fs = self.fs.clone();
        spawn_blocking(move || Self::load_or_create_key(&fs, &path, &lock))
            .await
            .map_err(io::Error::other)?
    }

    fn load_or_create_key(
        fs: &FsRoot,
        path: &Path,
        lock: &Flock<std::fs::File>,
    ) -> Result<PrivatePkcs8KeyDer<'static>, AcmeError> {
        match fs.open_trusted_file(path, 0o177) {
            Ok(file) => {
                if file.metadata()?.mode() & 0o7777 != 0o600 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "ACME account key must have mode 0600",
                    )
                    .into());
                }
                let mut bytes = Zeroizing::new(Vec::new());
                file.take(MAX_ACCOUNT_KEY_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_ACCOUNT_KEY_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ACME account key exceeds size limit",
                    )
                    .into());
                }
                // A previous write may have published the key before its parent sync failed.
                lock.sync_all()?;
                Ok(std::mem::take(&mut *bytes).into())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let (_, key) = Key::generate_pkcs8()?;
                fs.write_atomic(
                    path,
                    key.secret_pkcs8_der(),
                    0o600,
                    Owner {
                        uid: geteuid().as_raw(),
                        gid: getegid().as_raw(),
                    },
                )?;
                Ok(key)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn issue_with<F>(
        &self,
        names: BTreeSet<String>,
        deadline: Instant,
        builder: impl FnOnce() -> F,
    ) -> Result<StagedCertificate, AcmeError>
    where
        F: Future<Output = Result<AccountBuilder, AcmeError>>,
    {
        if Instant::now() >= deadline {
            return Err(AcmeError::Timeout);
        }
        timeout_at(deadline, async {
            let mut challenges = self.fs.http_challenges()?;
            let account = self
                .account
                .get_or_try_init(|| async {
                    let builder = builder().await?;
                    // Persist before registration so a retry uses the same account
                    // even if the registration response or the agent is lost.
                    let pkcs8 = self.account_key(deadline).await?;
                    let key = Key::from_pkcs8_der(pkcs8.clone_key())?;
                    let (account, _) = builder
                        .create_from_key(
                            (key, PrivateKeyDer::Pkcs8(pkcs8)),
                            self.directory_url.clone(),
                        )
                        .await?;
                    Ok::<_, AcmeError>(account)
                })
                .await?;
            let identifiers = names
                .iter()
                .cloned()
                .map(Identifier::Dns)
                .collect::<Vec<_>>();
            let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
            let retries =
                RetryPolicy::default().timeout(deadline.saturating_duration_since(Instant::now()));
            let result = authorize(&mut order, &names, &mut challenges, &retries).await;
            challenges.clear()?;
            result?;

            let key = KeyPair::generate()?;
            let mut params = CertificateParams::new(names.iter().cloned().collect::<Vec<_>>())?;
            params.distinguished_name = DistinguishedName::new();
            order
                .finalize_csr(params.serialize_request(&key)?.der())
                .await?;
            let chain = order.poll_certificate(&retries).await?;
            let expires_at = verify_leaf(&chain, &key, &names)?;
            let pem = Zeroizing::new(key.serialize_pem());
            Ok(self
                .fs
                .stage_acme_certificate(chain.as_bytes(), pem.as_bytes(), expires_at)?)
        })
        .await
        .map_err(|_| AcmeError::Timeout)?
    }
}

impl AcmeIssuer for InstantAcme {
    fn check_name_count(&self, count: usize) -> Result<(), ResponseError> {
        if [LetsEncrypt::Production.url(), LetsEncrypt::Staging.url()]
            .contains(&self.directory_url.as_str())
        {
            check_name_count(count)?;
        }
        Ok(())
    }

    fn issue<'a>(
        &'a self,
        domains: &'a [String],
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<StagedCertificate, AcmeError>> + Send + 'a>> {
        Box::pin(async move {
            let names = certificate_names(domains, validate::domain)?;
            self.check_name_count(names.len())
                .map_err(AcmeError::Names)?;
            self.issue_with(names, deadline, account_client::builder)
                .await
        })
    }
}

fn check_name_count(count: usize) -> Result<(), ResponseError> {
    if count > MAX_CERTIFICATE_NAMES {
        return Err(ResponseError::new(
            ErrorCode::Validation,
            format!(
                "a certificate can cover at most {MAX_CERTIFICATE_NAMES} names including the primary domain"
            ),
        ));
    }
    Ok(())
}

mod account_client {
    use super::{AccountBuilder, AcmeError, RegisteredAccount, io, spawn_blocking};

    pub(super) async fn builder() -> Result<AccountBuilder, AcmeError> {
        build(RegisteredAccount::builder).await
    }

    #[cfg(test)]
    pub(super) async fn builder_with_root(
        pem_path: std::path::PathBuf,
    ) -> Result<AccountBuilder, AcmeError> {
        build(move || RegisteredAccount::builder_with_root(pem_path)).await
    }

    async fn build(
        builder: impl FnOnce() -> Result<AccountBuilder, instant_acme::Error> + Send + 'static,
    ) -> Result<AccountBuilder, AcmeError> {
        // Trust roots are loaded synchronously. The issuance deadline still bounds the wait.
        Ok(spawn_blocking(builder).await.map_err(io::Error::other)??)
    }
}

fn certificate_names(
    domains: &[String],
    validate_domain: impl Fn(&str) -> Result<String, ResponseError>,
) -> Result<BTreeSet<String>, AcmeError> {
    if domains.is_empty() {
        return Err(AcmeError::Authorization);
    }
    domains
        .iter()
        .map(|name| validate_domain(name).map_err(AcmeError::Names))
        .collect()
}

async fn authorize(
    order: &mut Order,
    names: &BTreeSet<String>,
    challenges: &mut HttpChallenges,
    retries: &RetryPolicy,
) -> Result<(), AcmeError> {
    let mut remaining = names.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut auth = result?;
        let identifier = auth.identifier();
        let Identifier::Dns(name) = identifier.identifier else {
            return Err(AcmeError::Authorization);
        };
        if identifier.wildcard || !remaining.remove(name.as_str()) {
            return Err(AcmeError::Authorization);
        }
        match auth.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => return Err(AcmeError::Authorization),
        }
        let mut challenge = auth
            .challenge(ChallengeType::Http01)
            .ok_or(AcmeError::Challenge)?;
        challenges.publish(&challenge.token, challenge.key_authorization().as_str())?;
        challenge.set_ready().await?;
    }
    if !remaining.is_empty() {
        return Err(AcmeError::Authorization);
    }
    if order.state().status != OrderStatus::Ready
        && order.poll_ready(retries).await? != OrderStatus::Ready
    {
        return Err(AcmeError::Authorization);
    }
    Ok(())
}

fn verify_leaf(
    chain: &str,
    key: &KeyPair,
    names: &BTreeSet<String>,
) -> Result<OffsetDateTime, AcmeError> {
    let (leaf, mut remaining) = certificate_pem(chain)?;
    let leaf = parse_certificate(&leaf)?;
    while !remaining.trim_ascii().is_empty() {
        let (der, rest) = certificate_pem(remaining)?;
        parse_certificate(&der)?;
        remaining = rest;
    }
    let expiry = leaf.validity().not_after.to_datetime();
    let now = OffsetDateTime::now_utc();
    if leaf.validity().not_before.to_datetime() > now || expiry <= now {
        return Err(AcmeError::Certificate);
    }
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| AcmeError::Certificate)?
        .ok_or(AcmeError::Certificate)?;
    let actual_names = san
        .value
        .general_names
        .iter()
        .map(|name| match name {
            GeneralName::DNSName(name) => Ok(*name),
            _ => Err(AcmeError::Certificate),
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if leaf.public_key().raw != key.subject_public_key_info()
        || !actual_names
            .into_iter()
            .eq(names.iter().map(String::as_str))
    {
        return Err(AcmeError::Certificate);
    }
    Ok(expiry)
}

fn certificate_pem(chain: &str) -> Result<(Vec<u8>, &str), AcmeError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let chain = chain.trim_ascii_start();
    if !chain.starts_with(BEGIN) {
        return Err(AcmeError::Certificate);
    }
    let end = chain.find(END).ok_or(AcmeError::Certificate)? + END.len();
    let (pem, rest) = chain.split_at(end);
    let ("CERTIFICATE", der) =
        pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|_| AcmeError::Certificate)?
    else {
        return Err(AcmeError::Certificate);
    };
    Ok((der, rest))
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, AcmeError> {
    let ([], cert) = X509Certificate::from_der(der).map_err(|_| AcmeError::Certificate)? else {
        return Err(AcmeError::Certificate);
    };
    Ok(cert)
}

#[cfg(test)]
mod tests;
