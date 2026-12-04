use std::{
    ffi::OsStr,
    io::{self, Read},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::Output,
    time::Duration,
};

use data_encoding::HEXLOWER;
use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::sys::signal::Signal;
use nix::time::{ClockId, clock_gettime};
use nix::unistd::{User, getegid, geteuid};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{
    net::UnixStream,
    sync::Mutex,
    task::spawn_blocking,
    time::{Instant, sleep_until, timeout_at},
};

use crate::{
    account::config_error,
    command::{Command, CommandRunner},
    config_txn::{ConfigError, ConfigGuard, ConfigTxn, check_deadline, fastcgi_probe, run},
    fs_root::{
        FsRoot, Owner, PMA_ROOT, PMA_STATE, PMA_STORAGE, PhpMyAdminAcl, PhpMyAdminRelease,
        PhpMyAdminStorage, PhpMyAdminStore, phpmyadmin_archive_hash, prepare_phpmyadmin_release,
    },
    operations::{
        Operations, ServiceState, command_failed, settled_service_state, timed_out,
        transient_service_state,
    },
    site::{php_binary_exists, php_command, php_test},
    system_info::PHP_ROOT,
};

pub(crate) const PMA_USER: &str = "lpanel-pma";
const SOCKET: &str = "/run/php/lpanel-pma.sock";
const STORAGE_UNIT: &str = "lpanel-phpmyadmin-storage.service";
const UNMOUNT_UNIT: &str = "lpanel-phpmyadmin-storage-rollback.service";
const POOL_MARKER: &[u8] = b"; Managed by Lpanel (phpMyAdmin)\n";
const MINIMUM_PHP: (u32, u32) = (7, 2);
pub(crate) const POOL: &str = include_str!("../templates/phpmyadmin-pool.conf");
const CONFIG: &str = include_str!("../templates/phpmyadmin-config.php");
// phpMyAdmin's published release-manager key, separate from the download host.
const RELEASE_KEY: &[u8] = include_bytes!("../templates/phpmyadmin-release.gpg");
const RELEASE_FINGERPRINT: &str = "3D06A59ECE730EB71B511C17CE752F178259BD92";
const MAX_ARCHIVE_SIZE: u64 = 32 * 1024 * 1024;
// The wire request is small, but its vendor download has a separate I/O budget.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);
static INSTALL_LOCK: Mutex<()> = Mutex::const_new(());

pub(crate) fn pool_config_path(php: &str) -> PathBuf {
    PathBuf::from(format!("{PHP_ROOT}/{php}/fpm/pool.d/{PMA_USER}.conf"))
}

pub(crate) async fn install(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let cutoff = validate::take_dispatch_deadline(&mut params)?;
    let version = validate::phpmyadmin_install_params(&params)?.to_owned();
    let lock = lock_install()?;
    check_deadline(deadline).map_err(config_error)?;
    if let Some(cutoff) = cutoff {
        let now =
            clock_gettime(ClockId::CLOCK_MONOTONIC).map_err(|error| fs_error(error.into()))?;
        if Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32) >= Duration::from_nanos(cutoff)
        {
            return Err(timed_out());
        }
    }
    let deadline = Instant::now() + INSTALL_TIMEOUT;
    let ops = ops.clone();
    // Keep the configuration lock and recovery alive if the caller goes away.
    tokio::spawn(async move {
        let _lock = lock;
        install_release(&ops, &version, deadline).await
    })
    .await
    .map_err(io::Error::other)
    .map_err(fs_error)?
}

fn lock_install() -> Result<tokio::sync::MutexGuard<'static, ()>, ResponseError> {
    INSTALL_LOCK.try_lock().map_err(|_| {
        ResponseError::new(
            ErrorCode::Conflict,
            "phpMyAdmin installation is in progress",
        )
    })
}

pub(crate) async fn status(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::phpmyadmin_status_params(params)?;
    let lock = lock_install()?;
    let fs = ops.fs.clone();
    let (_config_lock, version) = timeout_at(
        deadline,
        spawn_blocking(move || {
            let _install_lock = lock;
            // The current link can be visible before the configuration journal commits.
            let config_lock = fs.lock_configuration_for_read().map_err(|error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    ResponseError::new(ErrorCode::Conflict, error.to_string())
                } else {
                    fs_error(error)
                }
            })?;
            let version = fs.current_phpmyadmin_version().map_err(fs_error)?;
            Ok((config_lock, version))
        }),
    )
    .await
    .map_err(|_| timed_out())?
    .map_err(|error| fs_error(error.into()))??;
    if version.is_some() {
        verify_ingress(ops, deadline).await?;
    }
    Ok(json!({"version": version}))
}

async fn verify_ingress(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    checked(
        ops,
        "nginx phpMyAdmin readiness check",
        "/usr/local/sbin/lpanel-system",
        ["check-phpmyadmin"],
        deadline,
    )
    .await
    .map_err(|error| {
        tracing::warn!(message = %error.message, "nginx phpMyAdmin readiness check failed");
        ResponseError::new(
            ErrorCode::ConfigTestFailed,
            "nginx phpMyAdmin handler is unavailable",
        )
    })?;
    Ok(())
}

async fn install_release(
    ops: &Operations,
    version: &str,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let fs = ops.fs.clone();
    let store = blocking(move || fs.phpmyadmin_store()).await?;
    let owner = worker_identity(ops, deadline).await?;
    let version_to_check = version.to_owned();
    let (store, installed) = blocking(move || {
        let installed = store.has_release(&version_to_check, owner)?;
        Ok((store, installed))
    })
    .await?;
    let staged = if installed {
        None
    } else {
        Some(stage_release(ops, &store, version, owner, deadline).await?)
    };

    let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    verify_ingress(ops, deadline).await?;
    let fs = ops.fs.clone();
    let candidate = version.to_owned();
    let package = staged.as_ref().map(|(_, path)| path.clone());
    let activation = blocking(move || {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "installation deadline passed",
            ));
        }
        // ConfigGuard has settled earlier journals. The current download is
        // protected separately by the installer lock and excluded here.
        store.reclaim_stages(package.as_deref().and_then(Path::parent), deadline)?;
        Activation::capture(&fs, &store, candidate, owner, package.as_deref())
    })
    .await?;
    let mut txn = pool_transaction(ops, deadline).await?;
    txn.set_phpmyadmin_activation(activation);
    txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    drop(staged);
    Ok(json!({"version": version, "installed": true}))
}

/// Run by the storage unit in the host mount namespace at boot or during activation.
pub fn prepare_storage(fs: &FsRoot) -> io::Result<()> {
    let user = User::from_name(PMA_USER)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "phpMyAdmin worker is missing"))?;
    fs.mount_phpmyadmin_tmp(Owner {
        uid: user.uid.as_raw(),
        gid: user.gid.as_raw(),
    })
}

/// Run by the rollback unit in the host mount namespace.
pub fn unmount_storage(fs: &FsRoot) -> io::Result<()> {
    fs.unmount_phpmyadmin_tmp()
}

fn storage_command(unit: &str) -> Command {
    Command::new("/usr/bin/systemctl", Duration::from_secs(35)).args(["start", unit])
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Activation {
    previous: Option<String>,
    version: String,
    acl: PhpMyAdminAcl,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    storage: Option<PhpMyAdminStorage>,
    #[serde(default)]
    storage_started: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    release: Option<PhpMyAdminRelease>,
}

impl Activation {
    pub(crate) fn capture(
        fs: &FsRoot,
        store: &PhpMyAdminStore,
        version: String,
        worker: Owner,
        package: Option<&Path>,
    ) -> io::Result<Self> {
        let release = package
            .map(|package| PhpMyAdminRelease::capture(store, &version, package))
            .transpose()?;
        Ok(Self {
            previous: store.current()?,
            version,
            acl: PhpMyAdminAcl::capture(fs, worker.uid)?,
            storage: Some(PhpMyAdminStorage::capture(fs, worker)?),
            storage_started: false,
            release,
        })
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        for version in std::iter::once(&self.version).chain(self.previous.as_ref()) {
            validate::phpmyadmin_version(version)
                .map_err(|_| io::Error::other("invalid phpMyAdmin journal version"))?;
        }
        self.acl.validate()?;
        if let Some(storage) = &self.storage {
            storage.validate(self.acl.worker_uid())?;
        }
        if self.storage_started && !self.needs_mount() {
            return Err(io::Error::other("invalid phpMyAdmin storage progress"));
        }
        if let Some(release) = &self.release {
            release.validate()?;
        }
        Ok(())
    }

    pub(crate) fn needs_mount(&self) -> bool {
        self.storage
            .as_ref()
            .is_some_and(PhpMyAdminStorage::needs_mount)
    }

    pub(crate) fn record_storage_start(&mut self) {
        self.storage_started = true;
    }

    pub(crate) async fn prepare_storage(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
        deadline: Instant,
    ) -> Result<(), ConfigError> {
        if let Some(storage) = self.storage.clone().filter(|_| self.storage_started) {
            let fs = fs.clone();
            spawn_blocking(move || {
                check_deadline(deadline)?;
                storage
                    .seal(&fs)
                    .map_err(|source| storage_error("seal", source))
            })
            .await??;
            check_deadline(deadline)?;
            // Wait for the host job before rollback, even if the request expires.
            run(
                runner,
                &storage_command(STORAGE_UNIT),
                "mount phpMyAdmin storage",
            )
            .await?;
            check_deadline(deadline)?;
        }
        Ok(())
    }

    pub(crate) async fn restore_storage(
        &self,
        fs: &FsRoot,
        runner: &dyn CommandRunner,
    ) -> Result<(), ConfigError> {
        if let Some(storage) = self.storage.clone().filter(|_| self.storage_started) {
            // The rollback unit is ordered after the mount unit, including
            // when systemctl could not confirm the end of the mount job.
            run(
                runner,
                &storage_command(UNMOUNT_UNIT),
                "unmount phpMyAdmin storage",
            )
            .await?;
            let fs = fs.clone();
            spawn_blocking(move || {
                storage
                    .restore(&fs)
                    .map_err(|source| storage_error("restore", source))
            })
            .await??;
        }
        Ok(())
    }

    pub(crate) fn publish_release(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        if let Some(release) = &self.release {
            fs.phpmyadmin_store()
                .and_then(|store| release.publish(&store, &self.version))
                .map_err(|source| self.release_error("publish phpMyAdmin release", source))?;
        }
        Ok(())
    }

    pub(crate) fn grant_traverse(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        self.acl
            .grant_traverse(fs)
            .map_err(|source| ConfigError::File {
                action: "grant phpMyAdmin directory traversal",
                path: PMA_STATE.into(),
                source,
            })
    }

    pub(crate) fn publish(&self, fs: &FsRoot) -> Result<(), ConfigError> {
        let switch = || {
            let store = fs.phpmyadmin_store()?;
            store.switch_current(self.previous.as_deref(), Some(&self.version))
        };
        switch().map_err(|source| current_error("activate phpMyAdmin release", source))
    }

    pub(crate) fn restore(&self, fs: &FsRoot) -> impl Iterator<Item = ConfigError> {
        let link = (|| {
            let store = fs.phpmyadmin_store()?;
            let current = store.current()?;
            let previous = self.previous.as_deref();
            let expected = if current.as_deref() == previous {
                previous
            } else {
                Some(self.version.as_str())
            };
            store.switch_current(expected, previous)
        })()
        .map_err(|source| current_error("restore phpMyAdmin release", source));
        let acl = self.acl.restore(fs).map_err(|source| ConfigError::File {
            action: "restore phpMyAdmin directory ACL",
            path: PMA_STATE.into(),
            source,
        });
        let release = self.release.as_ref().map_or(Ok(()), |release| {
            fs.phpmyadmin_store()
                .and_then(|store| release.restore(&store, &self.version))
                .map_err(|source| self.release_error("discard phpMyAdmin release", source))
        });
        [link, acl, release].into_iter().filter_map(Result::err)
    }

    fn release_error(&self, action: &'static str, source: io::Error) -> ConfigError {
        ConfigError::File {
            action,
            path: Path::new(PMA_ROOT).join(&self.version),
            source,
        }
    }

    pub(crate) async fn verify(&self, fs: &FsRoot, deadline: Instant) -> Result<(), ConfigError> {
        // Exercise the same versioned entry point as nginx, including phpMyAdmin's
        // bootstrap and session initialization. The probe never follows the redirect.
        let root = format!("{PMA_ROOT}/{}", self.version);
        let host = format!("pma-{}.invalid", self.version);
        let request = readiness_request(&root, &host);
        let expected = format!("https://{host}/phpmyadmin/lpanel-signon.php");
        let socket = fs.system_path(SOCKET);
        let deadline = deadline.min(Instant::now() + Duration::from_secs(5));
        while Instant::now() < deadline {
            let attempt = timeout_at(deadline, async {
                let mut stream = UnixStream::connect(&socket).await?;
                if stream.peer_cred()?.uid() != geteuid().as_raw() {
                    return Ok(false);
                }
                fastcgi_probe(&mut stream, &request, |stdout| {
                    is_signon_redirect(stdout, &expected)
                })
                .await
            })
            .await;
            if matches!(attempt, Ok(Ok(true))) {
                return Ok(());
            }
            sleep_until(deadline.min(Instant::now() + Duration::from_millis(50))).await;
        }
        Err(ConfigError::PhpSocketState {
            path: SOCKET.into(),
            expected: "serving the selected phpMyAdmin release over FastCGI",
        })
    }
}

fn storage_error(action: &'static str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: PMA_STORAGE.into(),
        source,
    }
}

fn current_error(action: &'static str, source: io::Error) -> ConfigError {
    ConfigError::File {
        action,
        path: Path::new(PMA_ROOT).join("current"),
        source,
    }
}

fn is_signon_redirect(stdout: &[u8], expected: &str) -> bool {
    let Some((headers, body)) = std::str::from_utf8(stdout)
        .ok()
        .and_then(|response| response.split_once("\r\n\r\n"))
    else {
        return false;
    };
    let header_values = |name: &'static str| {
        headers.lines().filter_map(move |line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    let mut statuses = header_values("Status");
    body.is_empty()
        && matches!(
            statuses
                .next()
                .and_then(|status| status.split_ascii_whitespace().next()),
            Some("302" | "303")
        )
        && statuses.next().is_none()
        && header_values("Location").eq([expected])
}

fn readiness_request(root: &str, host: &str) -> Vec<u8> {
    let mut request = b"\x01\x01\x00\x01\x00\x08\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
    // Empty FCGI_PARAMS and FCGI_STDIN records terminate the request.
    let mut params = Vec::new();
    let script = format!("{root}/index.php");
    for (name, value) in [
        ("REQUEST_METHOD", "GET"),
        ("SCRIPT_FILENAME", script.as_str()),
        ("DOCUMENT_ROOT", root),
        ("SCRIPT_NAME", "/phpmyadmin/index.php"),
        ("REQUEST_URI", "/phpmyadmin/index.php"),
        ("QUERY_STRING", ""),
        ("SERVER_NAME", host),
        ("HTTP_HOST", host),
        ("HTTPS", "on"),
        ("SERVER_PORT", "443"),
        ("SERVER_PROTOCOL", "HTTP/1.1"),
        ("REMOTE_ADDR", "127.0.0.1"),
    ] {
        for length in [name.len(), value.len()] {
            if length < 128 {
                params.push(length as u8);
            } else {
                params.extend(((length as u32) | 0x8000_0000).to_be_bytes());
            }
        }
        params.extend(name.as_bytes());
        params.extend(value.as_bytes());
    }
    request.extend([1, 4, 0, 1]);
    request.extend((params.len() as u16).to_be_bytes());
    request.extend([0, 0]);
    request.extend(params);
    request.extend(b"\x01\x04\x00\x01\x00\x00\x00\x00\x01\x05\x00\x01\x00\x00\x00\x00");
    request
}

async fn worker_identity(ops: &Operations, deadline: Instant) -> Result<Owner, ResponseError> {
    let passwd = ["-s", "files", "passwd", PMA_USER];
    let user = ops.run("/usr/bin/getent", passwd, deadline).await?;
    let user = if user.status.code() == Some(2) {
        let group = ops
            .run(
                "/usr/bin/getent",
                ["-s", "files", "group", PMA_USER],
                deadline,
            )
            .await?;
        let mut args = vec![
            "--system",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
        ];
        if group.status.success() {
            // The API exchange socket may already have reserved the group.
            args.extend(["--gid", PMA_USER]);
        } else if group.status.code() == Some(2) {
            args.push("--user-group");
        } else {
            return Err(command_failed("getent group", &group));
        }
        args.extend(["--", PMA_USER]);
        checked(
            ops,
            "create phpMyAdmin worker",
            "/usr/sbin/useradd",
            args,
            deadline,
        )
        .await?;
        checked(
            ops,
            "look up phpMyAdmin worker",
            "/usr/bin/getent",
            passwd,
            deadline,
        )
        .await?
    } else if user.status.success() {
        user
    } else {
        return Err(command_failed("getent passwd", &user));
    };
    let group = checked(
        ops,
        "look up phpMyAdmin worker group",
        "/usr/bin/getent",
        ["-s", "files", "group", PMA_USER],
        deadline,
    )
    .await?;
    let owner = (|| {
        let fields = |bytes| {
            std::str::from_utf8(bytes)
                .ok()
                .map(|line| line.trim_end_matches('\n').split(':').collect::<Vec<_>>())
        };
        let user = fields(&user.stdout)?;
        let group = fields(&group.stdout)?;
        let [
            PMA_USER,
            _,
            uid,
            gid,
            _,
            "/nonexistent",
            "/usr/sbin/nologin",
        ] = user.as_slice()
        else {
            return None;
        };
        let [PMA_USER, _, group_gid, ""] = group.as_slice() else {
            return None;
        };
        let (uid, gid) = (uid.parse().ok()?, gid.parse().ok()?);
        (uid != 0 && gid != 0 && group_gid.parse::<u32>().ok()? == gid)
            .then_some(Owner { uid, gid })
    })();
    owner.ok_or_else(|| {
        ResponseError::new(ErrorCode::Conflict, "unexpected phpMyAdmin worker identity")
    })
}

async fn stage_release(
    ops: &Operations,
    store: &PhpMyAdminStore,
    version: &str,
    owner: Owner,
    deadline: Instant,
) -> Result<(tempfile::TempDir, PathBuf), ResponseError> {
    let name = format!("phpMyAdmin-{version}-all-languages");
    let filename = format!("{name}.tar.gz");
    let url = format!("https://files.phpmyadmin.net/phpMyAdmin/{version}/{filename}");
    let work = store
        .stage()
        .map_err(fs_error)
        .map_err(|error| command_context("create phpMyAdmin download staging directory", error))?;
    let hash = curl(
        ops,
        "checksum",
        &format!("{url}.sha256"),
        1024,
        "-".as_ref(),
        deadline,
    )
    .await?;
    let expected = published_hash(&hash.stdout, &filename)?;

    let archive = work.path().join(&filename);
    curl(
        ops,
        "archive",
        &url,
        MAX_ARCHIVE_SIZE,
        archive.as_os_str(),
        deadline,
    )
    .await?;
    let archive_to_verify = archive.clone();
    let digest = blocking(move || phpmyadmin_archive_hash(&archive_to_verify, MAX_ARCHIVE_SIZE))
        .await
        .map_err(|error| command_context("hash phpMyAdmin release archive", error))?;
    if digest != expected {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "phpMyAdmin archive SHA-256 mismatch",
        ));
    }
    let signature = work.path().join("archive.asc");
    let keyring = work.path().join("release.gpg");
    curl(
        ops,
        "signature",
        &format!("{url}.asc"),
        16 * 1024,
        signature.as_os_str(),
        deadline,
    )
    .await?;
    let staged_keyring = keyring.clone();
    blocking(move || std::fs::write(staged_keyring, RELEASE_KEY))
        .await
        .map_err(|error| command_context("stage phpMyAdmin release keyring", error))?;
    verify_release_signature(ops, work.path(), &keyring, &signature, &archive, deadline).await?;
    checked(
        ops,
        "extract phpMyAdmin release archive",
        "/usr/bin/tar",
        [
            "-xzf".as_ref(),
            archive.as_os_str(),
            "-C".as_ref(),
            work.path().as_os_str(),
            "--no-same-owner".as_ref(),
            "--no-same-permissions".as_ref(),
            // GNU tar treats this and --no-overwrite-dir as mutually exclusive.
            "--keep-old-files".as_ref(),
            "--".as_ref(),
            name.as_ref(),
        ],
        deadline,
    )
    .await?;

    let package = work.path().join(name);
    let fs = ops.fs.clone();
    let package_to_prepare = package.clone();
    let config = blocking(move || {
        prepare_phpmyadmin_release(&package_to_prepare)?;
        let stage = package_to_prepare
            .parent()
            .and_then(Path::file_name)
            .ok_or_else(|| io::Error::other("missing phpMyAdmin staging directory"))?;
        let path = Path::new(PMA_ROOT).join(stage).join(
            package_to_prepare
                .file_name()
                .ok_or_else(|| io::Error::other("missing phpMyAdmin package directory"))?,
        );
        fs.open_trusted_file(&path.join("index.php"), 0o022)?;
        let mut secret = [0; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| io::Error::other("random generation unavailable"))?;
        let config = CONFIG.replace("@SECRET@", &HEXLOWER.encode(&secret));
        fs.write_atomic(
            path.join("config.inc.php"),
            config.as_bytes(),
            0o640,
            Owner {
                uid: geteuid().as_raw(),
                gid: owner.gid,
            },
        )?;
        Ok(package_to_prepare.join("config.inc.php"))
    })
    .await?;
    checked(
        ops,
        "check phpMyAdmin configuration syntax",
        "/usr/bin/php",
        ["-n".as_ref(), "-l".as_ref(), config.as_os_str()],
        deadline,
    )
    .await?;
    Ok((work, package))
}

async fn verify_release_signature(
    ops: &Operations,
    home: &Path,
    keyring: &Path,
    signature: &Path,
    archive: &Path,
    deadline: Instant,
) -> Result<(), ResponseError> {
    const ACTION: &str = "verify phpMyAdmin release signature";
    let verification = ops
        .run(
            "/usr/bin/gpgv",
            [
                "--homedir".as_ref(),
                home.as_os_str(),
                "--keyring".as_ref(),
                keyring.as_os_str(),
                "--status-fd".as_ref(),
                "1".as_ref(),
                "--".as_ref(),
                signature.as_os_str(),
                archive.as_os_str(),
            ],
            deadline,
        )
        .await
        .map_err(|error| command_context(ACTION, error))?;
    let status = String::from_utf8_lossy(&verification.stdout);
    let records = || {
        status
            .lines()
            .filter_map(|line| line.strip_prefix("[GNUPG:] "))
    };
    if !verification.status.success() {
        let message = records().find_map(|record| match record.split_ascii_whitespace().next() {
            Some("NO_PUBKEY") => {
                Some("phpMyAdmin release signing key is missing from the pinned keyring")
            }
            Some("BADSIG") => Some("phpMyAdmin release signature is invalid"),
            Some("NODATA") => Some("phpMyAdmin release signature could not be read"),
            _ => None,
        });
        return Err(message.map_or_else(
            || command_failed(ACTION, &verification),
            |message| ResponseError::new(ErrorCode::CommandFailed, message),
        ));
    }
    if records().any(|record| {
        let mut fields = record.split_ascii_whitespace();
        if fields.next() != Some("VALIDSIG") {
            return false;
        }
        let Some(signer) = fields.next() else {
            return false;
        };
        // Eight signature fields follow the signing fingerprint. GnuPG then
        // reports the primary fingerprint when it has one.
        fields.nth(7).is_some() && fields.next().unwrap_or(signer) == RELEASE_FINGERPRINT
    }) {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "phpMyAdmin release signing fingerprint mismatch",
        ))
    }
}

fn published_hash(body: &[u8], filename: &str) -> Result<[u8; 32], ResponseError> {
    let parse = || {
        let (hash, named_file) = std::str::from_utf8(body)
            .ok()?
            .trim_end()
            .split_once("  ")?;
        if named_file != filename || hash.len() != 64 {
            return None;
        }
        let mut digest = [0; 32];
        HEXLOWER.decode_mut(hash.as_bytes(), &mut digest).ok()?;
        Some(digest)
    };
    parse().ok_or_else(|| {
        ResponseError::new(
            ErrorCode::CommandFailed,
            "invalid phpMyAdmin published SHA-256",
        )
    })
}

async fn pool_transaction(ops: &Operations, deadline: Instant) -> Result<ConfigTxn, ResponseError> {
    let fs = ops.fs.clone();
    let configured = spawn_blocking(move || configured_pool(&fs))
        .await
        .map_err(io::Error::other)
        .map_err(fs_error)??;
    let mut txn = ConfigTxn::new(ops.fs.clone());
    let (version, pool) = match configured {
        Some((version, pool)) if php_binary_exists(&ops.fs, &version)? => (version, pool),
        Some((version, _)) => {
            let unit = format!("php{version}-fpm.service");
            let state = timeout_at(
                deadline,
                transient_service_state(ops.runner.as_ref(), &unit),
            )
            .await
            .map_err(|_| timed_out())?;
            if !matches!(state, Some(ServiceState::Inactive | ServiceState::Failed)) {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "previous phpMyAdmin PHP-FPM service has not stopped",
                ));
            }
            txn.stage_removal(pool_config_path(&version))
                .map_err(fs_error)?;
            (
                default_fpm_version(ops, deadline).await?,
                PoolConfig::Missing,
            )
        }
        None => (
            default_fpm_version(ops, deadline).await?,
            PoolConfig::Missing,
        ),
    };
    let path = pool_config_path(&version);
    let unit = format!("php{version}-fpm.service");
    let state = timeout_at(
        deadline,
        settled_service_state(ops.runner.as_ref(), &unit, true),
    )
    .await
    .map_err(|_| timed_out())?;
    txn.test(php_test(&version));
    let action = match state {
        Some(ServiceState::Active)
            if pool == PoolConfig::Current
                && timeout_at(deadline, UnixStream::connect(ops.fs.system_path(SOCKET)))
                    .await
                    .is_ok_and(|result| result.is_ok()) =>
        {
            return Ok(txn);
        }
        Some(ServiceState::Active) if pool == PoolConfig::Missing => "reload",
        Some(ServiceState::Active) => "restart",
        Some(ServiceState::Inactive | ServiceState::Failed) => "start",
        _ => {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                format!("could not confirm settled state for {unit}"),
            ));
        }
    };
    txn.stage(
        &path,
        POOL,
        0o644,
        Owner {
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
        },
    )
    .map_err(fs_error)?;
    txn.apply_php_pool(php_command(action, &version), &path, None)
        .map_err(fs_error)?;
    txn.require_active_services();
    Ok(txn)
}

pub(crate) fn managed_pool_update(fs: &FsRoot) -> Result<Option<PathBuf>, ResponseError> {
    if fs.current_phpmyadmin_version().map_err(fs_error)?.is_some()
        && let Some((version, PoolConfig::Managed)) = configured_pool(fs)?
        && php_binary_exists(fs, &version)?
    {
        return Ok(Some(pool_config_path(&version)));
    }
    Ok(None)
}

#[derive(PartialEq)]
enum PoolConfig {
    Missing,
    Managed,
    Current,
}

fn configured_pool(fs: &FsRoot) -> Result<Option<(String, PoolConfig)>, ResponseError> {
    let installed =
        validate::installed_php_versions(&fs.system_path(PHP_ROOT)).map_err(fs_error)?;
    let mut configured = None;
    for version in installed {
        let path = pool_config_path(&version);
        if fs
            .path_exists(&path)
            .or_else(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    Ok(false)
                } else {
                    Err(error)
                }
            })
            .map_err(fs_error)?
        {
            let mut bytes = Vec::new();
            fs.open_trusted_file(&path, 0o022)
                .map_err(fs_error)?
                .take(POOL.len() as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(fs_error)?;
            if !bytes.starts_with(POOL_MARKER) || configured.is_some() {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "unexpected existing phpMyAdmin pool configuration",
                ));
            }
            let pool = if bytes == POOL.as_bytes() {
                PoolConfig::Current
            } else {
                PoolConfig::Managed
            };
            configured = Some((version, pool));
        }
    }
    Ok(configured)
}

async fn default_fpm_version(ops: &Operations, deadline: Instant) -> Result<String, ResponseError> {
    let compatible = |version: &str| crate::php_versions::version_key(version) >= MINIMUM_PHP;
    let versions = crate::php_versions::installed(&ops.fs)?;
    let fallback = versions.iter().rev().find(|version| compatible(version));
    if let Some(version) = crate::php_versions::configured_default(&ops.fs)? {
        if compatible(&version) && versions.contains(&version) {
            return Ok(version);
        }
        if let Some(version) = fallback {
            return Ok(version.clone());
        }
    }
    let output = checked(
        ops,
        "detect the default PHP CLI version",
        "/usr/bin/php",
        [
            "-n",
            "-r",
            "echo PHP_MAJOR_VERSION, '.', PHP_MINOR_VERSION;",
        ],
        deadline,
    )
    .await?;
    let version = std::str::from_utf8(&output.stdout)
        .map_err(|_| {
            ResponseError::new(ErrorCode::CommandFailed, "invalid PHP CLI version output")
        })?
        .trim_ascii();
    validate::php_version_name(version)?;
    if compatible(version) && versions.iter().any(|installed| installed == version) {
        return Ok(version.to_owned());
    }
    if !compatible(version) {
        return fallback.cloned().ok_or_else(|| {
            ResponseError::new(
                ErrorCode::NotFound,
                "phpMyAdmin requires an installed PHP-FPM version of 7.2 or newer",
            )
        });
    }
    validate::php_version_at(version, &ops.fs.system_path(PHP_ROOT))
        .map_err(|error| command_context("locate PHP-FPM for the default PHP CLI", error))?;
    if !php_binary_exists(&ops.fs, version)? {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            format!("PHP-FPM binary for the default PHP {version} is missing"),
        ));
    }
    Ok(version.to_owned())
}

async fn curl(
    ops: &Operations,
    artifact: &str,
    url: &str,
    limit: u64,
    output: &OsStr,
    deadline: Instant,
) -> Result<Output, ResponseError> {
    // curl on Debian 12 only enforces --max-filesize with a known length.
    let limit_arg = limit.to_string();
    let fsize = format!("--fsize={limit}:{limit}");
    let response = ops
        .run(
            "/usr/bin/prlimit",
            [
                fsize.as_ref(),
                "--".as_ref(),
                "/usr/bin/curl".as_ref(),
                "--disable".as_ref(),
                "--proto".as_ref(),
                "=https".as_ref(),
                "--fail".as_ref(),
                "--silent".as_ref(),
                "--show-error".as_ref(),
                "--connect-timeout".as_ref(),
                "15".as_ref(),
                "--max-filesize".as_ref(),
                limit_arg.as_ref(),
                "--output".as_ref(),
                output,
                "--".as_ref(),
                url.as_ref(),
            ],
            deadline,
        )
        .await
        .map_err(|error| command_context(&format!("download phpMyAdmin {artifact}"), error))?;
    // curl exits 63 on its own size check. The kernel can also stop a
    // file download that exceeds RLIMIT_FSIZE.
    if response.status.code() == Some(63)
        || response.status.signal() == Some(Signal::SIGXFSZ as i32)
        || (output == "-" && response.stdout.len() as u64 > limit)
    {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            format!("phpMyAdmin {artifact} download exceeds the size limit"),
        ));
    }
    if !response.status.success() {
        return Err(command_failed(
            &format!("download phpMyAdmin {artifact}"),
            &response,
        ));
    }
    Ok(response)
}

async fn checked(
    ops: &Operations,
    action: &str,
    program: &str,
    args: impl IntoIterator<Item = impl Into<std::ffi::OsString>>,
    deadline: Instant,
) -> Result<Output, ResponseError> {
    let output = ops
        .run(program, args, deadline)
        .await
        .map_err(|error| command_context(action, error))?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(command_failed(action, &output))
    }
}

fn command_context(action: &str, error: ResponseError) -> ResponseError {
    ResponseError::new(error.code, format!("{action}: {}", error.message))
}

async fn blocking<T: Send + 'static>(
    prepare: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, ResponseError> {
    spawn_blocking(prepare)
        .await
        .map_err(io::Error::other)
        .map_err(fs_error)?
        .map_err(fs_error)
}

fn fs_error(error: io::Error) -> ResponseError {
    if error.kind() == io::ErrorKind::TimedOut {
        return timed_out();
    }
    tracing::error!(%error, "phpMyAdmin installation filesystem error");
    ResponseError::new(
        ErrorCode::Internal,
        "cannot prepare phpMyAdmin installation files",
    )
}

#[cfg(test)]
pub(crate) mod tests;
