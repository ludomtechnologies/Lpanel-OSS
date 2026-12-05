use std::{
    ffi::OsString,
    fs::{self, OpenOptions, Permissions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use nix::unistd::{getegid, geteuid};
use ring::digest::{Algorithm, SHA384, SHA512, digest};
use serde_json::{Map, Value, json};
use tokio::{sync::Mutex, task::spawn_blocking, time::Instant};

use crate::{
    account::config_error,
    command::{Command, MAX_CAPTURE_BYTES},
    config_txn::{ConfigGuard, ConfigTxn, stop_transient_unit},
    fs_root::{Backup, FsRoot, Owner, SymlinkBackup, directory_path},
    operations::{Operations, command_failed, timed_out},
};

const TOOLS: &str = "/opt/lpanel/tools";
const WP_RELEASES: &str = "https://github.com/wp-cli/wp-cli/releases/download";
const WP_LATEST: &str = "https://api.github.com/repos/wp-cli/wp-cli/releases/latest";
const COMPOSER_VERSIONS: &str = "https://getcomposer.org/versions";
const COMPOSER_INSTALLER: &str = "https://getcomposer.org/installer";
const COMPOSER_CHECKSUM: &str = "https://composer.github.io/installer.sig";
const PHAR_LIMIT: u64 = 16 * 1024 * 1024;
const INSTALLER_LIMIT: u64 = 512 * 1024;
const INSTALL_TIMEOUT: Duration = Duration::from_secs(150);
static INSTALL_LOCK: Mutex<()> = Mutex::const_new(());

pub(crate) async fn ensure(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::tools_ensure_params(params)?;
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    let install_lock = INSTALL_LOCK
        .try_lock()
        .map_err(|_| ResponseError::new(ErrorCode::Conflict, "tool installation is in progress"))?;
    let deadline = Instant::now() + INSTALL_TIMEOUT;
    let ops = ops.clone();
    // Keep the installer lock and stage through service cleanup and rollback
    // even if the RPC waiter disconnects.
    tokio::spawn(async move {
        let _install_lock = install_lock;
        ensure_tools(&ops, deadline).await
    })
    .await
    .map_err(io::Error::other)
    .map_err(fs_error)?
}

async fn ensure_tools(ops: &Operations, deadline: Instant) -> Result<Value, ResponseError> {
    let (wp, composer) = tokio::join!(
        release_feed(ops, Tool::WpCli, deadline),
        release_feed(ops, Tool::Composer, deadline),
    );
    let releases = match (wp, composer) {
        (Ok(wp), Ok(composer)) => [wp, composer],
        (wp, composer) => {
            let failures: Vec<_> = [(Tool::WpCli, wp.err()), (Tool::Composer, composer.err())]
                .into_iter()
                .filter_map(|(tool, error)| error.map(|error| (tool, error)))
                .collect();
            return use_installed(ops, failures, deadline).await;
        }
    };
    publish_releases(ops, deadline, &releases).await?;
    Ok(tool_versions(&releases))
}

pub(crate) fn wordpress_ready(fs: &FsRoot) -> bool {
    Tool::WpCli.installed(fs).is_ok()
}

pub(crate) async fn ensure_wordpress(
    ops: &Operations,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if wordpress_ready(&ops.fs) {
        return Ok(());
    }
    let _lock = INSTALL_LOCK
        .try_lock()
        .map_err(|_| ResponseError::new(ErrorCode::Conflict, "tool installation is in progress"))?;
    let release = release_feed(ops, Tool::WpCli, deadline).await?;
    publish_releases(ops, deadline, &[release]).await
}

async fn publish_releases(
    ops: &Operations,
    deadline: Instant,
    releases: &[Release],
) -> Result<(), ResponseError> {
    let fs = ops.fs.clone();
    let mut stage = on_disk(move || {
        let root = fs.ensure_public_directory(Path::new(TOOLS))?;
        tempfile::Builder::new()
            .prefix(".stage-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(root)
    })
    .await?;

    let mut phars = Vec::new();
    for release in releases {
        phars.push(if release.needs_phar(&ops.fs)? {
            Some(match release.tool {
                Tool::WpCli => download_wp(ops, stage.path(), &release.version, deadline).await?,
                Tool::Composer => {
                    install_composer(ops, &mut stage, &release.version, deadline).await?
                }
            })
        } else {
            None
        });
    }
    let releases = releases.to_vec();
    let fs = ops.fs.clone();
    let releases = on_disk(move || {
        let _stage = stage;
        for (release, phar) in releases.iter().zip(phars) {
            release.stage_release(&fs, phar.as_deref(), deadline)?;
        }
        fs.ensure_public_directory(&Path::new(TOOLS).join("bin"))?;
        Ok(releases)
    })
    .await?;

    let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    // Once earlier journals have settled, the only published tool inputs
    // are versioned files. No current transaction refers to a download stage.
    reclaim_stages(ops, deadline).await?;
    let fs = ops.fs.clone();
    let txn = on_disk(move || {
        let mut txn = ConfigTxn::new(fs.clone());
        for release in &releases {
            let tool = release.tool;
            txn.stage_tool_link(&tool.current(), PathBuf::from(&release.version))?;
            txn.stage_tool_link(&tool.bin(), tool.bin_target())?;
            txn.test(tool.version_command(&fs)?);
        }
        Ok(txn)
    })
    .await?;
    txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

async fn reclaim_stages(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    let fs = ops.fs.clone();
    let stages = on_disk(move || {
        let root = Path::new(TOOLS);
        let mut stages = Vec::new();
        for name in fs.protected_names(root)? {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let Some(name) = name.to_str().filter(|name| {
                name.strip_prefix(".stage-").is_some_and(|suffix| {
                    suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
            }) else {
                continue;
            };
            let path = fs.system_path(TOOLS).join(name);
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir()
                && metadata.uid() == geteuid().as_raw()
                && metadata.mode() & 0o777 == 0o700
            {
                stages.push((path, format!("lpanel-composer{name}.service")));
            }
        }
        Ok(stages)
    })
    .await?;
    for (path, unit) in stages {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        // A transient Composer unit may still hold a writable bind mount.
        if let Err(error) = stop_transient_unit(ops.runner.as_ref(), &unit, deadline).await {
            tracing::warn!(%unit, %error, "retaining tool stage until the unit stops");
            continue;
        }
        on_disk(move || fs::remove_dir_all(path)).await?;
    }
    Ok(())
}

async fn use_installed(
    ops: &Operations,
    failures: Vec<(Tool, ResponseError)>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    let installed = async {
        let wp = Tool::WpCli.installed(&ops.fs)?;
        let composer = Tool::Composer.installed(&ops.fs)?;
        for release in [&wp, &composer] {
            let command = release.tool.version_command(&ops.fs).map_err(fs_error)?;
            let verification_deadline = deadline.min(Instant::now() + command.timeout);
            let output = ops
                .run("/usr/sbin/runuser", command.args, verification_deadline)
                .await?;
            if !output.status.success() {
                return Err(command_failed("installed tool verification", &output));
            }
        }
        Ok::<_, ResponseError>([wp, composer])
    }
    .await;
    match installed {
        Ok(releases) => {
            let mut result = tool_versions(&releases);
            result["warnings"] = json!(
                failures
                    .iter()
                    .map(|(tool, error)| format!("{} version feed: {}", tool.name(), error.message))
                    .collect::<Vec<_>>()
            );
            Ok(result)
        }
        Err(verification) => {
            let (_, error) = failures.into_iter().next().ok_or(verification)?;
            Err(error)
        }
    }
}

fn tool_versions([wp, composer]: &[Release; 2]) -> Value {
    json!({"wp_cli": wp.version, "composer": composer.version})
}

#[derive(Clone, Copy)]
enum Tool {
    WpCli,
    Composer,
}

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Self::WpCli => "wp-cli",
            Self::Composer => "composer",
        }
    }

    fn command(self) -> &'static str {
        match self {
            Self::WpCli => "wp",
            Self::Composer => "composer",
        }
    }

    fn directory(self) -> PathBuf {
        Path::new(TOOLS).join(self.name())
    }

    fn filename(self) -> String {
        format!("{}.phar", self.command())
    }

    fn current(self) -> PathBuf {
        self.directory().join("current")
    }

    fn bin(self) -> PathBuf {
        Path::new(TOOLS).join("bin").join(self.command())
    }

    fn bin_target(self) -> PathBuf {
        Path::new("..")
            .join(self.name())
            .join("current")
            .join(self.filename())
    }

    fn version_command(self, fs: &FsRoot) -> io::Result<Command> {
        let bin = fs.trusted_directory(&Path::new(TOOLS).join("bin"))?;
        let executable = fs::read_link(directory_path(&bin))?.join(self.command());
        Ok(
            Command::new("/usr/sbin/runuser", Duration::from_secs(10)).args([
                "-u".as_ref(),
                "nobody".as_ref(),
                "--".as_ref(),
                "/usr/bin/env".as_ref(),
                "-i".as_ref(),
                "-C".as_ref(),
                "/".as_ref(),
                "HOME=/nonexistent".as_ref(),
                "PATH=/usr/bin:/bin".as_ref(),
                "WP_CLI_CONFIG_PATH=/dev/null".as_ref(),
                "COMPOSER_HOME=/nonexistent".as_ref(),
                "/usr/bin/php".as_ref(),
                executable.as_os_str(),
                "--version".as_ref(),
            ]),
        )
    }

    fn installed(self, fs: &FsRoot) -> Result<Release, ResponseError> {
        let current = fs.read_trusted_symlink(&self.current()).map_err(fs_error)?;
        let release = Release::new(self, current.as_deref().and_then(Path::to_str))?;
        if release.needs_phar(fs)?
            || fs
                .read_trusted_symlink(&self.bin())
                .map_err(fs_error)?
                .as_deref()
                .map(Path::as_os_str)
                != Some(self.bin_target().as_os_str())
        {
            return Err(vendor_error(format!(
                "{} is missing an installed release",
                self.name()
            )));
        }
        Ok(release)
    }
}

pub(crate) fn current_paths() -> [PathBuf; 2] {
    [Tool::WpCli.current(), Tool::Composer.current()]
}

pub(crate) fn valid_link_target(path: &Path, target: Option<&Path>) -> bool {
    [Tool::WpCli, Tool::Composer].into_iter().any(|tool| {
        (path == tool.current()
            && target.is_none_or(|target| {
                target
                    .to_str()
                    .is_some_and(|version| validate::stable_release_version(version).is_ok())
            }))
            || (path == tool.bin()
                && target.is_none_or(|target| target.as_os_str() == tool.bin_target().as_os_str()))
    })
}

pub(crate) fn valid_backup(backup: &Backup) -> bool {
    let Some(symlink) = backup.symlink() else {
        return false;
    };
    let target = match symlink {
        SymlinkBackup::Missing => None,
        SymlinkBackup::Present { target, .. } => Some(target.as_path()),
    };
    valid_link_target(backup.path(), target)
}

#[derive(Clone)]
struct Release {
    tool: Tool,
    version: String,
}

impl Release {
    fn new(tool: Tool, version: Option<&str>) -> Result<Self, ResponseError> {
        let version = version
            .filter(|value| validate::stable_release_version(value).is_ok())
            .ok_or_else(|| {
                vendor_error(format!("invalid {} stable release version", tool.name()))
            })?;
        Ok(Self {
            tool,
            version: version.to_owned(),
        })
    }

    fn needs_phar(&self, fs: &FsRoot) -> Result<bool, ResponseError> {
        let path = self
            .tool
            .directory()
            .join(&self.version)
            .join(self.tool.filename());
        match fs.open_trusted_file(&path, 0o7022) {
            Ok(file) => {
                let meta = file.metadata().map_err(fs_error)?;
                if meta.len() == 0 || meta.len() > PHAR_LIMIT || meta.mode() & 0o555 != 0o555 {
                    return Err(fs_error(io::Error::other("invalid installed tool file")));
                }
                Ok(false)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(fs_error(error)),
        }
    }

    fn stage_release(&self, fs: &FsRoot, phar: Option<&[u8]>, deadline: Instant) -> io::Result<()> {
        check_deadline(deadline)?;
        let directory = self.tool.directory();
        fs.ensure_public_directory(&directory)?;
        let release = directory.join(&self.version);
        if let Some(phar) = phar {
            // A selected release must never be changed by staging.
            if fs.read_trusted_symlink(&self.tool.current())?.as_deref()
                == Some(Path::new(&self.version))
            {
                return Err(io::Error::other(
                    "selected tool release is missing its PHAR",
                ));
            }
            fs.ensure_public_directory(&release)?;
            fs.write_atomic(
                release.join(self.tool.filename()),
                phar,
                0o755,
                Owner {
                    uid: geteuid().as_raw(),
                    gid: getegid().as_raw(),
                },
            )?;
        } else {
            // A prior attempt may have written this PHAR before its directory sync failed.
            fs.trusted_directory(&release)?.sync_all()?;
        }
        Ok(())
    }
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

async fn release_feed(
    ops: &Operations,
    tool: Tool,
    deadline: Instant,
) -> Result<Release, ResponseError> {
    let url = match tool {
        Tool::WpCli => WP_LATEST,
        Tool::Composer => COMPOSER_VERSIONS,
    };
    let body = fetch(ops, url, None, (MAX_CAPTURE_BYTES - 1) as u64, deadline).await?;
    let feed: Value =
        serde_json::from_slice(&body).map_err(|_| vendor_error("invalid tool version feed"))?;
    let version = match tool {
        Tool::WpCli => feed["tag_name"]
            .as_str()
            .and_then(|tag| tag.strip_prefix('v')),
        Tool::Composer => feed["stable"][0]["version"].as_str(),
    };
    Release::new(tool, version)
}

async fn download_wp(
    ops: &Operations,
    stage: &Path,
    version: &str,
    deadline: Instant,
) -> Result<Vec<u8>, ResponseError> {
    let url = format!("{WP_RELEASES}/v{version}/wp-cli-{version}.phar");
    let checksum = fetch(ops, &format!("{url}.sha512"), None, 1024, deadline).await?;
    let path = stage.join("wp.phar");
    fetch(ops, &url, Some(&path), PHAR_LIMIT, deadline).await?;
    let phar = on_disk(move || read_download(&path, PHAR_LIMIT)).await?;
    verify(&SHA512, &phar, &checksum, "WP-CLI SHA-512")?;
    Ok(phar)
}

async fn install_composer(
    ops: &Operations,
    stage: &mut tempfile::TempDir,
    version: &str,
    deadline: Instant,
) -> Result<Vec<u8>, ResponseError> {
    let checksum = fetch(ops, COMPOSER_CHECKSUM, None, 1024, deadline).await?;
    let workspace = stage.path().join("composer");
    fs::create_dir(&workspace).map_err(fs_error)?;
    let installer = workspace.join("installer.php");
    fetch(
        ops,
        COMPOSER_INSTALLER,
        Some(&installer),
        INSTALLER_LIMIT,
        deadline,
    )
    .await?;
    let (installer, bytes) = on_disk(move || {
        let bytes = read_download(&installer, INSTALLER_LIMIT)?;
        Ok((installer, bytes))
    })
    .await?;
    verify(&SHA384, &bytes, &checksum, "Composer installer SHA-384")?;
    let output = workspace.join("output");
    fs::create_dir(&output).map_err(fs_error)?;
    fs::set_permissions(&output, Permissions::from_mode(0o777)).map_err(fs_error)?;
    fs::set_permissions(&installer, Permissions::from_mode(0o444)).map_err(fs_error)?;
    fs::set_permissions(&workspace, Permissions::from_mode(0o755)).map_err(fs_error)?;

    // The 0700 staging parent hides the writable output directory from host
    // users. The transient service alone sees the workspace through its bind
    // mount, and the verified installer checks Composer's own PHAR signature.
    let workspace = workspace
        .to_str()
        .ok_or_else(|| fs_error(io::Error::other("invalid Composer workspace path")))?;
    let workspace = workspace.replace('\\', "\\\\").replace('"', "\\\"");
    let bind = format!("--property=BindPaths=\"{workspace}\":/mnt");
    let version = format!("--version={version}");
    let size = format!("--property=LimitFSIZE={PHAR_LIMIT}");
    let stage_name = stage
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| fs_error(io::Error::other("invalid tool stage name")))?;
    let unit = format!("lpanel-composer{stage_name}.service");
    let unit_arg = format!("--unit={unit}");
    let result = ops
        .run(
            "/usr/bin/systemd-run",
            [
                &unit_arg,
                "--wait",
                "--collect",
                "--quiet",
                "--slice=system.slice",
                "--property=DynamicUser=yes",
                "--property=ProtectHome=yes",
                "--property=ReadWritePaths=/mnt",
                "--property=WorkingDirectory=/mnt/output",
                "--property=UnsetEnvironment=COMPOSER_MIRROR",
                "--property=RuntimeMaxSec=65s",
                "--property=TimeoutStopSec=5s",
                "--property=MemoryMax=192M",
                &size,
                &bind,
                "--setenv=COMPOSER_HOME=/mnt/output/home",
                "--",
                "/usr/bin/php",
                "-d",
                "default_socket_timeout=15",
                "/mnt/installer.php",
                "--quiet",
                "--install-dir=/mnt/output",
                &version,
            ],
            deadline,
        )
        .await;
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            if let Err(stop_error) = stop_transient_unit(
                ops.runner.as_ref(),
                &unit,
                Instant::now() + Duration::from_secs(20),
            )
            .await
            {
                stage.disable_cleanup(true);
                tracing::error!(%unit, stage = %stage.path().display(), %stop_error,
                    "retaining Composer stage because unit shutdown could not be verified");
                return Err(vendor_error(format!("{}; {stop_error}", error.message)));
            }
            return Err(error);
        }
    };
    if !result.status.success() {
        return Err(command_failed("Composer installer", &result));
    }
    on_disk(move || read_download(&output.join("composer.phar"), PHAR_LIMIT)).await
}

fn verify(
    algorithm: &'static Algorithm,
    bytes: &[u8],
    checksum: &[u8],
    description: &str,
) -> Result<(), ResponseError> {
    let published = std::str::from_utf8(checksum)
        .map(str::trim)
        .unwrap_or_default();
    let actual = digest(algorithm, bytes);
    let expected_hex = data_encoding::HEXLOWER.encode(actual.as_ref());
    if !published.eq_ignore_ascii_case(&expected_hex) {
        return Err(vendor_error(format!("{description} mismatch")));
    }
    Ok(())
}

async fn fetch(
    ops: &Operations,
    url: &str,
    destination: Option<&Path>,
    limit: u64,
    deadline: Instant,
) -> Result<Vec<u8>, ResponseError> {
    // Older curl versions only enforce --max-filesize if the server supplies a
    // length in advance. Bound on-disk downloads with RLIMIT_FSIZE as well.
    let limit_arg = limit.to_string();
    let mut args = vec![
        OsString::from(format!("--fsize={limit}:{limit}")),
        "--".into(),
        "/usr/bin/curl".into(),
    ];
    args.extend(
        [
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs",
            "5",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            "--max-filesize",
            &limit_arg,
            "--output",
        ]
        .map(OsString::from),
    );
    args.extend([
        destination.map_or_else(|| "-".into(), |path| path.as_os_str().to_owned()),
        "--".into(),
        url.into(),
    ]);
    let output = ops.run("/usr/bin/prlimit", args, deadline).await?;
    if !output.status.success() {
        return Err(command_failed("tool download", &output));
    }
    if output.stdout.len() as u64 > limit {
        return Err(vendor_error("tool response exceeds the download limit"));
    }
    Ok(output.stdout)
}

fn read_download(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() == 0 || meta.len() > limit {
        return Err(io::Error::other("invalid staged tool file"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(io::Error::other("staged tool file changed"));
    }
    Ok(bytes)
}

async fn on_disk<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, ResponseError> {
    spawn_blocking(work)
        .await
        .map_err(io::Error::other)
        .map_err(fs_error)?
        .map_err(fs_error)
}

fn fs_error(error: io::Error) -> ResponseError {
    if error.kind() == io::ErrorKind::TimedOut {
        return timed_out();
    }
    tracing::error!(%error, "tool installation filesystem error");
    ResponseError::new(
        ErrorCode::Internal,
        "cannot prepare tool installation files",
    )
}

fn vendor_error(message: impl Into<String>) -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, message)
}

#[cfg(test)]
mod tests;
