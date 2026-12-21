use std::{
    fs::{File, Permissions},
    os::unix::fs::PermissionsExt,
    path::Component,
};

use nix::{NixPath, libc};
use ring::digest::Context;
use tempfile::TempDir;

use super::*;

const NODE_DIR: &str = "/opt/lpanel/runtimes/node";
const KEYRING: &[u8] = include_bytes!("keys/node-release.gpg");
const MARKER: &str = ".lpanel-managed";
const RELEASES: &str = "https://nodejs.org/dist";
const ARCHIVE_MAX: u64 = 96 * 1024 * 1024;
const EXTRACT_MAX: u64 = 512 * 1024 * 1024;

pub(super) async fn change(
    ops: &Operations,
    action: RuntimeAction,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let _install = ops
        .runtime_install_lock
        .try_lock()
        .map_err(|_| conflict("An app runtime change is already in progress"))?;
    let install_network = matches!(
        action,
        RuntimeAction::NodeInstall { .. } | RuntimeAction::NetworkInstall
    ) && !network::available(&ops.fs);
    let result = apply_change(ops, action, deadline).await;
    *ops.runtime_install_progress.lock().await = None;
    *ops.runtime_inventory.lock().await = None;
    if install_network && network::available(&ops.fs) {
        let ops = ops.clone();
        tokio::spawn(async move { super::restore(&ops, None).await });
    }
    result.map(|()| json!({"applied": true}))
}

async fn apply_change(
    ops: &Operations,
    action: RuntimeAction,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if let RuntimeAction::NodeInstall { major } = action {
        if !network::available(&ops.fs) {
            let _guard =
                ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            crate::php_versions::hosted_network_package::install(ops, deadline).await?;
        }
        return install_node(ops, major, deadline).await;
    }
    let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    match action {
        RuntimeAction::NodeRemove { ref version } => {
            *ops.runtime_install_progress.lock().await = Some("remove");
            crate::package_log::phase("Checking app usage and removing the runtime");
            remove_node(&ops.fs, version)
        }
        RuntimeAction::RedisInstall => {
            crate::php_versions::redis_package::install(ops, deadline).await
        }
        RuntimeAction::ImageInstall => {
            crate::php_versions::image_package::install(ops, deadline).await
        }
        RuntimeAction::NetworkInstall => {
            crate::php_versions::hosted_network_package::install(ops, deadline).await
        }
        _ => Err(validation("invalid runtime installation operation")),
    }
}

pub(super) fn managed(fs: &FsRoot, version: &str) -> bool {
    fs.open_trusted_file(&Path::new(NODE_DIR).join(version).join(MARKER), 0o022)
        .is_ok()
}

#[derive(Deserialize)]
struct Release {
    version: String,
    lts: Value,
}

async fn install_node(
    ops: &Operations,
    major: u16,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let dir = {
        let _guard = ConfigGuard::acquire(fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        for directory in ["/opt/lpanel", RUNTIMES] {
            fs.ensure_public_directory(Path::new(directory))
                .map_err(internal)?;
        }
        fs.ensure_public_directory(Path::new(NODE_DIR))
            .map_err(internal)?
    };
    *ops.runtime_install_progress.lock().await = Some("resolve");
    crate::package_log::phase("Finding the latest release in this LTS line");
    let staging = TempDir::with_prefix_in(".install-", &dir).map_err(internal)?;
    let releases = download(
        ops,
        &staging,
        "index.json",
        RELEASES,
        8 * 1024 * 1024,
        deadline,
    )
    .await?;
    let reader = File::open(releases).map_err(internal)?;
    let releases: Vec<Release> =
        serde_json::from_reader(reader).map_err(|_| internal("invalid Node.js release index"))?;
    let prefix = format!("{major}.");
    let version = releases
        .iter()
        .find_map(|release| {
            let version = release.version.strip_prefix('v')?;
            (release.lts.is_string()
                && version.starts_with(&prefix)
                && protocol::runtime_version(version))
            .then_some(version)
        })
        .ok_or_else(|| conflict("No release found for this Node.js LTS line"))?;

    let platform = match env::consts::ARCH {
        "x86_64" => "linux-x64",
        "aarch64" => "linux-arm64",
        _ => {
            return Err(conflict(
                "Node.js downloads are unavailable on this architecture",
            ));
        }
    };
    let root = format!("node-v{version}-{platform}");
    let filename = format!("{root}.tar.xz");
    let release_url = format!("{RELEASES}/v{version}");
    *ops.runtime_install_progress.lock().await = Some("signature");
    crate::package_log::phase("Verifying the Node.js release signature");
    let sums = download(
        ops,
        &staging,
        "SHASUMS256.txt",
        &release_url,
        256 * 1024,
        deadline,
    )
    .await?;
    let signature = download(
        ops,
        &staging,
        "SHASUMS256.txt.sig",
        &release_url,
        64 * 1024,
        deadline,
    )
    .await?;
    let keyring = staging.path().join("node-release.gpg");
    fs::write(&keyring, KEYRING).map_err(internal)?;
    checked(
        ops,
        Command::new("/usr/bin/gpgv", Duration::from_secs(10)).args([
            "--homedir".as_ref(),
            staging.path().as_os_str(),
            "--keyring".as_ref(),
            keyring.as_os_str(),
            "--".as_ref(),
            signature.as_os_str(),
            sums.as_os_str(),
        ]),
        deadline,
        "Node.js release signature could not be verified",
    )
    .await?;
    let expected = checksum(&fs::read_to_string(sums).map_err(internal)?, &filename)?;
    *ops.runtime_install_progress.lock().await = Some("download");
    crate::package_log::phase("Downloading the Node.js archive");
    let archive = download(
        ops,
        &staging,
        &filename,
        &release_url,
        ARCHIVE_MAX,
        deadline,
    )
    .await?;
    *ops.runtime_install_progress.lock().await = Some("checksum");
    crate::package_log::phase("Checking the archive against the signed checksum");
    let verified_archive = tokio::task::spawn_blocking(move || verify_archive(&archive, &expected))
        .await
        .map_err(internal)??;
    *ops.runtime_install_progress.lock().await = Some("extract");
    crate::package_log::phase("Unpacking verified files");
    let tar = staging.path().join("runtime.tar");
    checked(
        ops,
        capped("/usr/bin/xz", EXTRACT_MAX, Duration::from_secs(90))
            .args(["--decompress", "--stdout", "--single-stream", "--"])
            .args([verified_archive.as_os_str()])
            .with_output_file(File::create(&tar).map_err(internal)?),
        deadline,
        "Node.js archive could not be decompressed",
    )
    .await?;
    let extracted = staging.path().join("unpacked");
    let destination = extracted.clone();
    tokio::task::spawn_blocking(move || extract(&tar, &root, &destination))
        .await
        .map_err(internal)??;

    let _guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)?;
    if managed(fs, version)
        && trusted_executable(
            fs,
            &Path::new(NODE_DIR).join(version).join("bin/node"),
            Path::new(NODE_DIR),
        )
        .is_some()
    {
        return Ok(());
    }
    *ops.runtime_install_progress.lock().await = Some("publish");
    crate::package_log::phase("Publishing the Node.js runtime");
    publish(&extracted, &dir.join(version))
}

fn capped(program: &str, size: u64, duration: Duration) -> Command {
    Command::new("/usr/bin/prlimit", duration).args([
        format!("--fsize={size}"),
        "--".into(),
        program.into(),
    ])
}

async fn checked(
    ops: &Operations,
    command: Command,
    deadline: Instant,
    message: &str,
) -> Result<(), ResponseError> {
    let mut command = command.clear_environment();
    command.timeout = command
        .timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    let output = timeout_at(deadline, ops.runner.run(&command))
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| conflict(message))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(conflict(message))
    }
}

async fn download(
    ops: &Operations,
    dir: &TempDir,
    filename: &str,
    base: &str,
    max: u64,
    deadline: Instant,
) -> Result<PathBuf, ResponseError> {
    let path = dir.path().join(filename);
    let command = capped("/usr/bin/curl", max, Duration::from_secs(90))
        .args([
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--connect-timeout",
            "10",
            "--max-filesize",
        ])
        .args([max.to_string(), "--".into(), format!("{base}/{filename}")])
        .with_output_file(File::create(&path).map_err(internal)?);
    checked(ops, command, deadline, "Node.js download failed").await?;
    Ok(path)
}

fn checksum(text: &str, filename: &str) -> Result<String, ResponseError> {
    let mut matches = text.lines().filter_map(|line| {
        let (hash, name) = line.split_once("  ")?;
        (name == filename).then_some(hash)
    });
    let Some(hash) = matches.next() else {
        return Err(conflict(
            "The signed Node.js checksums do not list this archive",
        ));
    };
    if hash.len() != 64 || HEXLOWER.decode(hash.as_bytes()).is_err() || matches.next().is_some() {
        return Err(conflict("Invalid signed Node.js checksum"));
    }
    Ok(hash.to_owned())
}

fn verify_archive(path: &Path, expected: &str) -> Result<PathBuf, ResponseError> {
    let file = File::open(path).map_err(internal)?;
    let mut hash = Context::new(&SHA256);
    let mut input = file.take(ARCHIVE_MAX + 1);
    let mut buffer = vec![0; 64 * 1024];
    let mut total = 0;
    loop {
        let count = input.read(&mut buffer).map_err(internal)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        hash.update(&buffer[..count]);
    }
    if total > ARCHIVE_MAX || HEXLOWER.encode(hash.finish().as_ref()) != expected {
        return Err(conflict(
            "Node.js archive checksum does not match the signed release",
        ));
    }
    Ok(path.to_owned())
}

fn extract(tar: &Path, root: &str, destination: &Path) -> Result<(), ResponseError> {
    fs::create_dir(destination).map_err(internal)?;
    let mut archive = tar::Archive::new(File::open(tar).map_err(internal)?);
    for entry in archive.entries().map_err(internal)? {
        let mut entry = entry.map_err(internal)?;
        let path = entry.path().map_err(internal)?.into_owned();
        let relative = path.strip_prefix(root).map_err(internal)?;
        if relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(conflict("Invalid path in Node.js archive"));
        }
        if relative.as_os_str().is_empty() {
            if entry.header().entry_type().is_dir() {
                continue;
            }
            return Err(conflict("Invalid Node.js archive root"));
        }
        let target = destination.join(relative);
        let kind = entry.header().entry_type();
        let parent = target
            .parent()
            .ok_or_else(|| internal("invalid archive path"))?;
        fs::create_dir_all(parent).map_err(internal)?;
        if kind.is_dir() {
            fs::create_dir_all(target).map_err(internal)?;
        } else if kind.is_file() {
            let mut file = File::create_new(target).map_err(internal)?;
            io::copy(&mut entry, &mut file).map_err(internal)?;
            let mode = entry.header().mode().map_err(internal)?;
            file.set_permissions(Permissions::from_mode(if mode & 0o111 == 0 {
                0o644
            } else {
                0o755
            }))
            .map_err(internal)?;
            file.sync_all().map_err(internal)?;
        } else if kind.is_symlink() {
            let link = entry.link_name().map_err(internal)?;
            let expected = match relative.to_str() {
                Some("bin/npm") => "../lib/node_modules/npm/bin/npm-cli.js",
                Some("bin/npx") => "../lib/node_modules/npm/bin/npx-cli.js",
                Some("bin/corepack") => "../lib/node_modules/corepack/dist/corepack.js",
                _ => return Err(conflict("Unexpected symlink in Node.js archive")),
            };
            if link.as_deref() != Some(Path::new(expected)) {
                return Err(conflict("Invalid symlink in Node.js archive"));
            }
            std::os::unix::fs::symlink(expected, target).map_err(internal)?;
        } else {
            return Err(conflict("Unexpected entry in Node.js archive"));
        }
    }
    for path in ["bin/node", "lib/node_modules/npm/bin/npm-cli.js"] {
        let file = fs::symlink_metadata(destination.join(path)).map_err(internal)?;
        if !file.is_file() || file.mode() & 0o111 == 0 {
            return Err(conflict("The Node.js archive is missing an executable"));
        }
    }
    File::create_new(destination.join(MARKER))
        .and_then(|file| file.sync_all())
        .map_err(internal)?;
    sync_tree(destination).map_err(internal)
}

fn sync_tree(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_tree(&entry.path())?;
        }
    }
    fs::set_permissions(path, Permissions::from_mode(0o755))?;
    File::open(path)?.sync_all()
}

fn publish(staged: &Path, destination: &Path) -> Result<(), ResponseError> {
    rename(staged, destination).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            conflict("A runtime with this version is already installed")
        } else {
            internal(error)
        }
    })?;
    sync_rename(staged, destination)
}

fn rename(source: &Path, destination: &Path) -> io::Result<()> {
    let result = source.with_nix_path(|source| {
        destination.with_nix_path(|destination| {
            // Call the kernel directly for musl. Both C strings outlive the syscall.
            unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    libc::AT_FDCWD,
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        })
    })??;
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn sync_rename(source: &Path, destination: &Path) -> Result<(), ResponseError> {
    let sync = |path: &Path| {
        File::open(
            path.parent()
                .ok_or_else(|| io::Error::other("missing parent"))?,
        )?
        .sync_all()
    };
    if let Err(error) = sync(destination).and_then(|_| sync(source)) {
        rename(destination, source)
            .and_then(|_| sync(source))
            .and_then(|_| sync(destination))
            .map_err(internal)?;
        return Err(internal(error));
    }
    Ok(())
}

fn remove_node(fs: &FsRoot, version: &str) -> Result<(), ResponseError> {
    let root = Path::new(NODE_DIR).join(version);
    if apps(fs, None)?
        .iter()
        .any(|app| app.executable.starts_with(&root))
    {
        return Err(conflict("A hosted app still uses this Node.js version"));
    }
    if !managed(fs, version) {
        return Err(conflict(
            "This Node.js version was not installed by the panel",
        ));
    }
    let stage = TempDir::with_prefix_in(".remove-", fs.system_path(NODE_DIR)).map_err(internal)?;
    let source = fs.system_path(NODE_DIR).join(version);
    let discarded = stage.path().join("runtime");
    rename(&source, &discarded).map_err(internal)?;
    sync_rename(&source, &discarded)
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        os::unix::process::ExitStatusExt,
        pin::Pin,
        process::{ExitStatus, Output},
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::{command::CommandRunner, config_txn::RecoveryHealth};

    struct Installer {
        archive: Vec<u8>,
        reject_signature: bool,
        corrupt_archive: bool,
        calls: Mutex<Vec<Command>>,
    }

    impl Installer {
        fn fixture(reject_signature: bool, corrupt_archive: bool) -> Arc<Self> {
            let platform = if env::consts::ARCH == "x86_64" {
                "linux-x64"
            } else {
                "linux-arm64"
            };
            let root = format!("node-v24.3.0-{platform}");
            let mut builder = tar::Builder::new(Vec::new());
            for path in ["bin/node", "lib/node_modules/npm/bin/npm-cli.js"] {
                let data = b"runtime fixture";
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o755);
                header.set_size(data.len() as u64);
                builder
                    .append_data(&mut header, format!("{root}/{path}"), &data[..])
                    .unwrap();
            }
            Arc::new(Self {
                archive: builder.into_inner().unwrap(),
                reject_signature,
                corrupt_archive,
                calls: Mutex::default(),
            })
        }
    }

    impl CommandRunner for Installer {
        fn run<'a>(
            &'a self,
            cmd: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                use std::io::Write;
                self.calls.lock().unwrap().push(cmd.clone());
                let mut success = true;
                if cmd.program == "/usr/bin/gpgv" {
                    assert!(cmd.args.iter().any(|arg| arg == "--homedir"));
                    let keyring = cmd.args.iter().position(|arg| arg == "--keyring").unwrap();
                    assert_eq!(fs::read(&cmd.args[keyring + 1]).unwrap(), KEYRING);
                    success = !self.reject_signature;
                } else {
                    assert_eq!(cmd.program, "/usr/bin/prlimit");
                    let mut dest = cmd.output_file().unwrap();
                    let remote = cmd.args.last().unwrap().to_str().unwrap();
                    if remote.ends_with("index.json") {
                        dest.write_all(br#"[{"version":"v24.4.0","lts":false},{"version":"v24.3.0","lts":"LTS"}]"#)?;
                    } else if remote.ends_with("SHASUMS256.txt") {
                        let platform = if env::consts::ARCH == "x86_64" {
                            "linux-x64"
                        } else {
                            "linux-arm64"
                        };
                        writeln!(
                            dest,
                            "{}  node-v24.3.0-{platform}.tar.xz",
                            HEXLOWER.encode(digest(&SHA256, &self.archive).as_ref())
                        )?;
                    } else if remote.ends_with(".txt.sig") {
                        dest.write_all(b"signature fixture")?;
                    } else if cmd.args.iter().any(|arg| arg == "/usr/bin/xz") {
                        dest.write_all(&self.archive)?;
                    } else if self.corrupt_archive {
                        dest.write_all(b"this archive is corrupt")?;
                    } else {
                        assert!(remote.starts_with("https://nodejs.org/dist/v24.3.0/"));
                        dest.write_all(&self.archive)?;
                    }
                }
                Ok(Output {
                    status: ExitStatus::from_raw(if success { 0 } else { 256 }),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            })
        }
    }

    #[test]
    fn publish_refuses_to_replace_an_existing_runtime_directory() {
        let root = tempfile::tempdir().unwrap();
        let staged = root.path().join("staged");
        let destination = root.path().join("installed");
        fs::create_dir(&staged).unwrap();
        fs::create_dir(&destination).unwrap();
        fs::write(staged.join(MARKER), b"").unwrap();

        let error = publish(&staged, &destination).unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(staged.join(MARKER).is_file());
        assert!(fs::read_dir(&destination).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn node_install_publishes_a_verified_tree_and_refuses_removal_while_in_use() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("opt")).unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        super::super::tests::install_network_fixture(&fs);
        let runner = Installer::fixture(false, false);
        let ops = Operations::new(fs.clone(), runner, RecoveryHealth::default());
        let deadline = Instant::now() + Duration::from_secs(30);
        change(&ops, RuntimeAction::NodeInstall { major: 24 }, deadline)
            .await
            .unwrap();
        let runtime = Path::new(NODE_DIR).join("24.3.0");
        let exe = runtime.join("bin/node");
        assert!(managed(&fs, "24.3.0"));
        assert!(trusted_executable(&fs, &exe, &runtime).is_some());
        let id = "1".repeat(32);
        let record = App {
            id: id.clone(),
            user: "alice".into(),
            domain: "alice.example.test".into(),
            enabled: false,
            published: false,
            executable: exe,
            spec: StoredAppSpec {
                kind: RuntimeKind::Node,
                version: "24.3.0".into(),
                path: "/".into(),
                root: "apps/demo".into(),
                args: vec!["app.js".into()],
                env: BTreeMap::new(),
                limits: HostedLimits {
                    memory_mb: 128,
                    cpu_percent: 50,
                    tasks_max: 32,
                },
                port: Some(20000),
                start_command: StartCommand::Runtime,
            },
        };
        fs.durable_private_directory(Path::new(STATE)).unwrap();
        let path = app_path("alice", &id);
        fs.write_atomic(
            &path,
            &serde_json::to_vec(&record).unwrap(),
            0o600,
            agent_owner(),
        )
        .unwrap();
        assert!(matches!(
            remove_node(&fs, "24.3.0").unwrap_err().code,
            ErrorCode::Conflict
        ));
        fs.remove_file(&path).unwrap();
        change(
            &ops,
            RuntimeAction::NodeRemove {
                version: "24.3.0".into(),
            },
            deadline,
        )
        .await
        .unwrap();
        assert!(
            !root
                .path()
                .join(runtime.strip_prefix("/").unwrap())
                .exists()
        );
    }

    #[tokio::test]
    async fn signature_or_checksum_failure_leaves_no_runtime_or_staging_tree() {
        for (bad_signature, bad_archive) in [(true, false), (false, true)] {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir(root.path().join("opt")).unwrap();
            let fs = FsRoot::new(root.path()).unwrap();
            super::super::tests::install_network_fixture(&fs);
            let runner = Installer::fixture(bad_signature, bad_archive);
            let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
            let result = change(
                &ops,
                RuntimeAction::NodeInstall { major: 24 },
                Instant::now() + Duration::from_secs(30),
            )
            .await;
            assert!(result.is_err());
            assert!(
                fs::read_dir(fs.system_path(NODE_DIR))
                    .unwrap()
                    .next()
                    .is_none()
            );
            let calls = runner.calls.lock().unwrap();
            assert_eq!(
                calls.iter().any(|cmd| cmd
                    .args
                    .iter()
                    .any(|arg| arg.to_string_lossy().ends_with(".tar.xz"))),
                !bad_signature
            );
            assert!(
                !calls
                    .iter()
                    .any(|cmd| cmd.args.iter().any(|arg| arg == "/usr/bin/xz"))
            );
        }
    }
}
