use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File, Permissions},
    io::{self, Read},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use lpanel_proto::validate;
use rustix::mount::MountFlags;
use serde::Deserialize;

use super::{CLI, descriptor_path};
use crate::{
    command::{Command, CommandRunner},
    fs_root::directory_path,
    fs_root::{FsRoot, Owner},
    site::agent_owner,
};

#[cfg(target_arch = "x86_64")]
const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";
#[cfg(target_arch = "aarch64")]
const LOADER: &str = "/lib/ld-linux-aarch64.so.1";
#[cfg(target_arch = "x86_64")]
const MULTIARCH: &str = "x86_64-linux-gnu";
#[cfg(target_arch = "aarch64")]
const MULTIARCH: &str = "aarch64-linux-gnu";

const COMPOSER: &str = "/opt/lpanel/tools/bin/composer";
const MAX_VERSIONS: usize = 32;
const MAX_MODULES: usize = 64;
const CLI_TOOLS: &[&str] = &["phpize", "php-config"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    allowed: Option<Vec<String>>,
    preferred: Option<String>,
    plan_default: Option<String>,
}

#[derive(Default)]
pub(crate) struct PhpCli {
    pub(crate) versions: Vec<String>,
    default: Option<String>,
}

pub(crate) async fn policy(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    user: &str,
) -> io::Result<PhpCli> {
    validate::account_name(user).map_err(|error| io::Error::other(error.message))?;
    let output = runner
        .run(
            &Command::new(CLI, Duration::from_secs(4))
                .args(["php-cli-policy", user])
                .clear_environment()
                .stdout_limit(1024)
                .stop_after_stdout_limit(),
        )
        .await?;
    if !output.status.success() || output.stdout.len() >= 1024 {
        return Err(io::Error::other("PHP CLI policy lookup failed"));
    }
    let raw: Policy = serde_json::from_slice(&output.stdout)?;
    if raw
        .allowed
        .iter()
        .any(|versions| versions.len() > MAX_VERSIONS)
        || raw
            .allowed
            .iter()
            .flatten()
            .chain(raw.preferred.as_ref())
            .chain(raw.plan_default.as_ref())
            .any(|version| validate::php_version_name(version).is_err())
    {
        return Err(io::Error::other("invalid PHP CLI policy"));
    }
    let installed =
        crate::php_versions::installed(fs).map_err(|error| io::Error::other(error.message))?;
    let versions: Vec<_> = installed
        .into_iter()
        .filter(|version| {
            raw.allowed
                .as_ref()
                .is_none_or(|list| list.contains(version))
        })
        .filter(|version| executable(fs, &tool("php", version)).is_some())
        .collect();
    if versions.len() > MAX_VERSIONS {
        return Err(io::Error::other("too many installed PHP versions"));
    }
    let server_default = crate::php_versions::default_version(fs, &versions)
        .map_err(|error| io::Error::other(error.message))?;
    let default = raw
        .preferred
        .into_iter()
        .chain(raw.plan_default)
        .chain(server_default)
        .find(|version| versions.contains(version))
        .or_else(|| versions.last().cloned());
    Ok(PhpCli { versions, default })
}

fn tool(name: &str, version: &str) -> PathBuf {
    Path::new("/usr/bin").join(format!("{name}{version}"))
}

pub(crate) fn executable(fs: &FsRoot, path: &Path) -> Option<File> {
    fs.open_trusted_file(path, 0o6022)
        .ok()
        .filter(|file| file.metadata().is_ok_and(|meta| meta.mode() & 0o001 != 0))
}

fn link_name(directory: &File, name: &OsStr) -> io::Result<PathBuf> {
    let target = rustix::fs::readlinkat(directory, name, Vec::new())?;
    Ok(PathBuf::from(OsStr::from_bytes(target.as_bytes())))
}

fn basename(path: &Path) -> io::Result<&OsStr> {
    path.file_name()
        .ok_or_else(|| io::Error::other("invalid PHP package path"))
}

fn one_component(path: &Path) -> io::Result<&OsStr> {
    let name = basename(path)?;
    if Path::new(name) != path {
        return Err(io::Error::other("unexpected PHP package link target"));
    }
    Ok(name)
}

fn composer(fs: &FsRoot) -> Option<File> {
    let path = Path::new("/opt/lpanel/tools/composer");
    let directory = fs.trusted_directory(path).ok()?;
    let current = link_name(&directory, OsStr::new("current")).ok()?;
    let version = one_component(&current).ok()?;
    fs.trusted_directory(&path.join(version)).ok()?;
    executable(fs, &path.join(version).join("composer.phar"))
}

fn module_config(fs: &FsRoot, scan: &File, name: &OsStr, modules: &Path) -> io::Result<File> {
    match FsRoot::open_trusted_file_at(scan, name, 0o022) {
        Ok(file) => Ok(file),
        Err(initial) => {
            let target = link_name(scan, name).map_err(|_| initial)?;
            let relative = target
                .strip_prefix(modules)
                .or_else(|_| target.strip_prefix("../../mods-available"))
                .map_err(io::Error::other)?;
            fs.open_trusted_file(&modules.join(one_component(relative)?), 0o022)
        }
    }
}

fn mount_file(
    fs: &FsRoot,
    root: &Path,
    name: &Path,
    source: &File,
    bind: &impl Fn(&Path, &Path, MountFlags) -> io::Result<()>,
) -> io::Result<()> {
    let target = root.join(name.strip_prefix("/").map_err(io::Error::other)?);
    directories(
        fs,
        target
            .parent()
            .ok_or_else(|| io::Error::other("missing mount directory"))?,
    )?;
    fs.write_atomic(&target, b"", 0o555, agent_owner())?;
    bind(
        &descriptor_path(source),
        &fs.system_path("/")
            .join(target.strip_prefix("/").map_err(io::Error::other)?),
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
    )
}

fn directories(fs: &FsRoot, path: &Path) -> io::Result<()> {
    if fs.trusted_directory(path).is_ok() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        directories(fs, parent)?;
    }
    fs.ensure_public_directory(path).map(|_| ())
}

type MountFile = (PathBuf, File);

fn library(fs: &FsRoot, path: &Path) -> io::Result<MountFile> {
    let usr = Path::new("/usr/lib").join(MULTIARCH);
    let lib = Path::new("/lib").join(MULTIARCH);
    if path != Path::new(LOADER) && !path.starts_with(&usr) && !path.starts_with(&lib) {
        return Err(io::Error::other("unexpected PHP library path"));
    }
    let relative = if path == Path::new(LOADER) {
        Path::new(basename(path)?)
    } else {
        path.strip_prefix(&usr)
            .or_else(|_| path.strip_prefix(&lib))
            .map_err(io::Error::other)?
    };
    let library = usr.join(relative);
    let parent = library
        .parent()
        .ok_or_else(|| io::Error::other("missing library directory"))?;
    let directory = fs.trusted_directory(parent)?;
    let mut name = basename(&library)?.to_owned();
    for _ in 0..4 {
        match FsRoot::open_trusted_file_at(&directory, &name, 0o6022) {
            Ok(file) => return Ok((path.to_owned(), file)),
            Err(initial) => {
                let target = link_name(&directory, &name).map_err(|_| initial)?;
                let target = target
                    .strip_prefix(&usr)
                    .or_else(|_| target.strip_prefix(&lib))
                    .unwrap_or(&target);
                name = one_component(target)?.to_owned();
            }
        }
    }
    Err(io::Error::other("too many PHP library links"))
}

async fn dependencies(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    path: &Path,
    mounted: &mut BTreeSet<PathBuf>,
    files: &mut Vec<MountFile>,
) -> io::Result<()> {
    let result = runner
        .run(
            &Command::new(LOADER, Duration::from_secs(2))
                .args([Path::new("--list"), path])
                .working_directory(PathBuf::from("/"))
                .clear_environment()
                .stdout_limit(16 * 1024)
                .stop_after_stdout_limit(),
        )
        .await?;
    if !result.status.success() || result.stdout.len() >= 16 * 1024 {
        return Err(io::Error::other("could not resolve jailed PHP libraries"));
    }
    for line in std::str::from_utf8(&result.stdout)
        .map_err(io::Error::other)?
        .lines()
    {
        let line = line.trim();
        if line.is_empty() || line.starts_with("linux-vdso.so.") {
            continue;
        }
        let entry = line.split_once(" => ").map_or(line, |(_, target)| target);
        let path = Path::new(entry.split_ascii_whitespace().next().unwrap_or_default());
        if mounted.insert(path.to_owned()) {
            files.push(library(fs, path)?);
        }
    }
    Ok(())
}

struct VersionFiles {
    files: Vec<MountFile>,
    /// Only module directives from the installed CLI configuration enter the jail.
    ini: String,
    development: Vec<PathBuf>,
}

async fn version_files(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    owner: Owner,
    version: &str,
    mounted: &mut BTreeSet<PathBuf>,
) -> io::Result<VersionFiles> {
    let program = tool("php", version);
    let file = executable(fs, &program).ok_or_else(|| io::Error::other("PHP CLI disappeared"))?;
    let mut files = vec![(program.clone(), file)];
    dependencies(fs, runner, &program, mounted, &mut files).await?;
    for name in CLI_TOOLS {
        let path = tool(name, version);
        if let Some(file) = executable(fs, &path) {
            files.push((path, file));
        }
    }

    let scan = Path::new("/etc/php").join(version).join("cli/conf.d");
    let mut ini = String::new();
    let mut development = Vec::new();
    if let Ok(scan) = fs.trusted_directory(&scan) {
        let entries = fs::read_dir(directory_path(&scan))?
            .take(MAX_MODULES + 1)
            .collect::<Result<Vec<_>, _>>()?;
        if entries.len() > MAX_MODULES {
            return Err(io::Error::other("too many PHP CLI module configurations"));
        }
        let modules = Path::new("/etc/php").join(version).join("mods-available");
        let mut configs: Vec<_> = entries.into_iter().map(|entry| entry.file_name()).collect();
        configs.sort_unstable();
        let extension_dir = extension_dir(runner, owner, &program).await?;
        if executable(fs, &tool("phpize", version)).is_some() {
            development.extend([
                extension_dir.join("build"),
                Path::new("/usr/include/php").join(basename(&extension_dir)?),
            ]);
        }
        for name in configs {
            if Path::new(&name)
                .extension()
                .is_none_or(|suffix| suffix != "ini")
            {
                continue;
            }
            let mut contents = String::new();
            module_config(fs, &scan, &name, &modules)?
                .take(8193)
                .read_to_string(&mut contents)?;
            if contents.len() > 8192 {
                return Err(io::Error::other("PHP module configuration is too large"));
            }
            for (kind, name) in contents.lines().filter_map(module_directive) {
                let path = if name.ends_with(".so") {
                    extension_dir.join(name)
                } else {
                    extension_dir.join(format!("{name}.so"))
                };
                if mounted.insert(path.clone()) {
                    fs.trusted_directory(&extension_dir)?;
                    let file = fs.open_trusted_file(&path, 0o6022)?;
                    files.push((path.clone(), file));
                    dependencies(fs, runner, &path, mounted, &mut files).await?;
                }
                ini.push_str(&format!("{kind}={}\n", path.display()));
            }
        }
    }
    Ok(VersionFiles {
        files,
        ini,
        development,
    })
}

fn module_directive(line: &str) -> Option<(&str, &str)> {
    let (kind, name) = line
        .split_once(';')
        .map_or(line, |(before, _)| before)
        .split_once('=')?;
    let (kind, name) = (kind.trim(), name.trim().trim_matches(['"', '\'']));
    (matches!(kind, "extension" | "zend_extension")
        && !name.is_empty()
        && name.len() <= 96
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
        && !matches!(name, "." | ".."))
    .then_some((kind, name))
}

async fn extension_dir(
    runner: &dyn CommandRunner,
    owner: Owner,
    program: &Path,
) -> io::Result<PathBuf> {
    if owner.uid < 1000 || owner.gid < 1000 {
        return Err(io::Error::other("invalid PHP CLI execution identity"));
    }
    let result = runner
        .run(
            &Command::new("/usr/bin/setpriv", Duration::from_secs(2))
                .args([
                    format!("--reuid={}", owner.uid),
                    format!("--regid={}", owner.gid),
                    "--clear-groups".to_owned(),
                    "--no-new-privs".to_owned(),
                    "--".to_owned(),
                ])
                .args([program.as_os_str()])
                .args(["-n", "-r", "echo PHP_EXTENSION_DIR;"])
                .working_directory(PathBuf::from("/"))
                .clear_environment()
                .stdout_limit(128)
                .stop_after_stdout_limit(),
        )
        .await?;
    let path = std::str::from_utf8(&result.stdout).map_err(io::Error::other)?;
    if result.status.success()
        && path.strip_prefix("/usr/lib/php/").is_some_and(|api| {
            (7..=10).contains(&api.len()) && api.bytes().all(|c| c.is_ascii_digit())
        })
    {
        Ok(path.into())
    } else {
        Err(io::Error::other("invalid PHP extension directory"))
    }
}

pub(super) async fn jail(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    root: &Path,
    owner: Owner,
    cli: &PhpCli,
    bind: &impl Fn(&Path, &Path, MountFlags) -> io::Result<()>,
) -> io::Result<()> {
    if cli.versions.is_empty() {
        return Ok(());
    }
    let bin = root.join("usr/bin");
    let bin_path = fs.ensure_public_directory(&bin)?;
    let loader = library(fs, Path::new(LOADER))?;
    mount_file(fs, root, &loader.0, &loader.1, bind)?;
    let mut mounted = BTreeSet::from([loader.0]);
    let mut available = Vec::new();
    for version in &cli.versions {
        let mut dependencies = mounted.clone();
        let VersionFiles {
            files,
            ini,
            development,
        } = match version_files(fs, runner, owner, version, &mut dependencies).await {
            Ok(files) => files,
            Err(error) => {
                tracing::warn!(%version, %error, "could not prepare jailed PHP version");
                continue;
            }
        };
        mounted = dependencies;
        available.push(version);
        for (name, file) in files {
            mount_file(fs, root, &name, &file, bind)?;
        }
        for path in development {
            if let Ok(source) = fs.trusted_directory(&path) {
                let relative = path.strip_prefix("/").map_err(io::Error::other)?;
                let target = root.join(relative);
                if mounted.insert(path) {
                    directories(fs, &target)?;
                    bind(
                        &descriptor_path(&source),
                        &fs.system_path("/")
                            .join(target.strip_prefix("/").map_err(io::Error::other)?),
                        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
                    )?;
                }
            }
        }
        let config = root.join("etc/php").join(version).join("cli");
        directories(fs, &config)?;
        fs.write_atomic(config.join("php.ini"), ini.as_bytes(), 0o444, agent_owner())?;
    }
    if let Some(version) = cli
        .default
        .as_ref()
        .filter(|version| available.contains(version))
        .or_else(|| available.last().copied())
    {
        for name in std::iter::once(&"php").chain(CLI_TOOLS) {
            let target = format!("{name}{version}");
            if fs.open_trusted_file(&bin.join(&target), 0o6022).is_ok() {
                symlink(target, bin_path.join(name))?;
            }
        }
        if let Some(file) = composer(fs) {
            mount_file(fs, root, Path::new("/usr/bin/composer"), &file, bind)?;
        }
    }
    symlink("../../bin/busybox", bin_path.join("env"))?;
    Ok(())
}

pub(crate) fn cron_bin(fs: &FsRoot, cli: &PhpCli) -> io::Result<tempfile::TempDir> {
    let parent = fs.ensure_public_directory(Path::new("/run/lpanel/php-cli"))?;
    let dir = tempfile::Builder::new()
        .prefix("cron-")
        .tempdir_in(parent)?;
    for program in ["/usr/bin", "/bin", "/opt/lpanel/tools/bin"] {
        let Ok(source) = fs.trusted_directory(Path::new(program)) else {
            continue;
        };
        for entry in fs::read_dir(directory_path(&source))? {
            let name = entry?.file_name();
            if name.as_encoded_bytes().starts_with(b"php")
                || name.as_encoded_bytes().starts_with(b"phar")
                || name == "composer"
            {
                continue;
            }
            match symlink(Path::new(program).join(&name), dir.path().join(name)) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
    }
    for version in &cli.versions {
        for name in std::iter::once(&"php").chain(CLI_TOOLS) {
            let target = tool(name, version);
            if executable(fs, &target).is_some() {
                symlink(target, dir.path().join(format!("{name}{version}")))?;
            }
        }
    }
    if let Some(version) = &cli.default {
        for name in std::iter::once(&"php").chain(CLI_TOOLS) {
            let target = tool(name, version);
            if executable(fs, &target).is_some() {
                symlink(target, dir.path().join(name))?;
            }
        }
        if composer(fs).is_some() {
            symlink(COMPOSER, dir.path().join("composer"))?;
        }
    }
    fs::set_permissions(dir.path(), Permissions::from_mode(0o755))?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, os::unix::process::ExitStatusExt, process::Output};

    use super::*;
    use crate::command::test_support::FakeRunner;

    fn output(bytes: impl Into<Vec<u8>>) -> io::Result<Output> {
        Ok(Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: bytes.into(),
            stderr: Vec::new(),
        })
    }

    fn fixture(root: &Path) -> FsRoot {
        for dir in [
            "etc/php/8.5/fpm",
            "etc/php/8.6/fpm",
            "run/lpanel",
            "run/lpanel-ssh/alice/usr",
            "home/bob",
            "usr/bin",
            "usr/sbin",
            "opt/lpanel/tools/bin",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let fs = FsRoot::new(root).unwrap();
        fs::create_dir_all(root.join("usr/lib").join(MULTIARCH)).unwrap();
        fs.write_atomic(
            Path::new("/usr/lib")
                .join(MULTIARCH)
                .join(Path::new(LOADER).file_name().unwrap()),
            b"loader",
            0o755,
            agent_owner(),
        )
        .unwrap();
        fs.write_atomic(
            "/opt/lpanel/tools/bin/wp",
            b"test phar",
            0o755,
            agent_owner(),
        )
        .unwrap();
        for version in ["8.5", "8.6"] {
            for (path, contents) in [
                (format!("/usr/sbin/php-fpm{version}"), "fpm"),
                (format!("/usr/bin/php{version}"), version),
                (format!("/usr/bin/php-config{version}"), "config"),
            ] {
                fs.write_atomic(path, contents.as_bytes(), 0o755, agent_owner())
                    .unwrap();
            }
        }
        fs
    }

    #[tokio::test]
    async fn jail_mounts_only_the_approved_executables_and_keeps_aliases_out_of_home() {
        let temp = tempfile::tempdir().unwrap();
        let fs = fixture(temp.path());
        let policy_result = br#"{"allowed":["8.6"],"preferred":"8.5","plan_default":null}"#;
        let runner = FakeRunner::new([output(policy_result.to_vec()), output(b"\n".to_vec())]);
        let cli = policy(&fs, &runner, "alice").await.unwrap();
        assert_eq!(cli.versions, ["8.6"]);
        assert_eq!(cli.default.as_deref(), Some("8.6"));
        let root = Path::new("/run/lpanel-ssh/alice");
        let mounted = RefCell::new(Vec::new());
        jail(
            &fs,
            &runner,
            root,
            agent_owner(),
            &cli,
            &|source, target, flags| {
                assert!(
                    flags.contains(MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV)
                );
                mounted
                    .borrow_mut()
                    .push((target.file_name().unwrap().to_owned(), fs::read(source)?));
                Ok(())
            },
        )
        .await
        .unwrap();
        let parent = temp.path().join("run/lpanel-ssh/alice/usr/bin");
        assert_eq!(fs::metadata(&parent).unwrap().uid(), agent_owner().uid);
        assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o022, 0);
        assert_eq!(
            fs::read_link(parent.join("php")).unwrap(),
            Path::new("php8.6")
        );
        assert_eq!(
            fs::read_link(parent.join("php-config")).unwrap(),
            Path::new("php-config8.6")
        );
        assert!(!parent.join("php8.5").exists());
        assert!(!parent.join("php-config8.5").exists());
        assert!(
            mounted
                .borrow()
                .iter()
                .any(|(path, contents)| path == "php8.6" && contents == b"8.6")
        );
        assert_eq!(runner.calls().len(), 2);

        let cron = cron_bin(&fs, &cli).unwrap();
        assert_eq!(
            fs::read_link(cron.path().join("php")).unwrap(),
            Path::new("/usr/bin/php8.6")
        );
        assert!(!cron.path().join("php8.5").is_symlink());
        assert!(!cron.path().join("php-config8.5").is_symlink());
        assert_eq!(
            fs::read_link(cron.path().join("php-config8.6")).unwrap(),
            Path::new("/usr/bin/php-config8.6")
        );
        assert_eq!(
            fs::read_link(cron.path().join("wp")).unwrap(),
            Path::new("/opt/lpanel/tools/bin/wp")
        );
        assert_eq!(fs::metadata(cron.path()).unwrap().mode() & 0o022, 0);
    }

    #[tokio::test]
    async fn cli_refuses_symlinked_binaries_libraries_and_jail_destinations() {
        let temp = tempfile::tempdir().unwrap();
        let fs = fixture(temp.path());
        let peer = temp.path().join("home/bob");
        let victim = peer.join("php");
        fs::write(&victim, b"other account").unwrap();
        fs::remove_file(temp.path().join("usr/bin/php8.6")).unwrap();
        symlink(&victim, temp.path().join("usr/bin/php8.6")).unwrap();
        let runner = FakeRunner::new([output(
            br#"{"allowed":["8.6"],"preferred":"8.6","plan_default":null}"#.to_vec(),
        )]);
        assert!(
            policy(&fs, &runner, "alice")
                .await
                .unwrap()
                .versions
                .is_empty()
        );

        let libraries = Path::new("/usr/lib").join(MULTIARCH);
        symlink(
            &victim,
            temp.path()
                .join(libraries.strip_prefix("/").unwrap())
                .join("libbad.so"),
        )
        .unwrap();
        assert!(library(&fs, &libraries.join("libbad.so")).is_err());

        symlink(&peer, temp.path().join("run/lpanel-ssh/alice/usr/bin")).unwrap();
        let cli = PhpCli {
            versions: vec!["8.5".into()],
            default: Some("8.5".into()),
        };
        assert!(
            jail(
                &fs,
                &runner,
                Path::new("/run/lpanel-ssh/alice"),
                agent_owner(),
                &cli,
                &|_, _, _| panic!("mounted through a symlink"),
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read_dir(peer).unwrap().count(), 1);
        assert_eq!(fs::read(victim).unwrap(), b"other account");
    }
}
