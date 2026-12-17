use std::{
    collections::BTreeSet,
    os::unix::fs::{PermissionsExt, symlink},
};

use crate::config_txn::{ConfigError, ConfigTxn};

use super::*;

pub(super) const SURY_REPOSITORY: &str = "https://packages.sury.org/php";
// DEB.SURY.ORG Automatic Signing Key, 15058500A0235D97F5D10063B188E2B695BD4743.
pub(super) const SURY_KEY: &str = include_str!("../../templates/php-sury-signing-key.asc");
pub(super) const ONDREJ_PPA: &str = "https://ppa.launchpadcontent.net/ondrej/php/ubuntu";
// Launchpad archive signing_key_fingerprint, B8DC7E53946656EFBCE4C1DD71DAEAAB4AD4CAB6.
const ONDREJ_PPA_KEY: &str = include_str!("../../templates/php-ondrej-ppa-signing-key.asc");
pub(super) const LEGACY_PREFERENCES: &[u8] = b"Package: php[0-9]* php-common\nPin: release o=deb.sury.org\nPin-Priority: 100\n\nPackage: *\nPin: release o=deb.sury.org\nPin-Priority: -1\n";

const PREFERENCES_DIR: &str = "/etc/apt/preferences.d";
const SOURCES_DIR: &str = "/etc/apt/sources.list.d";
const PIN_COMMENT: &str = "Explanation: System libraries approved by a LUDOM PANEL administrator";
pub(super) const MAX_APPROVED_PACKAGES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Repository {
    Ppa,
    Sury,
}

impl Repository {
    pub(super) fn uri(self) -> &'static str {
        match self {
            Self::Ppa => ONDREJ_PPA,
            Self::Sury => SURY_REPOSITORY,
        }
    }

    fn origin(self) -> &'static str {
        match self {
            Self::Ppa => "LP-PPA-ondrej-php",
            Self::Sury => "deb.sury.org",
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Ppa => "Ondřej Surý’s PHP PPA",
            Self::Sury => "packages.sury.org",
        }
    }

    pub(super) fn source(self, os: &Distribution) -> String {
        let key = match self {
            Self::Ppa => ONDREJ_PPA_KEY,
            Self::Sury => SURY_KEY,
        };
        let mut source = format!(
            "Types: deb\nURIs: {}/\nSuites: {}\nComponents: main\nSigned-By:\n",
            self.uri(),
            os.suite
        );
        for line in key.lines() {
            source.push(' ');
            source.push_str(if line.is_empty() { "." } else { line });
            source.push('\n');
        }
        source
    }

    pub(super) fn preferences(self, approved: &BTreeSet<String>) -> String {
        self.render_preferences(approved, -1, true)
    }

    fn render_preferences(
        self,
        approved: &BTreeSet<String>,
        default: i32,
        block_metapackages: bool,
    ) -> String {
        let origin = self.origin();
        let mut contents = format!(
            "Package: php[0-9]* php-common php-*-common\nPin: release o={origin}\nPin-Priority: 501\n\n"
        );
        if block_metapackages {
            // APT uses the first matching package-specific pin. Keep shared
            // PHP helpers eligible and block default-PHP switches in discovery.
            contents.push_str(&format!(
                "Package: php:any /^php-/:any\nPin: release o={origin}\nPin-Priority: -1\n\n"
            ));
        }
        if !approved.is_empty() {
            let names = approved
                .iter()
                .map(|name| format!("{name}:any"))
                .collect::<Vec<_>>();
            contents.push_str(&format!(
                "{PIN_COMMENT}\nPackage: {}\nPin: release o={origin}\nPin-Priority: 501\n\n",
                names.join(" ")
            ));
        }
        // An architecture-qualified catch-all remains a package-specific
        // pin even when APT::Default-Release matches the vendor suite.
        contents.push_str(&format!(
            "Package: *:any\nPin: release o={origin}\nPin-Priority: {default}\n"
        ));
        contents
    }

    pub(super) fn index_arch<'a>(self, index: &'a str, os: &Distribution) -> Option<&'a str> {
        let mut fields = index.split_whitespace();
        let uri = fields.next()?.trim_end_matches('/');
        let suite = fields.next()?.strip_suffix("/main")?;
        let arch = fields.next()?;
        (uri == self.uri()
            && suite == os.suite
            && fields.next() == Some("Packages")
            && fields.next().is_none())
        .then_some(arch)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PinFormat {
    Legacy,
    BeforeMetapackagePin,
    Current,
}

#[derive(Debug)]
pub(super) struct ManagedRepository {
    pub(super) repository: Repository,
    pub(super) pin_format: PinFormat,
    pub(super) approved: BTreeSet<String>,
}

impl ManagedRepository {
    pub(super) async fn migrate_metapackage_pin(
        &mut self,
        os: &Distribution,
        host: &PhpHost<'_>,
        guard: &ConfigGuard,
        health: &crate::config_txn::RecoveryHealth,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if self.pin_format != PinFormat::BeforeMetapackagePin {
            return Ok(());
        }
        repository_transaction(host.fs, os, self.repository, &self.approved)?
            .apply_locked(guard, host.runner, deadline, health)
            .await
            .map_err(config_error)?;
        self.pin_format = PinFormat::Current;
        Ok(())
    }
}

fn repository_transaction(
    fs: &FsRoot,
    os: &Distribution,
    repository: Repository,
    approved: &BTreeSet<String>,
) -> Result<ConfigTxn, ResponseError> {
    let mut txn = ConfigTxn::new(fs.clone());
    txn.stage(
        PREFERENCES_PATH,
        repository.preferences(approved).as_bytes(),
        0o644,
        agent_owner(),
    )
    .map_err(fs_error)?;
    txn.stage(
        SOURCE_PATH,
        repository.source(os).as_bytes(),
        0o644,
        agent_owner(),
    )
    .map_err(fs_error)?;
    // Validate Signed-By across all sources and load the new preferences.
    txn.test(apt_command(APT_CACHE, ["policy"], Duration::from_secs(15)));
    Ok(txn)
}

impl Distribution {
    pub(super) fn managed_source(
        &self,
        fs: &FsRoot,
    ) -> Result<Option<ManagedRepository>, ResponseError> {
        let source = read_file(fs, SOURCE_PATH, 8192)?;
        let preferences = read_file(fs, PREFERENCES_PATH, 32768)?;
        if source.is_none() && preferences.is_none() {
            return Ok(None);
        }
        if let (Some(source), Some(preferences)) = (source, preferences) {
            let candidates = [Repository::Sury, Repository::Ppa];
            for repository in candidates {
                if (repository == Repository::Ppa && self.origin != "Ubuntu")
                    || source != repository.source(self).as_bytes()
                {
                    continue;
                }
                let approved = std::str::from_utf8(&preferences)
                    .ok()
                    .and_then(|text| text.split_once(PIN_COMMENT))
                    .and_then(|(_, tail)| tail.lines().nth(1))
                    .and_then(|line| line.strip_prefix("Package: "))
                    .map(|line| {
                        line.split(' ')
                            .filter_map(|name| name.strip_suffix(":any"))
                            .map(str::to_owned)
                            .collect::<BTreeSet<_>>()
                    })
                    .unwrap_or_default();
                if approved.len() > MAX_APPROVED_PACKAGES
                    || !approved
                        .iter()
                        .all(|name| name.len() <= 200 && packages::valid_package_name(name))
                {
                    continue;
                }
                let previous = repository.render_preferences(&approved, -1, false);
                let pin_format = if preferences == repository.preferences(&approved).as_bytes() {
                    PinFormat::Current
                } else if preferences == previous.as_bytes() {
                    PinFormat::BeforeMetapackagePin
                } else if (repository == Repository::Sury && preferences == LEGACY_PREFERENCES)
                    || (approved.is_empty()
                        && preferences
                            == previous
                                .replace("Package: *:any\n", "Package: *\n")
                                .as_bytes())
                {
                    PinFormat::Legacy
                } else {
                    continue;
                };
                return Ok(Some(ManagedRepository {
                    repository,
                    pin_format,
                    approved,
                }));
            }
        }
        Err(conflict(
            "The managed PHP repository configuration differs from this release.",
        ))
    }
}

async fn ppa_has_php(
    host: &PhpHost<'_>,
    os: &Distribution,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    let workspace = tempfile::tempdir().map_err(fs_error)?;
    fs::set_permissions(workspace.path(), fs::Permissions::from_mode(0o755)).map_err(fs_error)?;
    let source = workspace.path().join("ppa.sources");
    fs::write(&source, Repository::Ppa.source(os)).map_err(fs_error)?;
    let lists = workspace.path().join("lists");
    fs::create_dir(&lists).map_err(fs_error)?;
    let config = workspace.path().join("probe.conf");
    fs::write(
        &config,
        concat!(
            "#clear APT::Update::Pre-Invoke;\n",
            "#clear APT::Update::Post-Invoke;\n",
            "#clear APT::Update::Post-Invoke-Success;\n",
        ),
    )
    .map_err(fs_error)?;
    let source_arg = format!("Dir::Etc::sourcelist={}", source.display());
    let lists_arg = format!("Dir::State::lists={}", lists.display());
    let args = [
        "-c",
        config
            .to_str()
            .ok_or_else(|| package_failed("Locate temporary PHP repository configuration"))?,
        "-o",
        &source_arg,
        "-o",
        "Dir::Etc::sourceparts=-",
        "-o",
        &lists_arg,
        "-o",
        "Dir::State::status=/dev/null",
        "-o",
        "Dir::Cache::pkgcache=",
        "-o",
        "Dir::Cache::srcpkgcache=",
    ];
    let update = apt_command(
        APT_GET,
        args.into_iter().chain(["--error-on=any", "update"]),
        Duration::from_secs(45),
    );
    let result = run_command(host, update, deadline)
        .await
        .ok_or_else(|| package_failed("Check the Ondřej PHP PPA"))?;
    if !result.status.success() {
        // A missing release is also unpublished. Authentication and transport
        // failures leave the previously configured source in place.
        let stderr = String::from_utf8_lossy(&result.stderr);
        let missing = format!(
            "The repository '{ONDREJ_PPA}/ {} Release' does not have a Release file",
            os.suite
        );
        let missing_without_slash = missing.replace("/ ", " ");
        let stdout = String::from_utf8_lossy(&result.stdout);
        if (stdout.contains("404") || stderr.contains("404"))
            && (stderr.contains(&missing) || stderr.contains(&missing_without_slash))
        {
            return Ok(false);
        }
        return Err(package_failed("Check the Ondřej PHP PPA"));
    }
    let arch = apt_output(
        host,
        "/usr/bin/dpkg",
        &["--print-architecture"],
        deadline,
        "Read the APT architecture",
    )
    .await?;
    let names = php_package_names(host, &args, deadline).await?;
    let packages = php_package_search_results(&names);
    if packages.is_empty() {
        return Ok(false);
    }
    let args: Vec<_> = args
        .into_iter()
        .chain(["madison"])
        .chain(packages)
        .collect();
    let output = apt_output(
        host,
        APT_CACHE,
        &args,
        deadline,
        "Read the Ondřej PHP PPA index",
    )
    .await?;
    Ok(package_offers(&output).any(|(name, version, index)| {
        fpm_version(name).is_some()
            && valid_package_version(version)
            && Repository::Ppa.index_arch(index, os) == Some(arch.trim())
    }))
}

pub(super) async fn enable_source(
    ops: &Operations,
    guard: &ConfigGuard,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let os = distribution(&ops.fs)
        .ok_or_else(|| conflict("The PHP repository is unavailable for this distribution."))?;
    let mut active = os.managed_source(&ops.fs)?;
    let host = PhpHost::from(ops);
    if let Some(active) = &mut active {
        active
            .migrate_metapackage_pin(&os, &host, guard, &ops.recovery, deadline)
            .await?;
    }
    let repository = if os.origin == "Ubuntu" && ppa_has_php(&host, &os, deadline).await? {
        Repository::Ppa
    } else {
        Repository::Sury
    };
    let current = active.filter(|active| active.repository == repository);
    if current
        .as_ref()
        .is_some_and(|active| active.pin_format == PinFormat::Current)
    {
        return Ok(());
    }
    let approved = current.map(|active| active.approved).unwrap_or_default();
    let mut txn = repository_transaction(&ops.fs, &os, repository, &approved)?;
    txn.test(apt_command(
        APT_GET,
        [
            "-o",
            &format!("Dir::Etc::sourcelist={SOURCE_PATH}"),
            "-o",
            "Dir::Etc::sourceparts=-",
            "-o",
            "APT::Get::List-Cleanup=false",
            "--error-on=any",
            "update",
        ],
        Duration::from_secs(45),
    ));
    txn.apply_locked(guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

pub(crate) async fn migrate_repository(ops: &Operations) {
    async fn migrate(ops: &Operations) -> Result<(), ResponseError> {
        let Some(os) = distribution(&ops.fs) else {
            return Ok(());
        };
        let Some(active) = os.managed_source(&ops.fs)? else {
            return Ok(());
        };
        if os.origin != "Ubuntu" && active.pin_format == PinFormat::Current {
            return Ok(());
        }
        let deadline = Instant::now() + PACKAGE_TIMEOUT;
        loop {
            match ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery).await
            {
                Ok(guard) => return enable_source(ops, &guard, deadline).await,
                Err(ConfigError::ActivationInProgress) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Err(error) => return Err(config_error(error)),
            }
        }
    }
    if let Err(error) = migrate(ops).await {
        tracing::warn!(reason = %error.message, "could not migrate the managed PHP repository");
    }
}

pub(super) struct SimulationPreferences {
    workspace: tempfile::TempDir,
}

impl SimulationPreferences {
    pub(super) fn new(fs: &FsRoot) -> Result<Self, ResponseError> {
        let workspace = tempfile::tempdir().map_err(fs_error)?;
        link_apt_parts(fs, PREFERENCES_DIR, PREFERENCES_PATH, workspace.path())
            .map_err(fs_error)?;
        Ok(Self { workspace })
    }

    pub(super) fn write(
        &self,
        active: &ManagedRepository,
        approved: &BTreeSet<String>,
        relaxed: bool,
    ) -> Result<String, ResponseError> {
        let path = self.workspace.path().join("lpanel-php");
        let default = if relaxed { 501 } else { -1 };
        fs::write(
            path,
            active
                .repository
                .render_preferences(approved, default, true),
        )
        .map_err(fs_error)?;
        Ok(format!(
            "Dir::Etc::preferencesparts={}",
            self.workspace.path().display()
        ))
    }
}

fn link_apt_parts(
    fs: &FsRoot,
    directory: &'static str,
    exclude: &str,
    target: &Path,
) -> io::Result<()> {
    let names = match fs.protected_names(Path::new(directory)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let host_directory = fs::canonicalize(fs.system_path(directory))?;
    for name in names {
        if Path::new(directory).join(&name) != Path::new(exclude) {
            symlink(host_directory.join(&name), target.join(name))?;
        }
    }
    Ok(())
}

pub(super) struct RuntimeApt {
    _workspace: tempfile::TempDir,
    options: Vec<OsString>,
}

impl RuntimeApt {
    pub(super) fn new(fs: &FsRoot) -> Result<Self, ResponseError> {
        let workspace = fs.apt_workspace().map_err(fs_error)?;
        let sources = workspace.path().join("sources.list.d");
        let preferences = workspace.path().join("preferences.d");
        fs::create_dir(&sources).map_err(fs_error)?;
        fs::create_dir(&preferences).map_err(fs_error)?;
        link_apt_parts(fs, SOURCES_DIR, SOURCE_PATH, &sources).map_err(fs_error)?;
        link_apt_parts(fs, PREFERENCES_DIR, PREFERENCES_PATH, &preferences).map_err(fs_error)?;
        let archives = fs
            .ensure_public_directory(Path::new(packages::RUNTIME_ARCHIVES))
            .map_err(fs_error)?;
        let option = |key: &str, path: &Path| {
            let mut option = OsString::from(key);
            option.push(path);
            option
        };
        // Share the distro index files without cleaning up indexes for the
        // omitted PHP source or replacing the system's package caches. APT
        // can reuse cached archives by filename and size, so use a separate
        // archive directory for these distro-only transactions and recovery.
        // APT creates its partial/ download directory with sandbox ownership.
        let options = vec![
            "-o".into(),
            option("Dir::Etc::sourceparts=", &sources),
            "-o".into(),
            option("Dir::Etc::preferencesparts=", &preferences),
            "-o".into(),
            "APT::Get::List-Cleanup=false".into(),
            "-o".into(),
            "Dir::Cache::pkgcache=".into(),
            "-o".into(),
            "Dir::Cache::srcpkgcache=".into(),
            "-o".into(),
            option("Dir::Cache::archives=", &archives),
        ];
        Ok(Self {
            _workspace: workspace,
            options,
        })
    }

    pub(super) fn host<'a>(
        &'a self,
        fs: &'a FsRoot,
        runner: &'a dyn CommandRunner,
        unit: &'static str,
    ) -> PhpHost<'a> {
        PhpHost {
            fs,
            runner,
            package_unit: Some(unit),
            apt_options: &self.options,
        }
    }
}

#[cfg(test)]
pub(super) mod test_support {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    const DISTRO_SOURCE: &str = "/etc/apt/sources.list.d/debian.sources";
    const ADMIN_PIN: &str = "/etc/apt/preferences.d/local.pref";
    const LIBRARY_PIN: &str = "libpcre2-8-0";

    #[test]
    fn runtime_apt_uses_private_agent_state_and_cleans_workspaces() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs::create_dir_all(fs.system_path(SOURCES_DIR)).unwrap();
        fs::create_dir_all(fs.system_path("/var/cache/apt")).unwrap();
        fs::write(fs.system_path(DISTRO_SOURCE), "Distribution source fixture").unwrap();
        let apt = RuntimeApt::new(&fs).unwrap();
        let workspace = apt
            .options
            .iter()
            .find_map(|arg| arg.to_str()?.strip_prefix("Dir::Etc::sourceparts="))
            .and_then(|sources| Path::new(sources).parent())
            .unwrap()
            .to_owned();
        // Compare against the host layout inside the fake filesystem root.
        let host_path = Path::new("/").join(workspace.strip_prefix(root.path()).unwrap());
        assert!(!host_path.starts_with("/tmp") && !host_path.starts_with("/var/tmp"));
        assert_eq!(
            host_path.parent().unwrap(),
            Path::new("/var/lib/lpanel-agent/apt-workspaces")
        );
        for directory in [&workspace, workspace.parent().unwrap()] {
            let metadata = fs::metadata(directory).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
            assert_eq!(metadata.uid(), nix::unistd::geteuid().as_raw());
        }
        drop(apt);
        assert!(!workspace.exists());

        let stale = RuntimeApt::new(&fs).unwrap()._workspace.keep();
        fs.cleanup_apt_workspaces().unwrap();
        assert!(!stale.exists());
        assert!(fs.system_path(DISTRO_SOURCE).exists());
    }

    pub(in crate::php_versions) fn configure_php_repository(fs: &FsRoot) {
        let distro = distribution(fs).unwrap();
        fs::create_dir_all(fs.system_path("/var/cache/apt")).unwrap();
        for (path, contents) in [
            (SOURCE_PATH, Repository::Sury.source(&distro)),
            (
                PREFERENCES_PATH,
                Repository::Sury.preferences(&BTreeSet::from([LIBRARY_PIN.to_owned()])),
            ),
            (DISTRO_SOURCE, "Distro source fixture".into()),
            (ADMIN_PIN, "Local pin fixture".into()),
        ] {
            fs.write_atomic(path, contents.as_bytes(), 0o644, agent_owner())
                .unwrap();
        }
    }

    pub(in crate::php_versions) fn assert_runtime_apt(fs: &FsRoot, args: &[&str]) {
        if !args.iter().any(|arg| matches!(*arg, APT_GET | APT_CACHE)) {
            return;
        }
        for (option, keep, skip) in [
            ("Dir::Etc::sourceparts=", DISTRO_SOURCE, SOURCE_PATH),
            ("Dir::Etc::preferencesparts=", ADMIN_PIN, PREFERENCES_PATH),
        ] {
            let directory = Path::new(
                args.iter()
                    .find_map(|arg| arg.strip_prefix(option))
                    .unwrap(),
            );
            let name = |path| Path::new(path).file_name().unwrap().to_owned();
            let scoped = directory.join(name(keep));
            assert_eq!(
                fs::read_link(&scoped).unwrap(),
                fs::canonicalize(fs.system_path(keep)).unwrap()
            );
            assert!(fs::symlink_metadata(directory.join(name(skip))).is_err());
        }
        assert!(args.contains(&"APT::Get::List-Cleanup=false"));
        let archives = fs::canonicalize(fs.system_path(packages::RUNTIME_ARCHIVES)).unwrap();
        assert!(args.contains(&format!("Dir::Cache::archives={}", archives.display()).as_str()));
    }
}
