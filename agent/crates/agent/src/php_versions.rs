use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    fs, io,
    io::Read,
    path::Path,
    process::Output,
    time::Duration,
};

use lpanel_proto::{ErrorCode, ResponseError, validate};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, sleep_until};

use crate::{
    account::config_error,
    command::{Command, CommandRunner, MAX_CAPTURE_BYTES},
    config_txn::{ConfigGuard, ConfigTxn, managed_php_probe, php_host},
    fs_root::FsRoot,
    operations::Operations,
    phpmyadmin,
    site::{agent_owner, first_active_php, php_binary_exists, php_command, php_test},
    system_info::PHP_ROOT,
    templates::pool_directory,
};

pub(crate) const PACKAGE_TIMEOUT: Duration = Duration::from_secs(600);
pub(crate) const SOURCE_PATH: &str = "/etc/apt/sources.list.d/lpanel-php.sources";
pub(crate) const PREFERENCES_PATH: &str = "/etc/apt/preferences.d/lpanel-php";
pub(crate) const DEFAULT_PATH: &str = "/var/lib/lpanel-agent/php-default";
const REPOSITORY: &str = "https://packages.sury.org/php";
// DEB.SURY.ORG Automatic Signing Key, 15058500A0235D97F5D10063B188E2B695BD4743.
const REPOSITORY_KEY: &str = include_str!("../templates/php-sury-signing-key.asc");
// Allow versioned PHP packages and the shared helper. Prefer the distro's
// packages whenever it ships the same PHP branch.
const PREFERENCES: &[u8] = b"Package: php[0-9]* php-common\nPin: release o=deb.sury.org\nPin-Priority: 100\n\nPackage: *\nPin: release o=deb.sury.org\nPin-Priority: -1\n";
pub(crate) const APT_CACHE: &str = "/usr/bin/apt-cache";
pub(crate) const APT_GET: &str = "/usr/bin/apt-get";
const BASE_PACKAGES: &[&str] = &[
    "fpm", "cli", "mysql", "curl", "gd", "mbstring", "xml", "zip", "intl", "bcmath",
];

pub(crate) mod ftp_package;
pub(crate) mod packages;
pub(crate) use packages::{DistributionDependency, DistributionInstall};
use packages::{PackageChange, PackageState, install_args, plan_install, plan_remove};

pub(crate) struct PhpHost<'a> {
    pub fs: &'a FsRoot,
    pub runner: &'a dyn CommandRunner,
    pub package_unit: Option<&'static str>,
}

impl<'a> From<&'a Operations> for PhpHost<'a> {
    fn from(ops: &'a Operations) -> Self {
        Self {
            fs: &ops.fs,
            runner: ops.runner.as_ref(),
            package_unit: None,
        }
    }
}

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(crate) enum Action {
    EnableSource,
    Install,
    Remove,
    SetDefault,
}

pub(crate) fn installed(fs: &FsRoot) -> Result<Vec<String>, ResponseError> {
    let mut versions = Vec::new();
    for version in validate::installed_php_versions(&fs.system_path(PHP_ROOT)).map_err(fs_error)? {
        // apt remove preserves conffiles and can leave the FPM directory behind.
        if php_binary_exists(fs, &version)? {
            versions.push(version);
        }
    }
    versions.sort_by_cached_key(|version| version_key(version));
    Ok(versions)
}

pub(crate) fn version_key(version: &str) -> (u32, u32) {
    version.split_once('.').map_or((0, 0), |(major, minor)| {
        (major.parse().unwrap_or(0), minor.parse().unwrap_or(0))
    })
}

pub(crate) fn configured_default(fs: &FsRoot) -> Result<Option<String>, ResponseError> {
    let Some(contents) = read_file(fs, DEFAULT_PATH, 256)? else {
        return Ok(None);
    };
    let version = std::str::from_utf8(&contents)
        .map_err(|_| conflict("The server PHP default is invalid."))?
        .trim_end_matches('\n');
    validate::php_version_name(version)?;
    Ok(Some(version.to_owned()))
}

pub(crate) fn default_version(
    fs: &FsRoot,
    versions: &[String],
) -> Result<Option<String>, ResponseError> {
    match configured_default(fs)? {
        Some(version) if versions.contains(&version) => Ok(Some(version)),
        _ => Ok(versions.last().cloned()),
    }
}

#[derive(Debug)]
pub(crate) struct Distribution {
    origin: &'static str,
    suite: &'static str,
}

pub(crate) fn distribution(fs: &FsRoot) -> Option<Distribution> {
    let release = fs::read_to_string(fs.system_path("/etc/os-release"))
        .or_else(|_| fs::read_to_string(fs.system_path("/usr/lib/os-release")))
        .ok()?;
    let value = |key: &str| {
        release
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|v| v.trim_matches(['"', '\'']))
    };
    let (origin, suite) = match (value("ID=")?, value("VERSION_CODENAME=")?) {
        ("debian", "bookworm") => ("Debian", "bookworm"),
        ("debian", "trixie") => ("Debian", "trixie"),
        ("ubuntu", "noble") => ("Ubuntu", "noble"),
        ("ubuntu", "resolute") => ("Ubuntu", "resolute"),
        _ => return None,
    };
    Some(Distribution { origin, suite })
}

impl Distribution {
    fn source(&self) -> String {
        let mut source = format!(
            "Types: deb\nURIs: {REPOSITORY}/\nSuites: {}\nComponents: main\nSigned-By:\n",
            self.suite
        );
        for line in REPOSITORY_KEY.lines() {
            source.push(' ');
            source.push_str(if line.is_empty() { "." } else { line });
            source.push('\n');
        }
        source
    }

    fn source_enabled(&self, fs: &FsRoot) -> Result<bool, ResponseError> {
        let source = read_file(fs, SOURCE_PATH, 8192)?;
        let preferences = read_file(fs, PREFERENCES_PATH, 8192)?;
        match (source, preferences) {
            (None, None) => Ok(false),
            (Some(source), Some(preferences))
                if source == self.source().as_bytes() && preferences == PREFERENCES =>
            {
                Ok(true)
            }
            _ => Err(conflict(
                "The managed PHP repository configuration differs from this release.",
            )),
        }
    }
}

#[derive(Default)]
struct Offer {
    distribution: Option<String>,
    third_party: Option<String>,
}

pub(crate) async fn list(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::php_list_params(params)?;
    let installed = installed(&ops.fs)?;
    let default = default_version(&ops.fs, &installed)?;
    let platform = distribution(&ops.fs);
    let enabled = platform
        .as_ref()
        .map(|os| os.source_enabled(&ops.fs))
        .transpose()?
        .unwrap_or(false);
    let mut offers = match &platform {
        Some(os) => {
            let host = PhpHost::from(ops);
            let policy = source_policy(&host, deadline).await?;
            catalog(&host, os, &official_indexes(&policy, os), enabled, deadline).await?
        }
        None => BTreeMap::new(),
    };
    for version in &installed {
        offers.entry(version.clone()).or_default();
    }
    let mut versions: Vec<_> = offers.into_iter().collect();
    versions.sort_by_cached_key(|(version, _)| version_key(version));
    Ok(json!({
        "os": platform.as_ref().map(|os| format!("{} ({})", os.origin, os.suite)),
        "default_version": default,
        "third_party_enabled": enabled,
        "versions": versions.into_iter().map(|(version, offer)| json!({
            "version": version,
            "installed": installed.contains(&version),
            "distribution": offer.distribution.is_some(),
            "third_party": offer.third_party.is_some(),
        })).collect::<Vec<_>>(),
    }))
}

pub(crate) async fn source_policy(
    ops: &PhpHost<'_>,
    deadline: Instant,
) -> Result<String, ResponseError> {
    apt_output(
        ops,
        APT_CACHE,
        &["policy"],
        deadline,
        "Read APT source policy",
    )
    .await
}

pub(crate) async fn fetch_distribution_package(
    ops: &Operations,
    package: &'static str,
    directory: &Path,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let host = PhpHost::from(ops);
    let platform = distribution(&ops.fs)
        .ok_or_else(|| conflict("Distribution packages are unavailable on this host."))?;
    apt_output(
        &host,
        APT_GET,
        &["--error-on=any", "update"],
        deadline,
        "Refresh APT package indexes",
    )
    .await?;
    let policy = source_policy(&host, deadline).await?;
    let official = official_indexes(&policy, &platform);
    let offers = apt_output(
        &host,
        APT_CACHE,
        &["madison", package],
        deadline,
        "Find the optional distribution package",
    )
    .await?;
    let version = package_offers(&offers)
        .filter(|(name, _, index)| *name == package && official.contains(index))
        .find_map(|(_, version, _)| valid_package_version(version).then_some(version))
        .ok_or_else(|| {
            conflict("The optional package is unavailable in the distribution repositories.")
        })?;
    if package_offers(&offers).any(|(name, found, index)| {
        name == package
            && found == version
            && index.ends_with(" Packages")
            && !official.contains(index)
    }) {
        return Err(conflict(
            "The selected package revision is also offered by a third-party repository.",
        ));
    }
    let command = apt_command(
        APT_GET,
        [
            "-o",
            "APT::Sandbox::User=root",
            "download",
            "--",
            &format!("{package}={version}"),
        ],
        Duration::from_secs(60),
    )
    .working_directory(directory.to_owned());
    run_checked(
        &host,
        command,
        deadline,
        "Download the optional distribution package",
    )
    .await?;
    Ok(())
}

async fn catalog(
    ops: &PhpHost<'_>,
    platform: &Distribution,
    official: &HashSet<&str>,
    enabled: bool,
    deadline: Instant,
) -> Result<BTreeMap<String, Offer>, ResponseError> {
    let packages = apt_output(
        ops,
        APT_CACHE,
        &["--names-only", "search", r"^php[0-9]+\.[0-9]+-fpm$"],
        deadline,
        "Find PHP-FPM packages",
    )
    .await?;
    let packages: Vec<_> = packages
        .lines()
        .filter_map(|line| {
            let package = line.split_once(' ')?.0;
            fpm_version(package)?;
            Some(package)
        })
        .collect();
    if packages.is_empty() {
        return Ok(BTreeMap::new());
    }
    let args: Vec<_> = std::iter::once("madison").chain(packages).collect();
    let output = apt_output(
        ops,
        APT_CACHE,
        &args,
        deadline,
        "Read PHP-FPM package versions",
    )
    .await?;
    let mut offers = BTreeMap::<String, Offer>::new();
    for (package, package_version, index) in package_offers(&output) {
        let Some(version) = fpm_version(package) else {
            continue;
        };
        if !valid_package_version(package_version) {
            continue;
        }
        let offer = if official.contains(index) {
            &mut offers.entry(version.to_owned()).or_default().distribution
        } else if enabled && is_vendor_index(index, platform) {
            &mut offers.entry(version.to_owned()).or_default().third_party
        } else {
            continue;
        };
        // APT emits the known package versions in descending version order.
        offer.get_or_insert_with(|| package_version.to_owned());
    }
    Ok(offers)
}

pub(crate) fn package_offers(output: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    output.lines().filter_map(|line| {
        let (package, fields) = line.split_once('|')?;
        let (version, index) = fields.split_once('|')?;
        Some((package.trim(), version.trim(), index.trim()))
    })
}

pub(crate) fn official_indexes<'a>(policy: &'a str, platform: &Distribution) -> HashSet<&'a str> {
    let mut indexes = HashSet::new();
    let mut index = None;
    for line in policy.lines().map(str::trim) {
        if let Some(release) = line.strip_prefix("release ") {
            let fields: BTreeMap<_, _> = release
                .split(',')
                .filter_map(|part| part.split_once('='))
                .collect();
            if let Some(index) = index.take()
                && matches!(fields.get("o"), Some(origin) if origin == &platform.origin || (platform.origin == "Debian" && *origin == "Debian Backports"))
                && fields.get("n").is_some_and(|suite| {
                    *suite == platform.suite
                        || suite.strip_prefix(platform.suite).is_some_and(|suffix| {
                            matches!(suffix, "-security" | "-updates" | "-backports")
                        })
                })
            {
                indexes.insert(index);
            }
        } else if let Some((priority, name)) = line.split_once(' ')
            && priority.parse::<i32>().is_ok()
        {
            index = name.ends_with(" Packages").then_some(name);
        }
    }
    indexes
}

pub(crate) async fn prepare_distribution_install(
    host: &PhpHost<'_>,
    names: &[&str],
    dependency: &DistributionDependency<'_>,
    deadline: Instant,
) -> Result<Option<DistributionInstall>, ResponseError> {
    distribution_install_plan(host, names, dependency, true, deadline).await
}

pub(crate) async fn check_distribution_install(
    host: &PhpHost<'_>,
    names: &[&str],
    dependency: &DistributionDependency<'_>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    distribution_install_plan(host, names, dependency, false, deadline)
        .await
        .map(|_| ())
}

async fn distribution_install_plan(
    host: &PhpHost<'_>,
    names: &[&str],
    dependency: &DistributionDependency<'_>,
    refresh: bool,
    deadline: Instant,
) -> Result<Option<DistributionInstall>, ResponseError> {
    let platform = distribution(host.fs)
        .ok_or_else(|| conflict("This component is unavailable for this distribution."))?;
    check_package_database(host, deadline).await?;
    if packages::dirty_dpkg_journal(host.fs)? {
        return Err(interrupted());
    }
    let before = PackageState::read(host, deadline).await?;
    let missing = names
        .iter()
        .copied()
        .filter(|name| !before.is_installed(name))
        .collect::<Vec<_>>();
    if missing.is_empty() {
        dependency.check(&before, None)?;
        return Ok(None);
    }
    if refresh {
        apt_output(
            host,
            APT_GET,
            &["--error-on=any", "update"],
            deadline,
            "Refresh APT package indexes",
        )
        .await?;
    }
    let policy = source_policy(host, deadline).await?;
    let official = official_indexes(&policy, &platform);
    let args = std::iter::once("madison")
        .chain(missing.iter().copied())
        .collect::<Vec<_>>();
    let catalog = apt_output(
        host,
        APT_CACHE,
        &args,
        deadline,
        "Find distribution package versions",
    )
    .await?;
    let mut requests = Vec::with_capacity(missing.len());
    for name in missing {
        let (_, version, _) = package_offers(&catalog)
            .find(|(package, version, index)| {
                *package == name && valid_package_version(version) && official.contains(index)
            })
            .ok_or_else(|| {
                conflict("The required packages are unavailable from the distribution.")
            })?;
        requests.push(format!("{name}={version}"));
    }
    let mut plan = packages::simulate_install(
        host,
        &before,
        requests,
        deadline,
        |name, _| names.contains(&name),
        false,
    )
    .await?;
    dependency.check(&before, Some(&plan))?;
    plan.verify_sources(host, deadline, |_, index| official.contains(index))
        .await?;
    if refresh {
        plan.cache_rollback(host, &before, deadline).await?;
    }
    Ok(Some(DistributionInstall::new(before, plan)))
}

fn is_vendor_index(index: &str, platform: &Distribution) -> bool {
    let mut fields = index.split_whitespace();
    fields
        .next()
        .is_some_and(|url| url.trim_end_matches('/') == REPOSITORY)
        && fields
            .next()
            .is_some_and(|suite| suite == format!("{}/main", platform.suite))
        && index.ends_with(" Packages")
}

fn fpm_version(package: &str) -> Option<&str> {
    let version = package.strip_prefix("php")?.strip_suffix("-fpm")?;
    (version.len() <= 7 && validate::php_version_name(version).is_ok()).then_some(version)
}

pub(crate) fn valid_package_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 200
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".:+~-".contains(&byte))
        && version
            .split(':')
            .next_back()
            .is_some_and(|part| part.starts_with(|c: char| c.is_ascii_digit()))
}

pub(crate) async fn manage(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let version = match action {
        Action::EnableSource => {
            validate::php_enable_source_params(params)?;
            None
        }
        _ => Some(validate::php_manage_version_params(params)?.to_owned()),
    };
    let ops = ops.clone();
    // Finish package/config rollback and keep both locks if the caller disconnects.
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        if let Some(version) = version {
            let host = PhpHost::from(&ops);
            match action {
                Action::Install => {
                    install(&host, &guard, &ops.recovery, &version, deadline).await?
                }
                Action::Remove => remove(&host, &guard, &ops.recovery, &version, deadline).await?,
                Action::SetDefault => {
                    let unit = verify_fpm(&host, &version, deadline).await?;
                    let snapshot = Snapshot::new(&version, unit, true, None, false);
                    php_host::apply(
                        &guard,
                        &host,
                        &ops.recovery,
                        snapshot,
                        deadline,
                        |txn| async move { txn.write_default(&version) },
                    )
                    .await?;
                }
                Action::EnableSource => unreachable!(),
            }
        } else {
            enable_source(&ops, &guard, deadline).await?;
        }
        Ok(json!({"applied": true}))
    })
    .await
    .map_err(|_| ResponseError::new(ErrorCode::Internal, "PHP management worker failed"))?
}

async fn enable_source(
    ops: &Operations,
    guard: &ConfigGuard,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let platform = distribution(&ops.fs)
        .ok_or_else(|| conflict("The PHP repository is unavailable for this distribution."))?;
    if platform.source_enabled(&ops.fs)? {
        return Ok(());
    }
    let mut txn = ConfigTxn::new(ops.fs.clone());
    txn.stage(PREFERENCES_PATH, PREFERENCES, 0o644, agent_owner())
        .map_err(fs_error)?;
    txn.stage(
        SOURCE_PATH,
        platform.source().as_bytes(),
        0o644,
        agent_owner(),
    )
    .map_err(fs_error)?;
    // APT must parse the complete source set, including existing Signed-By
    // settings, and authenticate the indexes before committing either file.
    txn.test(apt_command(
        APT_GET,
        ["--error-on=any", "update"],
        Duration::from_secs(90),
    ));
    txn.apply_locked(guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

async fn install(
    ops: &PhpHost<'_>,
    guard: &ConfigGuard,
    health: &crate::config_txn::RecoveryHealth,
    version: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let versions = installed(ops.fs)?;
    let unit = UnitState::snapshot(ops, version, deadline).await?;
    if versions.iter().any(|present| present == version) {
        let snapshot = Snapshot::new(version, unit, true, None, true);
        return php_host::apply(guard, ops, health, snapshot, deadline, |txn| async move {
            prepare_fpm(ops, &txn, version, deadline).await
        })
        .await;
    }
    if !unit.removed() {
        return Err(conflict("The PHP-FPM service exists without its package."));
    }
    let platform = distribution(ops.fs).ok_or_else(|| {
        conflict("PHP-FPM package management is unavailable for this distribution.")
    })?;
    let enabled = platform.source_enabled(ops.fs)?;
    apt_output(
        ops,
        APT_GET,
        &["--error-on=any", "update"],
        deadline,
        "Refresh APT package indexes",
    )
    .await?;
    let policy = source_policy(ops, deadline).await?;
    let official = official_indexes(&policy, &platform);
    let catalog = catalog(ops, &platform, &official, enabled, deadline).await?;
    let offer = catalog
        .get(version)
        .ok_or_else(|| conflict("This PHP version is unavailable from the enabled sources."))?;
    let (candidate, vendor) = match (&offer.distribution, &offer.third_party) {
        (Some(candidate), _) => (candidate, false),
        (_, Some(candidate)) => (candidate, true),
        _ => {
            return Err(conflict(
                "This PHP version is unavailable from the enabled sources.",
            ));
        }
    };

    check_package_database(ops, deadline).await?;
    let before = PackageState::read(ops, deadline).await?;
    let branch = format!("php{version}-");
    let mut plan = plan_install(ops, &before, &branch, candidate, deadline).await?;
    plan.verify_sources(ops, deadline, |name, index| {
        if name.starts_with(&branch) {
            if vendor {
                is_vendor_index(index, &platform)
            } else {
                official.contains(index)
            }
        } else {
            official.contains(index)
                || (vendor && name == "php-common" && is_vendor_index(index, &platform))
        }
    })
    .await?;
    plan.cache_rollback(ops, &before, deadline).await?;
    let configured = configured_default(ops.fs)?;
    let preserve = if configured
        .as_ref()
        .is_some_and(|version| versions.contains(version))
    {
        None
    } else {
        first_active_php(ops.fs, ops.runner, versions.into_iter().rev(), deadline).await?
    };
    let snapshot = Snapshot::new(
        version,
        unit,
        false,
        Some((before, PackageChange::Install(plan))),
        true,
    );
    php_host::apply(guard, ops, health, snapshot, deadline, |txn| async move {
        let (before, plan) = txn
            .snapshot()
            .and_then(Snapshot::install_plan)
            .ok_or_else(interrupted)?;
        package_run(
            ops,
            &install_args(&plan.requests),
            deadline,
            "Install PHP-FPM",
        )
        .await?;
        plan.verify(ops, before, deadline).await?;
        if let Some(current) = preserve {
            txn.write_default(&current)?;
        }
        prepare_fpm(ops, &txn, version, deadline).await
    })
    .await
}

async fn remove(
    ops: &PhpHost<'_>,
    guard: &ConfigGuard,
    health: &crate::config_txn::RecoveryHealth,
    version: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let versions = installed(ops.fs)?;
    if !versions.iter().any(|present| present == version) {
        return Ok(());
    }
    if default_version(ops.fs, &versions)?.as_deref() == Some(version) {
        return Err(conflict(
            "Set another installed PHP version as the server default first.",
        ));
    }
    ensure_unused(ops.fs, version)?;
    check_package_database(ops, deadline).await?;
    let before = PackageState::read(ops, deadline).await?;
    let unit = UnitState::snapshot(ops, version, deadline).await?;
    let plan = plan_remove(ops, &before, version, deadline).await?;
    let snapshot = Snapshot::new(
        version,
        unit,
        true,
        Some((before, PackageChange::Remove(plan))),
        true,
    );
    php_host::apply(guard, ops, health, snapshot, deadline, |txn| async move {
        let (before, plan) = txn
            .snapshot()
            .and_then(Snapshot::remove_plan)
            .ok_or_else(interrupted)?;
        package_run(ops, &plan.args(), deadline, "Remove PHP-FPM").await?;
        plan.verify(ops, before, deadline).await?;
        let remaining = UnitState::read(ops, version, deadline).await?;
        if php_binary_exists(ops.fs, version)? || !remaining.removed() {
            return Err(package_failed("Verify PHP-FPM was removed and stopped"));
        }
        Ok(())
    })
    .await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    version: String,
    unit: UnitState,
    fpm_installed: bool,
    packages: Option<(PackageState, PackageChange)>,
    pub(crate) touches_fpm: bool,
}

impl Snapshot {
    fn new(
        version: &str,
        unit: UnitState,
        fpm_installed: bool,
        packages: Option<(PackageState, PackageChange)>,
        touches_fpm: bool,
    ) -> Self {
        Self {
            version: version.to_owned(),
            unit,
            fpm_installed,
            packages,
            touches_fpm,
        }
    }

    pub(crate) fn version(&self) -> &str {
        &self.version
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        validate::php_version_name(&self.version)
            .map_err(|error| io::Error::other(error.message))?;
        if let Some((state, change)) = &self.packages {
            change.validate(state)?;
        }
        Ok(())
    }

    fn install_plan(&self) -> Option<(&PackageState, &packages::InstallPlan)> {
        match &self.packages {
            Some((state, PackageChange::Install(plan))) => Some((state, plan)),
            _ => None,
        }
    }

    fn remove_plan(&self) -> Option<(&PackageState, &packages::RemovePlan)> {
        match &self.packages {
            Some((state, PackageChange::Remove(plan))) => Some((state, plan)),
            _ => None,
        }
    }

    pub(crate) async fn restore_packages(
        &self,
        host: &PhpHost<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if let Some((before, plan)) = &self.packages {
            // A killed APT/systemctl client can leave a systemd job in flight.
            UnitState::wait_until_settled(host, &self.version, deadline).await?;
            plan.rollback(host, before, deadline).await?;
        }
        Ok(())
    }

    pub(crate) async fn restore_unit(
        &self,
        host: &PhpHost<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        self.unit
            .restore(host, &self.version, self.packages.is_some(), deadline)
            .await
    }

    pub(crate) async fn verify(
        &self,
        host: &PhpHost<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if let Some((before, _)) = &self.packages {
            before.verify_restored(host, deadline).await?;
        }
        if UnitState::read(host, &self.version, deadline).await? != self.unit
            || php_binary_exists(host.fs, &self.version)? != self.fpm_installed
        {
            return Err(interrupted());
        }
        Ok(())
    }
}

fn ensure_unused(fs: &FsRoot, version: &str) -> Result<(), ResponseError> {
    let pool_dir = pool_directory(version);
    let names = fs.protected_names(&pool_dir).map_err(fs_error)?;
    let phpmyadmin_pool = phpmyadmin::pool_config_path(version);
    if names
        .iter()
        .any(|name| Some(name.as_os_str()) == phpmyadmin_pool.file_name())
    {
        return Err(conflict("PHP-FPM is in use by phpMyAdmin."));
    }
    for name in names {
        let path = Path::new(&name);
        if name == "www.conf"
            || !matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("conf" | "off")
            )
        {
            continue;
        }
        if name == "lpanel-probe.conf" && matches!(managed_php_probe(fs, version), Ok(true)) {
            continue;
        }
        return Err(conflict("PHP-FPM still has an active or saved pool."));
    }
    Ok(())
}

pub(crate) async fn check_package_database(
    ops: &PhpHost<'_>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let output = apt_output(
        ops,
        "/usr/bin/dpkg",
        &["--audit"],
        deadline,
        "Check package database",
    )
    .await
    .map_err(|_| interrupted())?;
    if output.trim().is_empty() {
        Ok(())
    } else {
        Err(interrupted())
    }
}

async fn prepare_fpm(
    ops: &PhpHost<'_>,
    txn: &php_host::Transaction<'_>,
    version: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    validate::php_version_at(version, &ops.fs.system_path(PHP_ROOT))?;
    if !php_binary_exists(ops.fs, version)?
        || !ops
            .fs
            .system_path(PHP_ROOT)
            .join(version)
            .join("fpm/php-fpm.conf")
            .is_file()
    {
        return Err(package_failed(
            "Locate the installed PHP-FPM base configuration",
        ));
    }
    run_checked(
        ops,
        php_test(version),
        deadline,
        "Validate the PHP-FPM configuration",
    )
    .await?;
    txn.apply_stop_policy(ops.runner, version).await?;
    unit_command(ops, "enable", version, deadline).await?;
    unit_command(ops, "start", version, deadline).await?;
    verify_fpm(ops, version, deadline).await?;
    Ok(())
}

async fn verify_fpm(
    ops: &PhpHost<'_>,
    version: &str,
    deadline: Instant,
) -> Result<UnitState, ResponseError> {
    validate::php_version_at(version, &ops.fs.system_path(PHP_ROOT))?;
    if !php_binary_exists(ops.fs, version)? {
        return Err(conflict("This PHP-FPM version is not installed."));
    }
    let state = UnitState::read(ops, version, deadline).await?;
    if state.load != "loaded" || state.active != "active" || state.boot != "enabled" {
        return Err(package_failed("Verify PHP-FPM is active and enabled"));
    }
    Ok(state)
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct UnitState {
    load: String,
    active: String,
    boot: String,
}

impl UnitState {
    fn removed(&self) -> bool {
        self.active == "inactive"
            && matches!(
                (self.load.as_str(), self.boot.as_str()),
                ("not-found", "") | ("loaded", "generated")
            )
    }

    async fn read(
        ops: &PhpHost<'_>,
        version: &str,
        deadline: Instant,
    ) -> Result<Self, ResponseError> {
        Self::read_or_pending(ops, version, deadline)
            .await?
            .ok_or_else(interrupted)
    }

    async fn wait_until_settled(
        ops: &PhpHost<'_>,
        version: &str,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if Self::read_or_pending(ops, version, deadline)
            .await?
            .is_some()
        {
            return Ok(());
        }

        // Give a finishing job a brief chance to settle while we still hold
        // the configuration lock. Longer jobs retain the journal for replay.
        let settle_until = deadline.min(Instant::now() + Duration::from_millis(250));
        loop {
            let next_check = Instant::now() + Duration::from_millis(50);
            if next_check >= settle_until {
                return Err(interrupted());
            }
            sleep_until(next_check).await;
            if Self::read_or_pending(ops, version, settle_until)
                .await?
                .is_some()
            {
                return Ok(());
            }
        }
    }

    async fn read_or_pending(
        ops: &PhpHost<'_>,
        version: &str,
        deadline: Instant,
    ) -> Result<Option<Self>, ResponseError> {
        let unit = format!("php{version}-fpm.service");
        let command = Command::new("/usr/bin/systemctl", Duration::from_secs(10)).args([
            "show",
            "--all",
            "--property=LoadState,ActiveState,UnitFileState,Job",
            "--",
            &unit,
        ]);
        let output = run_checked(ops, command, deadline, "Read PHP-FPM service state").await?;
        let output = std::str::from_utf8(&output.stdout).map_err(|_| interrupted())?;
        let property = |key: &str| output.lines().find_map(|line| line.strip_prefix(key));
        let (Some(load), Some(active), Some(boot), Some(job)) = (
            property("LoadState="),
            property("ActiveState="),
            property("UnitFileState="),
            property("Job="),
        ) else {
            return Err(interrupted());
        };
        match job {
            "" | "0" => (),
            id if id.parse::<u32>().is_ok_and(|id| id > 0) => return Ok(None),
            _ => return Err(interrupted()),
        }
        if !matches!(load, "loaded" | "not-found")
            || !matches!(active, "active" | "inactive" | "failed")
            || !matches!(boot, "" | "disabled" | "enabled" | "generated")
        {
            return Err(conflict(
                "PHP-FPM has a service state that cannot be restored safely.",
            ));
        }
        Ok(Some(Self {
            load: load.to_owned(),
            active: active.to_owned(),
            boot: boot.to_owned(),
        }))
    }

    async fn snapshot(
        ops: &PhpHost<'_>,
        version: &str,
        deadline: Instant,
    ) -> Result<Self, ResponseError> {
        let state = Self::read(ops, version, deadline).await?;
        if state.active == "failed" {
            return Err(conflict(
                "Resolve the failed PHP-FPM service before changing its packages.",
            ));
        }
        Ok(state)
    }

    async fn restore(
        &self,
        ops: &PhpHost<'_>,
        version: &str,
        reapply: bool,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let current = Self::read(ops, version, deadline).await?;
        if current == *self && !(reapply && self.active == "active") {
            return Ok(());
        }
        if self.active == "inactive" {
            match current.active.as_str() {
                "active" => unit_command(ops, "stop", version, deadline).await?,
                "failed" => unit_command(ops, "reset-failed", version, deadline).await?,
                _ => (),
            }
        }
        if self.boot != current.boot {
            match self.boot.as_str() {
                "enabled" => unit_command(ops, "enable", version, deadline).await?,
                "disabled" => unit_command(ops, "disable", version, deadline).await?,
                _ => return Err(interrupted()),
            }
        }
        if self.active == "active" && (current.active != "active" || reapply) {
            run_checked(
                ops,
                php_test(version),
                deadline,
                "Validate the restored PHP-FPM configuration",
            )
            .await?;
            // Package scripts may have started FPM before the pool
            // snapshots were restored. Ensure it loads the recorded config.
            let action = if current.active == "active" {
                "reload"
            } else {
                "start"
            };
            unit_command(ops, action, version, deadline).await?;
        }
        if Self::read(ops, version, deadline).await? != *self {
            return Err(interrupted());
        }
        Ok(())
    }
}

async fn unit_command(
    ops: &PhpHost<'_>,
    action: &str,
    version: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut command = php_command(action, version).wait_for_exit_on_failure();
    command.timeout = command
        .timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    if command.timeout.is_zero() {
        return Err(package_failed(
            "Start the PHP-FPM service change before the deadline",
        ));
    }
    match ops.runner.run(&command).await {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) if output.status.code().is_some() => {
            Err(package_failed(&format!("{action} PHP-FPM")))
        }
        _ => Err(interrupted()),
    }
}

pub(crate) async fn postgresql_distribution_version(
    host: &PhpHost<'_>,
    deadline: Instant,
) -> Result<String, ResponseError> {
    distribution(host.fs).ok_or_else(|| conflict("Unsupported distribution"))?;
    apt_output(
        host,
        APT_GET,
        &["--error-on=any", "update"],
        deadline,
        "Refresh APT package indexes",
    )
    .await?;
    let output = apt_output(
        host,
        APT_CACHE,
        &["depends", "postgresql"],
        deadline,
        "Read the distribution PostgreSQL version",
    )
    .await?;
    let mut versions = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Depends: postgresql-"));
    let major = versions
        .next()
        .filter(|major| validate::postgresql_major(major))
        .filter(|_| versions.next().is_none())
        .ok_or_else(|| conflict("The default PostgreSQL package is unavailable"))?;
    Ok(major.to_owned())
}

fn apt_command(
    program: &str,
    args: impl IntoIterator<Item = impl Into<OsString>>,
    timeout: Duration,
) -> Command {
    let mut command = Command::new("/usr/bin/env", timeout).args([
        "-i",
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL=C",
        "DEBIAN_FRONTEND=noninteractive",
        program,
    ]);
    if program == APT_GET {
        command = command.args([
            "-o",
            "Acquire::AllowInsecureRepositories=false",
            "-o",
            "Acquire::AllowDowngradeToInsecureRepositories=false",
            "-o",
            "APT::Get::AllowUnauthenticated=false",
            "-o",
            "Dpkg::Options::=--force-confold",
        ]);
    }
    command.args(args)
}

pub(crate) async fn apt_output(
    ops: &PhpHost<'_>,
    program: &str,
    args: &[&str],
    deadline: Instant,
    step: &str,
) -> Result<String, ResponseError> {
    let command = apt_command(program, args.iter().copied(), Duration::from_secs(90));
    let output = run_checked(ops, command, deadline, step).await?;
    if output.stdout.len() == MAX_CAPTURE_BYTES {
        return Err(package_failed(step));
    }
    String::from_utf8(output.stdout).map_err(|_| package_failed(step))
}

async fn inventory_output(
    host: &PhpHost<'_>,
    program: &str,
    args: &[&str],
    deadline: Instant,
    step: &str,
) -> Result<String, ResponseError> {
    const INVENTORY_LIMIT: usize = 4 * 1024 * 1024;
    let command = apt_command(program, args.iter().copied(), Duration::from_secs(90))
        .stdout_limit(INVENTORY_LIMIT);
    let output = run_checked(host, command, deadline, step).await?;
    if output.stdout.len() >= INVENTORY_LIMIT {
        return Err(package_failed(step));
    }
    String::from_utf8(output.stdout).map_err(|_| package_failed(step))
}

pub(crate) async fn package_run(
    ops: &PhpHost<'_>,
    args: &[&str],
    deadline: Instant,
    step: &str,
) -> Result<(), ResponseError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(package_failed(step));
    }
    let command = package_mutation(ops, APT_GET, args, remaining);
    match ops.runner.run(&command).await {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) if output.status.code().is_some() => Err(package_failed(step)),
        _ => Err(interrupted()),
    }
}

fn package_mutation(
    host: &PhpHost<'_>,
    program: &str,
    args: &[&str],
    remaining: Duration,
) -> Command {
    let command = apt_command(program, args.iter().copied(), remaining).wait_for_exit_on_failure();
    match host.package_unit {
        Some(unit) => command.wrap(
            "/usr/bin/systemd-run",
            [
                "--quiet".to_owned(),
                "--wait".to_owned(),
                "--pipe".to_owned(),
                "--collect".to_owned(),
                format!("--unit={unit}"),
                "--property=Type=exec".to_owned(),
                "--property=KillMode=control-group".to_owned(),
                // Distro nginx package triggers use invoke-rc.d. Also suppress
                // the systemd helper and direct systemctl calls in this unit.
                // These mounts disappear with the package writer, including
                // during dpkg journal repair and interrupted-install rollback.
                "--property=BindReadOnlyPaths=/usr/bin/true:/usr/sbin/invoke-rc.d /usr/bin/true:/usr/bin/deb-systemd-invoke /usr/bin/true:/usr/bin/systemctl".to_owned(),
                "--property=TimeoutStopSec=10s".to_owned(),
                format!(
                    "--property=RuntimeMaxSec={}ms",
                    remaining.as_millis().max(1)
                ),
                "--".to_owned(),
            ],
            remaining + Duration::from_secs(15),
        ),
        None => command,
    }
}

async fn run_checked(
    ops: &PhpHost<'_>,
    mut command: Command,
    deadline: Instant,
    step: &str,
) -> Result<Output, ResponseError> {
    command.timeout = command
        .timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    if !command.timeout.is_zero()
        && let Ok(output) = ops.runner.run(&command).await
        && output.status.success()
    {
        return Ok(output);
    }
    Err(package_failed(step))
}

fn read_file(fs: &FsRoot, path: &str, limit: u64) -> Result<Option<Vec<u8>>, ResponseError> {
    match fs.open_trusted_file(Path::new(path), 0o022) {
        Ok(file) => {
            let mut contents = Vec::new();
            file.take(limit + 1)
                .read_to_end(&mut contents)
                .map_err(fs_error)?;
            if contents.len() as u64 > limit {
                return Err(conflict("A PHP management file exceeds its size limit."));
            }
            Ok(Some(contents))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fs_error(error)),
    }
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn fs_error(error: io::Error) -> ResponseError {
    tracing::error!(%error, "PHP management filesystem operation failed");
    ResponseError::new(
        ErrorCode::Internal,
        "Could not access PHP management files.",
    )
}

fn package_failed(step: &str) -> ResponseError {
    ResponseError::new(ErrorCode::CommandFailed, format!("{step} failed."))
}

fn interrupted() -> ResponseError {
    ResponseError::new(
        ErrorCode::Internal,
        "The PHP package change could not be verified. Check the package database and the agent recovery guard.",
    )
}
