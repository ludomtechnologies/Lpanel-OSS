use std::{collections::BTreeSet, path::PathBuf};

use serde::{Deserialize, Serialize};

use super::*;

const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const APT_MARK: &str = "/usr/bin/apt-mark";
const ARCHIVES: &str = "/var/cache/apt/lpanel-php";
pub(super) const RUNTIME_ARCHIVES: &str = "/var/cache/apt/lpanel-runtime";
const INVENTORY_FORMAT: &str =
    "--showformat=${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n";
const UNSAFE_PLAN: &str = "APT would change packages outside the reversible PHP package plan.";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Package {
    version: String,
    status: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageState {
    packages: BTreeMap<String, Package>,
    automatic: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PackageChange {
    Install(InstallPlan),
    Remove(RemovePlan),
}

impl PackageChange {
    pub(crate) fn validate(&self, before: &PackageState) -> io::Result<()> {
        self.validate_archives(before, ARCHIVES)
    }

    fn validate_archives(&self, before: &PackageState, directory: &str) -> io::Result<()> {
        let valid_key = |key: &str| {
            key.split_once(':')
                .is_some_and(|(name, arch)| valid_package_name(name) && valid_arch(arch))
        };
        let (keys, archives): (Vec<&str>, _) = match self {
            Self::Install(plan) => {
                if plan
                    .changes
                    .values()
                    .any(|version| !valid_package_version(version))
                    || plan.system_libraries.iter().any(|key| {
                        !plan.changes.contains_key(key)
                            || php_package(package_name(key))
                            || plan.archives.contains_key(key)
                    })
                {
                    return Err(io::Error::other("invalid journaled APT revision"));
                }
                (
                    plan.changes.keys().map(String::as_str).collect(),
                    &plan.archives,
                )
            }
            Self::Remove(plan) => (
                plan.keys.iter().map(String::as_str).collect(),
                &plan.archives,
            ),
        };
        if keys.is_empty()
            || keys.iter().any(|key| !valid_key(key))
            || before.packages.iter().any(|(key, package)| {
                !valid_key(key)
                    || !valid_package_version(&package.version)
                    || package.status.len() != 3
            })
            || archives.iter().any(|(key, path)| {
                !valid_key(key)
                    || before.packages.get(key).is_none_or(|pkg| {
                        archive_path(directory, key, &pkg.version).as_ref() != Some(path)
                    })
            })
            || matches!(self, Self::Remove(_))
                && keys.iter().any(|key| !archives.contains_key(*key))
        {
            return Err(io::Error::other("invalid PHP package recovery plan"));
        }
        Ok(())
    }

    pub(crate) async fn rollback(
        &self,
        host: &PhpHost<'_>,
        before: &PackageState,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        match self {
            Self::Install(plan) => rollback_install(host, before, plan, deadline).await,
            Self::Remove(plan) => plan.rollback(host, before, deadline).await,
        }
    }
}

impl PackageState {
    pub(super) fn is_installed(&self, name: &str) -> bool {
        self.packages.iter().any(|(key, package)| {
            package_name(key) == name && matches!(package.status.as_str(), "ii " | "hi ")
        })
    }

    pub(crate) async fn read(ops: &PhpHost<'_>, deadline: Instant) -> Result<Self, ResponseError> {
        let inventory = apt_output(
            ops,
            DPKG_QUERY,
            &["--show", INVENTORY_FORMAT],
            deadline,
            "Read the installed package inventory",
        )
        .await?;
        let mut packages = BTreeMap::new();
        for line in inventory.lines() {
            let fields: Vec<_> = line.split('\t').collect();
            let [name, arch, version, status] = fields.as_slice() else {
                return Err(interrupted());
            };
            if matches!(*status, "un " | "pn ") {
                continue;
            }
            if !valid_package_name(name) || !valid_arch(arch) || !valid_package_version(version) {
                return Err(interrupted());
            }
            let key = format!("{name}:{arch}");
            let previous = packages.insert(
                key,
                Package {
                    version: (*version).to_owned(),
                    status: (*status).to_owned(),
                },
            );
            if status.len() != 3 || previous.is_some() {
                return Err(interrupted());
            }
        }
        let automatic = apt_output(
            ops,
            APT_MARK,
            &["showauto"],
            deadline,
            "Read automatic package selections",
        )
        .await?
        .lines()
        .map(str::to_owned)
        .collect();
        Ok(Self {
            packages,
            automatic,
        })
    }

    fn changes_only(&self, after: &Self, allowed: impl Fn(&str) -> bool) -> bool {
        self.packages
            .iter()
            .chain(&after.packages)
            .all(|(key, _)| allowed(key) || self.packages.get(key) == after.packages.get(key))
            && self
                .automatic
                .symmetric_difference(&after.automatic)
                .all(|name| {
                    self.packages
                        .keys()
                        .chain(after.packages.keys())
                        .any(|key| name_matches(name, key) && allowed(key))
                })
    }

    pub(crate) async fn verify_restored(
        &self,
        ops: &PhpHost<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if Self::read(ops, deadline).await? != *self {
            return Err(interrupted());
        }
        check_package_database(ops, deadline).await
    }

    async fn restore_selections(
        &self,
        ops: &PhpHost<'_>,
        keys: &[String],
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let after = Self::read(ops, deadline).await?;
        for key in keys {
            if self.is_automatic(key) != after.is_automatic(key) {
                let selection = if self.is_automatic(key) {
                    "auto"
                } else {
                    "manual"
                };
                apt_output(
                    ops,
                    APT_MARK,
                    &[selection, key],
                    deadline,
                    "Restore the PHP package selection",
                )
                .await?;
            }
        }
        Ok(())
    }

    fn is_automatic(&self, key: &str) -> bool {
        self.automatic.iter().any(|name| name_matches(name, key))
    }
}

fn package_name(key: &str) -> &str {
    key.split_once(':').map_or(key, |(name, _)| name)
}

pub(super) fn valid_package_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
}

pub(super) fn valid_arch(arch: &str) -> bool {
    !arch.is_empty()
        && arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn name_matches(name: &str, key: &str) -> bool {
    name == key || name == package_name(key)
}

async fn verify_sources(
    ops: &PhpHost<'_>,
    changes: &BTreeMap<String, String>,
    deadline: Instant,
    allowed: impl Fn(&str, &str) -> bool,
) -> Result<(), ResponseError> {
    check_sources(ops, changes, deadline, |key, _, indexes| {
        indexes
            .iter()
            .all(|index| allowed(package_name(key), index))
    })
    .await
}

async fn check_sources(
    ops: &PhpHost<'_>,
    changes: &BTreeMap<String, String>,
    deadline: Instant,
    mut allowed: impl FnMut(&str, &str, &[&str]) -> bool,
) -> Result<(), ResponseError> {
    let args: Vec<_> = std::iter::once("madison")
        .chain(changes.keys().map(String::as_str))
        .collect();
    let output = apt_output(
        ops,
        APT_CACHE,
        &args,
        deadline,
        "Verify the PHP package sources",
    )
    .await?;
    for (key, version) in changes {
        let indexes: Vec<_> = package_offers(&output)
            .filter_map(|(name, available, index)| {
                (name_matches(name, key) && available == version && !index.ends_with(" Sources"))
                    .then_some(index)
            })
            .collect();
        if indexes.is_empty() || !allowed(key, version, &indexes) {
            return Err(conflict(&format!(
                "APT selected {key} {version}, which is missing from the allowed sources or is also offered by another repository."
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct LibraryChange {
    pub(super) name: String,
    architecture: String,
    current_version: Option<String>,
    new_version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallPlan {
    pub(super) requests: Vec<String>,
    pub(super) changes: BTreeMap<String, String>,
    // A system library upgrade cannot depend on its previous version being
    // safely reinstallable. Recovery accepts only the old or approved state.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(super) system_libraries: BTreeSet<String>,
    archives: BTreeMap<String, PathBuf>,
}

impl InstallPlan {
    pub(crate) async fn verify_sources(
        &self,
        ops: &PhpHost<'_>,
        deadline: Instant,
        allowed: impl Fn(&str, &str) -> bool,
    ) -> Result<(), ResponseError> {
        // APT pinning selects a version, and every source publishing that
        // version can supply the archive. Check the exact binary versions
        // in the simulated transaction, including automatically added packages.
        verify_sources(ops, &self.changes, deadline, allowed).await
    }

    pub(super) async fn php_sources(
        &mut self,
        ops: &PhpHost<'_>,
        before: &PackageState,
        sources: &super::InstallSources<'_>,
        branch: &str,
        vendor: bool,
        deadline: Instant,
    ) -> Result<Vec<LibraryChange>, ResponseError> {
        let mut libraries = Vec::new();
        check_sources(ops, &self.changes, deadline, |key, version, indexes| {
            let Some((name, arch)) = key.split_once(':') else {
                return false;
            };
            let previous = before.packages.get(key).filter(|pkg| pkg.status == "ii ");
            let from_vendor = vendor
                && sources.active.is_some_and(|active| {
                    indexes.iter().all(|index| {
                        active
                            .repository
                            .index_arch(index, sources.platform)
                            .is_some_and(|index_arch| arch == "all" || arch == index_arch)
                    })
                });
            if name.starts_with(branch) || shared_php_package(name) {
                return from_vendor
                    || (!(name.starts_with(branch) && vendor)
                        && indexes.iter().all(|index| sources.official.contains(index)));
            }
            if from_vendor && !php_package(name) && name.len() <= 200 {
                self.system_libraries.insert(key.to_owned());
                libraries.push(LibraryChange {
                    name: name.to_owned(),
                    architecture: arch.to_owned(),
                    current_version: previous.map(|pkg| pkg.version.clone()),
                    new_version: version.to_owned(),
                });
                return true;
            }
            previous.is_none() && indexes.iter().all(|index| sources.official.contains(index))
        })
        .await?;
        if libraries.len() > repository::MAX_APPROVED_PACKAGES {
            return Err(conflict(
                "APT would change too many system libraries in this PHP installation.",
            ));
        }
        Ok(libraries)
    }

    pub(super) async fn verify_rollback(
        &self,
        ops: &PhpHost<'_>,
        before: &PackageState,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if self.system_libraries.is_empty() {
            return before.verify_restored(ops, deadline).await;
        }
        let current = PackageState::read(ops, deadline).await?;
        if !before.changes_only(&current, |key| self.system_libraries.contains(key))
            || self.system_libraries.iter().any(|key| {
                before.packages.get(key) != current.packages.get(key)
                    && !current.packages.get(key).is_some_and(|pkg| {
                        pkg.status == "ii " && self.changes.get(key) == Some(&pkg.version)
                    })
            })
        {
            return Err(interrupted());
        }
        check_package_database(ops, deadline).await
    }

    pub(super) async fn cache_rollback(
        &mut self,
        ops: &PhpHost<'_>,
        before: &PackageState,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        // A reinstallation can also lose an rc record at the same revision.
        // Keep its archive so recovery can recreate the record and remove it.
        let keys: Vec<_> = self
            .changes
            .keys()
            .filter(|key| {
                before.packages.contains_key(*key) && !self.system_libraries.contains(*key)
            })
            .cloned()
            .collect();
        self.archives = cache_archives(ops, before, &keys, deadline).await?;
        Ok(())
    }

    pub(crate) async fn verify(
        &self,
        ops: &PhpHost<'_>,
        before: &PackageState,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let retained: Vec<_> = self
            .changes
            .keys()
            .filter(|key| {
                before
                    .packages
                    .get(*key)
                    .is_some_and(|pkg| pkg.status == "ii ")
            })
            .cloned()
            .collect();
        if !retained.is_empty() {
            before.restore_selections(ops, &retained, deadline).await?;
        }
        let after = PackageState::read(ops, deadline).await?;
        let expected = before.changes_only(&after, |key| self.changes.contains_key(key))
            && retained
                .iter()
                .all(|key| before.is_automatic(key) == after.is_automatic(key))
            && self.changes.iter().all(|(key, version)| {
                after
                    .packages
                    .get(key)
                    .is_some_and(|pkg| pkg.version == *version && pkg.status == "ii ")
            });
        if !expected {
            return Err(package_failed("Verify the PHP installation plan"));
        }
        check_package_database(ops, deadline)
            .await
            .map_err(|_| package_failed("Verify the PHP installation package database"))
    }
}

pub(crate) fn install_args(requests: &[String]) -> Vec<&str> {
    [
        "--yes",
        "--no-install-recommends",
        "--no-remove",
        "install",
        "--",
    ]
    .into_iter()
    .chain(requests.iter().map(String::as_str))
    .collect()
}

pub(super) async fn plan_install(
    ops: &PhpHost<'_>,
    before: &PackageState,
    version: &str,
    candidate: &str,
    vendor: bool,
    preferences: Option<&str>,
    deadline: Instant,
) -> Result<InstallPlan, ResponseError> {
    let branch = format!("php{version}-");
    let mut requests = Vec::new();
    for suffix in BASE_PACKAGES {
        let name = format!("{branch}{suffix}");
        let installed = before.packages.iter().find(|(key, pkg)| {
            package_name(key) == name && matches!(pkg.status.as_str(), "ii " | "hi ")
        });
        match installed {
            // Passing an existing dependency to apt install could mark it manual.
            Some((_, pkg)) if suffix != &"fpm" && pkg.version == candidate => (),
            Some(_) if suffix == &"fpm" => return Err(conflict(UNSAFE_PLAN)),
            _ => requests.push(format!("{name}={candidate}")),
        }
    }
    let mut args = install_args(&requests);
    // Inspect removals explicitly in the simulation. The actual install still
    // passes --no-remove as an independent guard.
    args.retain(|arg| !matches!(*arg, "--no-remove" | "--yes"));
    if let Some(preferences) = preferences {
        args.splice(0..0, ["-o", preferences]);
    }
    let simulated = simulate_with_version(ops, &args, Some(version), deadline).await?;
    let plan = parse_install(before, requests, &simulated, |_, _| true, true)?;
    for (key, new_version) in &plan.changes {
        if let Some(previous) = before.packages.get(key).filter(|pkg| pkg.status == "ii ") {
            let result = run_command(
                ops,
                apt_command(
                    "/usr/bin/dpkg",
                    ["--compare-versions", new_version, "lt", &previous.version],
                    Duration::from_secs(5),
                ),
                deadline,
            )
            .await
            .ok_or_else(|| package_failed("Compare APT package versions"))?;
            match result.status.code() {
                Some(1) => (),
                Some(0) => {
                    return Err(conflict(&format!(
                        "APT would downgrade {key} from {} to {new_version}. PHP installation was refused.",
                        previous.version
                    )));
                }
                _ => return Err(package_failed("Compare APT package versions")),
            }
        }
        let name = package_name(key);
        if before.packages.contains_key(key)
            && !((name.starts_with(&branch) && new_version == candidate)
                || (vendor && (shared_php_package(name) || !php_package(name))))
        {
            return Err(conflict(&format!(
                "{UNSAFE_PLAN} APT selected {name} {new_version}."
            )));
        }
    }
    Ok(plan)
}

pub(crate) async fn plan_install_requests(
    ops: &PhpHost<'_>,
    before: &PackageState,
    requests: Vec<String>,
    deadline: Instant,
) -> Result<InstallPlan, ResponseError> {
    simulate_install(ops, before, requests, deadline, |_, _| false, false, None).await
}

pub(super) async fn simulate_install(
    ops: &PhpHost<'_>,
    before: &PackageState,
    requests: Vec<String>,
    deadline: Instant,
    allowed_existing: impl Fn(&str, &str) -> bool,
    allow_upgrades: bool,
    php_version: Option<&str>,
) -> Result<InstallPlan, ResponseError> {
    let plan = simulate_with_version(ops, &install_args(&requests), php_version, deadline).await?;
    parse_install(before, requests, &plan, allowed_existing, allow_upgrades)
}

fn parse_install(
    before: &PackageState,
    requests: Vec<String>,
    plan: &str,
    allowed_existing: impl Fn(&str, &str) -> bool,
    allow_upgrades: bool,
) -> Result<InstallPlan, ResponseError> {
    let mut changes = BTreeMap::new();
    for (action, name, details) in plan_actions(plan) {
        if matches!(action, "Remv" | "Purg") && valid_package_name(package_name(name)) {
            return Err(conflict(&format!(
                "APT would remove {}. The installation was refused.",
                package_name(name)
            )));
        }
        let key = install_key(name, details).ok_or_else(|| conflict(UNSAFE_PLAN))?;
        match action {
            "Inst" => {
                let version = install_version(details).ok_or_else(|| conflict(UNSAFE_PLAN))?;
                let previous = before.packages.get(&key);
                let allowed = match previous {
                    None => details.starts_with('('),
                    Some(pkg) if allowed_existing(package_name(&key), version) => {
                        match pkg.status.as_str() {
                            "rc " => details.starts_with('('),
                            "ii " => {
                                allow_upgrades
                                    && pkg.version != version
                                    && details
                                        .strip_prefix('[')
                                        .and_then(|details| details.split_once("] "))
                                        .is_some_and(|(revision, _)| revision == pkg.version)
                            }
                            _ => false,
                        }
                    }
                    _ => false,
                };
                if !allowed || changes.insert(key, version.to_owned()).is_some() {
                    let name = package_name(name);
                    return Err(conflict(&format!(
                        "{UNSAFE_PLAN} APT selected {name} {version}."
                    )));
                }
            }
            "Conf"
                if changes
                    .get(&key)
                    .is_some_and(|version| install_version(details) == Some(version)) => {}
            _ => return Err(conflict(UNSAFE_PLAN)),
        }
    }
    if requests.iter().any(|request| {
        !changes.iter().any(|(key, version)| {
            request == package_name(key)
                || request.split_once('=') == Some((package_name(key), version.as_str()))
        })
    }) {
        return Err(conflict(UNSAFE_PLAN));
    }
    Ok(InstallPlan {
        requests,
        changes,
        system_libraries: BTreeSet::new(),
        archives: BTreeMap::new(),
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DistributionInstall {
    before: PackageState,
    change: PackageChange,
}

pub(crate) struct DistributionDependency<'a> {
    pub names: &'a [&'a str],
    pub supported: fn(&str) -> bool,
    pub missing_or_unsupported: &'static str,
}

impl DistributionDependency<'_> {
    pub(crate) async fn check_installed(
        &self,
        host: &PhpHost<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let installed = PackageState::read(host, deadline).await?;
        self.check(&installed, None)
    }

    pub(super) fn check(
        &self,
        before: &PackageState,
        plan: Option<&InstallPlan>,
    ) -> Result<(), ResponseError> {
        let changes = plan.into_iter().flat_map(|plan| &plan.changes);
        let unchanged = before.packages.iter().filter_map(|(key, package)| {
            (matches!(package.status.as_str(), "ii " | "hi ")
                && !plan.is_some_and(|plan| plan.changes.contains_key(key)))
            .then_some((key, &package.version))
        });
        let mut versions = changes
            .chain(unchanged)
            .filter(|(key, _)| self.names.contains(&package_name(key)))
            .map(|(_, version)| version.as_str())
            .peekable();
        if versions.peek().is_some() && versions.all(self.supported) {
            Ok(())
        } else {
            Err(conflict(self.missing_or_unsupported))
        }
    }
}

impl DistributionInstall {
    pub(crate) async fn prepare(
        host: &PhpHost<'_>,
        package: &str,
        deadline: Instant,
    ) -> Result<Option<Self>, ResponseError> {
        let platform = distribution(host.fs).ok_or_else(|| conflict("Unsupported distribution"))?;
        check_package_database(host, deadline).await?;
        let before = PackageState::read(host, deadline).await?;
        if before
            .packages
            .iter()
            .any(|(key, entry)| package_name(key) == package && entry.status == "ii ")
        {
            return Ok(None);
        }
        let policy = source_policy(host, deadline).await?;
        let official = official_indexes(&policy, &platform);
        let mut plan =
            plan_install_requests(host, &before, vec![package.to_owned()], deadline).await?;
        plan.verify_sources(host, deadline, |_, index| official.contains(index))
            .await?;
        for request in &mut plan.requests {
            if let Some((_, version)) = plan
                .changes
                .iter()
                .find(|(key, _)| package_name(key) == request)
            {
                request.push('=');
                request.push_str(version);
            }
        }
        Ok(Some(Self::new(before, plan)))
    }

    pub(super) fn new(before: PackageState, plan: InstallPlan) -> Self {
        Self {
            before,
            change: PackageChange::Install(plan),
        }
    }

    pub(crate) async fn apply(
        &self,
        host: &PhpHost<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let PackageChange::Install(plan) = &self.change else {
            return Err(interrupted());
        };
        let current = simulate_install(
            host,
            &self.before,
            plan.requests.clone(),
            deadline,
            |name, version| {
                plan.changes
                    .iter()
                    .any(|(key, expected)| package_name(key) == name && expected == version)
            },
            false,
            None,
        )
        .await?;
        if current.changes != plan.changes {
            return Err(conflict("The distribution package plan changed"));
        }
        if !host.apt_options.is_empty() {
            verify_distribution_sources(host, &current.changes, deadline).await?;
        }
        package_run(
            host,
            &install_args(&plan.requests),
            deadline,
            "Install distribution packages",
        )
        .await?;
        plan.verify(host, &self.before, deadline).await
    }

    pub(crate) async fn restore(
        &self,
        host: &PhpHost<'_>,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        if !matches!(&self.change, PackageChange::Install(_)) {
            return Err(interrupted());
        }
        self.change
            .validate_archives(&self.before, archive_directory(host))
            .map_err(|_| interrupted())?;
        if let Some(unit) = host.package_unit {
            settle_package_writer(host, unit, deadline).await?;
            repair_package_database(host, unit, deadline).await?;
        }
        self.change.rollback(host, &self.before, deadline).await?;
        self.before.verify_restored(host, deadline).await
    }
}

async fn verify_distribution_sources(
    host: &PhpHost<'_>,
    changes: &BTreeMap<String, String>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let platform = distribution(host.fs).ok_or_else(|| conflict("Unsupported distribution"))?;
    let policy = source_policy(host, deadline).await?;
    let official = official_indexes(&policy, &platform);
    verify_sources(host, changes, deadline, |_, index| official.contains(index)).await
}

pub(super) async fn settle_package_writer(
    host: &PhpHost<'_>,
    unit: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    // APT's dpkg child can leave its process group. Stop the whole systemd
    // cgroup synchronously before reading or repairing the package database.
    let control =
        |action| Command::new("/usr/bin/systemctl", Duration::from_secs(15)).args([action]);
    if run_checked(
        host,
        control("stop").args(["--", unit]),
        deadline,
        "Stop the interrupted package writer",
    )
    .await
    .is_ok()
    {
        return Ok(());
    }
    let mut show = control("show").args(["--property=LoadState", "--", unit]);
    show.timeout = show
        .timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    // A collected unit can be absent by the time stop reaches systemd.
    if !show.timeout.is_zero()
        && host
            .runner
            .run(&show)
            .await
            .is_ok_and(|output| output.stdout == b"LoadState=not-found\n")
    {
        return Ok(());
    }
    Err(interrupted())
}

pub(super) fn dirty_dpkg_journal(fs: &FsRoot) -> Result<bool, ResponseError> {
    match fs.protected_names(Path::new("/var/lib/dpkg/updates")) {
        Ok(names) => Ok(names.iter().any(|name| {
            let bytes = name.as_encoded_bytes();
            !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)
        })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(fs_error(error)),
    }
}

pub(super) async fn repair_package_database(
    host: &PhpHost<'_>,
    unit: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if !dirty_dpkg_journal(host.fs)? && check_package_database(host, deadline).await.is_ok() {
        return Ok(());
    }
    // Preparation checked dpkg before installing. Replay its journal before
    // invoking APT, which refuses to roll back while numbered updates remain.
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(interrupted());
    }
    let repair = package_mutation(
        host,
        "/usr/bin/dpkg",
        &["--force-confold", "--configure", "--pending"],
        remaining,
    );
    let result = host.runner.run(&repair).await;
    settle_package_writer(host, unit, deadline).await?;
    // Unpacked packages may have missing dependencies when APT was killed.
    // APT can still purge them once dpkg has flushed the journal.
    if result.is_err() || dirty_dpkg_journal(host.fs)? {
        return Err(interrupted());
    }
    Ok(())
}

pub(super) async fn rollback_install(
    ops: &PhpHost<'_>,
    before: &PackageState,
    plan: &InstallPlan,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut current = PackageState::read(ops, deadline).await?;
    if !before.changes_only(&current, |key| plan.changes.contains_key(key)) {
        return Err(interrupted());
    }
    if ops.package_unit.is_some()
        && reinstall_interrupted_unpack(ops, plan, &current, deadline).await?
    {
        current = PackageState::read(ops, deadline).await?;
        if !before.changes_only(&current, |key| plan.changes.contains_key(key)) {
            return Err(interrupted());
        }
    }
    let (mut remove, mut purge, mut reinstall) = (Vec::new(), Vec::new(), Vec::new());
    for key in plan
        .changes
        .keys()
        .filter(|key| !plan.system_libraries.contains(*key))
    {
        let previous = before.packages.get(key);
        let observed = current.packages.get(key);
        if previous == observed {
            continue;
        }
        match previous {
            Some(pkg) if pkg.status == "rc " => {
                remove.push(key.as_str());
                if observed.is_none_or(|observed| observed.version != pkg.version) {
                    reinstall.push(key.clone());
                }
            }
            Some(_) => reinstall.push(key.clone()),
            None => purge.push(key.as_str()),
        }
    }
    if !reinstall.is_empty() {
        // The newly installed packages may depend on the very revisions we
        // need to roll back. Remove them in the same APT solve as the downgrade.
        restore_archives(ops, before, &plan.archives, &reinstall, &purge, deadline).await?;
    } else if !remove.is_empty() {
        // Remove interdependent packages together before purging only the ones
        // that had no conffiles before installation.
        remove.extend(&purge);
    }
    if !remove.is_empty() {
        remove_packages(ops, "remove", &remove, deadline).await?;
    }
    remove_packages(ops, "purge", &purge, deadline).await?;
    let keys: Vec<_> = plan
        .changes
        .keys()
        .filter(|key| {
            !plan.system_libraries.contains(*key)
                || before
                    .packages
                    .get(*key)
                    .is_some_and(|pkg| pkg.status == "ii ")
        })
        .cloned()
        .collect();
    before.restore_selections(ops, &keys, deadline).await
}

async fn reinstall_interrupted_unpack(
    host: &PhpHost<'_>,
    plan: &InstallPlan,
    current: &PackageState,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    // A kill during unpack can leave files that dpkg has not recorded yet.
    // Finish unpacking the exact planned revision so a normal purge owns them.
    let damaged: Vec<_> = plan
        .changes
        .iter()
        .filter(|(key, _)| {
            current
                .packages
                .get(*key)
                .is_some_and(|pkg| pkg.status.ends_with('R'))
        })
        .collect();
    if damaged.is_empty() {
        return Ok(false);
    }
    let requests: Vec<_> = damaged
        .iter()
        .map(|(key, version)| format!("{key}={version}"))
        .collect();
    let mut args = install_args(&requests);
    args.splice(0..0, ["--no-download", "--fix-broken", "--reinstall"]);
    let simulated = simulate(host, &args, deadline).await?;
    let mut unpacked = BTreeSet::new();
    for (action, name, details) in plan_actions(&simulated) {
        let key = install_key(name, details).ok_or_else(interrupted)?;
        if !matches!(action, "Inst" | "Conf")
            || !plan
                .changes
                .get(&key)
                .is_some_and(|version| install_version(details) == Some(version))
        {
            return Err(interrupted());
        }
        if action == "Inst" {
            unpacked.insert(key);
        }
    }
    if !damaged.iter().all(|(key, _)| unpacked.contains(*key)) {
        return Err(interrupted());
    }
    package_run(
        host,
        &args,
        deadline,
        "Repair the interrupted package unpack",
    )
    .await?;
    Ok(true)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemovePlan {
    keys: Vec<String>,
    archives: BTreeMap<String, PathBuf>,
}

impl RemovePlan {
    pub(super) fn args(&self) -> Vec<&str> {
        remove_args("remove", self.keys.iter().map(String::as_str))
    }

    pub(super) async fn verify(
        &self,
        ops: &PhpHost<'_>,
        before: &PackageState,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let after = PackageState::read(ops, deadline).await?;
        if !before.changes_only(&after, |key| self.contains(key))
            || self.keys.iter().any(|key| {
                after.packages.get(key).is_some_and(|pkg| {
                    pkg.status != "rc " || pkg.version != before.packages[key].version
                })
            })
        {
            return Err(package_failed("Verify the PHP removal plan"));
        }
        check_package_database(ops, deadline)
            .await
            .map_err(|_| package_failed("Verify the PHP removal package database"))
    }

    fn contains(&self, key: &str) -> bool {
        self.keys.iter().any(|candidate| candidate == key)
    }

    pub(super) async fn rollback(
        &self,
        ops: &PhpHost<'_>,
        before: &PackageState,
        deadline: Instant,
    ) -> Result<(), ResponseError> {
        let current = PackageState::read(ops, deadline).await?;
        if !before.changes_only(&current, |key| self.contains(key)) {
            return Err(interrupted());
        }
        let restore: Vec<_> = self
            .keys
            .iter()
            .filter(|key| before.packages.get(*key) != current.packages.get(*key))
            .cloned()
            .collect();
        if !restore.is_empty() {
            restore_archives(ops, before, &self.archives, &restore, &[], deadline).await?;
        }
        before.restore_selections(ops, &self.keys, deadline).await
    }
}

pub(super) async fn plan_remove(
    ops: &PhpHost<'_>,
    before: &PackageState,
    version: &str,
    deadline: Instant,
) -> Result<RemovePlan, ResponseError> {
    let fpm = format!("php{version}-fpm");
    let eligible: Vec<_> = before
        .packages
        .iter()
        .filter_map(|(key, pkg)| {
            ((package_name(key) == fpm || package_name(key) == "php-fpm") && pkg.status == "ii ")
                .then_some(key.as_str())
        })
        .collect();
    let target = eligible
        .iter()
        .find(|key| package_name(key) == fpm)
        .copied()
        .ok_or_else(|| conflict(UNSAFE_PLAN))?;
    let plan = simulate(ops, &remove_args("remove", [target]), deadline).await?;
    if !only_removes(&plan, "remove", &eligible) {
        return Err(conflict(UNSAFE_PLAN));
    }
    let keys: Vec<_> = eligible
        .into_iter()
        .filter(|key| plan_actions(&plan).any(|(_, name, _)| name_matches(name, key)))
        .map(str::to_owned)
        .collect();
    if !keys.iter().any(|key| key == target) {
        return Err(conflict(UNSAFE_PLAN));
    }
    // Keep the branch's rollback archives across removal. A later reinstall
    // might need to upgrade the companions after the old revision disappears.
    let branch = format!("php{version}-");
    let companions = before
        .packages
        .iter()
        .filter(|(key, pkg)| {
            package_name(key).starts_with(&branch)
                && pkg.status == "ii "
                && pkg.version == before.packages[target].version
                && !keys.contains(key)
        })
        .map(|(key, _)| key.clone());
    let cache_keys: Vec<_> = keys.iter().cloned().chain(companions).collect();
    let archives = cache_archives(ops, before, &cache_keys, deadline).await?;
    Ok(RemovePlan { keys, archives })
}

async fn cache_archives(
    ops: &PhpHost<'_>,
    before: &PackageState,
    keys: &[String],
    deadline: Instant,
) -> Result<BTreeMap<String, PathBuf>, ResponseError> {
    if keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let directory = archive_directory(ops);
    ops.fs
        .ensure_public_directory(Path::new(directory))
        .map_err(fs_error)?;
    let mut archives = BTreeMap::new();
    for key in keys {
        let archive =
            archive_path(directory, key, &before.packages[key].version).ok_or_else(interrupted)?;
        archives.insert(key.clone(), archive);
    }
    let missing: Vec<_> = keys
        .iter()
        .filter(|key| !cached_archive(ops.fs, &archives[*key]))
        .cloned()
        .collect();
    if !missing.is_empty() {
        if !ops.apt_options.is_empty() {
            let revisions = missing
                .iter()
                .map(|key| (key.clone(), before.packages[key].version.clone()))
                .collect();
            verify_distribution_sources(ops, &revisions, deadline).await?;
        }
        let pinned: Vec<_> = missing
            .iter()
            .map(|key| format!("{key}={}", before.packages[key].version))
            .collect();
        let archive_option = format!("Dir::Cache::archives={directory}");
        let mut args = vec!["--reinstall", "--allow-downgrades"];
        if ops.apt_options.is_empty() {
            args.splice(0..0, ["-o", &archive_option]);
        }
        args.extend(install_args(&pinned));
        let reinstall = simulate(ops, &args, deadline).await?;
        if !exact_install_plan(&reinstall, before, &missing) {
            return Err(conflict(
                "The previous PHP packages cannot be cached safely for rollback.",
            ));
        }
        args.insert(0, "--download-only");
        apt_output(
            ops,
            APT_GET,
            &args,
            deadline,
            "Cache the previous PHP packages for rollback",
        )
        .await?;
    }

    if archives
        .values()
        .any(|archive| !cached_archive(ops.fs, archive))
    {
        return Err(conflict(
            "A previous PHP package could not be cached for rollback.",
        ));
    }
    ops.fs
        .trusted_directory(Path::new(directory))
        .and_then(|directory| directory.sync_all())
        .map_err(fs_error)?;
    Ok(archives)
}

fn archive_directory(host: &PhpHost<'_>) -> &'static str {
    if host.apt_options.is_empty() {
        ARCHIVES
    } else {
        RUNTIME_ARCHIVES
    }
}

fn archive_path(directory: &str, key: &str, version: &str) -> Option<PathBuf> {
    let (name, arch) = key.split_once(':')?;
    let version = version.replace(':', "%3a");
    Some(Path::new(directory).join(format!("{name}_{version}_{arch}.deb")))
}

fn cached_archive(fs: &FsRoot, archive: &Path) -> bool {
    fs.open_trusted_file(archive, 0o022)
        .and_then(|file| {
            file.sync_all()?;
            Ok(file.metadata()?.len() > 0)
        })
        .unwrap_or(false)
}

async fn restore_archives(
    ops: &PhpHost<'_>,
    before: &PackageState,
    archives: &BTreeMap<String, PathBuf>,
    install: &[String],
    remove: &[&str],
    deadline: Instant,
) -> Result<(), ResponseError> {
    let mut requests = Vec::new();
    let directory = ops
        .fs
        .ensure_public_directory(Path::new(archive_directory(ops)))
        .map_err(fs_error)?;
    for key in install {
        let archive = archives
            .get(key)
            .filter(|path| cached_archive(ops.fs, path))
            .ok_or_else(interrupted)?;
        requests.push(
            directory
                .join(archive.file_name().ok_or_else(interrupted)?)
                .into_os_string()
                .into_string()
                .map_err(|_| interrupted())?,
        );
    }
    requests.extend(remove.iter().map(|key| format!("{key}-")));
    // Resolve entirely from the authenticated local copies and dpkg's state.
    let mut args = vec![
        "-o",
        "Dir::Etc::sourcelist=/dev/null",
        "-o",
        "Dir::Etc::sourceparts=-",
        "--no-download",
        "--fix-broken",
        "--allow-downgrades",
        "--yes",
        "--no-auto-remove",
        "--no-install-recommends",
        "install",
        "--",
    ];
    args.extend(requests.iter().map(String::as_str));
    let plan = simulate(ops, &args, deadline).await?;
    if !plan_actions(&plan).all(|(action, name, details)| match action {
        "Inst" | "Conf" => expected_install(name, details, before, install),
        "Remv" => remove.iter().any(|key| name_matches(name, key)),
        _ => false,
    }) {
        return Err(interrupted());
    }
    package_run(ops, &args, deadline, "Restore the previous PHP packages").await
}

fn exact_install_plan(plan: &str, before: &PackageState, keys: &[String]) -> bool {
    plan_actions(plan).all(|(action, name, details)| {
        matches!(action, "Inst" | "Conf") && expected_install(name, details, before, keys)
    })
}

fn expected_install(name: &str, details: &str, before: &PackageState, keys: &[String]) -> bool {
    install_key(name, details).is_some_and(|key| {
        keys.contains(&key)
            && install_version(details) == Some(before.packages[&key].version.as_str())
    })
}

fn remove_args<'a>(action: &'a str, keys: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    ["--yes", "--no-auto-remove", action, "--"]
        .into_iter()
        .chain(keys)
        .collect()
}

async fn remove_packages(
    ops: &PhpHost<'_>,
    action: &str,
    keys: &[&str],
    deadline: Instant,
) -> Result<(), ResponseError> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut args = remove_args(action, keys.iter().copied());
    args.insert(0, "--fix-broken");
    let plan = simulate(ops, &args, deadline).await?;
    if !only_removes(&plan, action, keys) {
        return Err(interrupted());
    }
    package_run(ops, &args, deadline, "Roll back the PHP installation").await
}

async fn simulate(
    ops: &PhpHost<'_>,
    args: &[&str],
    deadline: Instant,
) -> Result<String, ResponseError> {
    simulate_with_version(ops, args, None, deadline).await
}

async fn simulate_with_version(
    ops: &PhpHost<'_>,
    args: &[&str],
    version: Option<&str>,
    deadline: Instant,
) -> Result<String, ResponseError> {
    let args: Vec<_> = std::iter::once("--simulate")
        .chain(args.iter().copied())
        .collect();
    apt_output_with_failure(
        ops,
        APT_GET,
        &args,
        deadline,
        diagnostics::SIMULATE_STEP,
        |output| diagnostics::simulation_error(output, version),
    )
    .await
}

fn plan_actions(plan: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    plan.lines().filter_map(|line| {
        let (action, fields) = line.split_once(' ')?;
        if !matches!(action, "Inst" | "Conf" | "Remv" | "Purg") {
            return None;
        }
        let (name, details) = fields.split_once(' ').unwrap_or((fields, ""));
        Some((action, name, details))
    })
}

fn only_removes(plan: &str, action: &str, keys: &[&str]) -> bool {
    let expected = if action == "purge" { "Purg" } else { "Remv" };
    plan_actions(plan).all(|(action, name, _)| {
        action == expected && keys.iter().any(|key| name_matches(name, key))
    })
}

fn install_version(details: &str) -> Option<&str> {
    let version = details.split_once('(')?.1.split_whitespace().next()?;
    valid_package_version(version).then_some(version)
}

fn install_key(name: &str, details: &str) -> Option<String> {
    let arch = details
        .split_once('(')?
        .1
        .split_once(')')?
        .0
        .rsplit_once('[')?
        .1
        .split_once(']')?
        .0;
    let package = package_name(name);
    (valid_package_name(package) && valid_arch(arch)).then(|| format!("{package}:{arch}"))
}

/// Plan an optional distribution component without replacing any existing package.
pub(super) async fn plan_additions(
    host: &PhpHost<'_>,
    before: &PackageState,
    package: &str,
    deadline: Instant,
) -> Result<InstallPlan, ResponseError> {
    let unavailable = || conflict("The optional component would modify existing packages.");
    let mut requests = vec![package.to_owned()];
    let plan = simulate(host, &install_args(&requests), deadline).await?;
    let mut changes = BTreeMap::new();
    for (action, name, details) in plan_actions(&plan) {
        let key = install_key(name, details).ok_or_else(unavailable)?;
        let version = install_version(details).ok_or_else(unavailable)?;
        match action {
            "Inst" if details.starts_with('(') && !before.packages.contains_key(&key) => {
                if changes.insert(key, version.to_owned()).is_some() {
                    return Err(unavailable());
                }
            }
            "Conf"
                if changes
                    .get(&key)
                    .is_some_and(|expected| expected == version) => {}
            _ => return Err(unavailable()),
        }
    }
    let version = changes
        .iter()
        .find_map(|(key, version)| (package_name(key) == package).then_some(version))
        .ok_or_else(|| {
            conflict(
                "The optional component is unavailable or is already managed outside LUDOM PANEL.",
            )
        })?;
    requests[0] = format!("{package}={version}");
    Ok(InstallPlan {
        requests,
        changes,
        system_libraries: BTreeSet::new(),
        archives: BTreeMap::new(),
    })
}

#[cfg(test)]
mod optional_component_tests {
    use std::os::unix::process::ExitStatusExt;

    use super::*;
    use crate::command::test_support::FakeRunner;

    #[tokio::test]
    async fn optional_component_plan_pins_the_candidate_and_rejects_replacements() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(dir.path()).unwrap();
        let result = |plan: &str| {
            Ok(Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: plan.as_bytes().to_vec(),
                stderr: Vec::new(),
            })
        };
        let runner = FakeRunner::new([
            result(
                "Inst pure-ftpd-common (1.0.50 Debian [all])\nInst pure-ftpd (1.0.50 Debian [amd64])\nConf pure-ftpd-common (1.0.50 Debian [all])\nConf pure-ftpd (1.0.50 Debian [amd64])\n",
            ),
            result(
                "Inst libexisting [1] (2 Debian [amd64])\nInst pure-ftpd (1.0.50 Debian [amd64])\n",
            ),
        ]);
        let host = PhpHost {
            fs: &fs,
            runner: &runner,
            package_unit: None,
            apt_options: &[],
        };
        let mut before = PackageState {
            packages: BTreeMap::new(),
            automatic: BTreeSet::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let plan = plan_additions(&host, &before, "pure-ftpd", deadline)
            .await
            .unwrap();
        assert_eq!(plan.requests, ["pure-ftpd=1.0.50"]);
        assert_eq!(plan.changes.len(), 2);
        before.packages.insert(
            "libexisting:amd64".to_owned(),
            Package {
                version: "1".into(),
                status: "ii ".into(),
            },
        );
        assert!(
            plan_additions(&host, &before, "pure-ftpd", deadline)
                .await
                .is_err()
        );
    }
}
