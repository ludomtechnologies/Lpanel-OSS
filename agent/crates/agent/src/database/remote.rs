use std::{
    collections::BTreeSet,
    io::{self, Read},
    net::IpAddr,
    path::Path,
};

use lpanel_proto::validate::remote_mysql::{self, Source};
use nix::unistd::{Group, getegid, geteuid};
use rcgen::{CertificateParams, DnType, KeyPair};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[cfg(test)]
use super::tests::FakeSession;
use super::*;
use crate::{
    account::config_error,
    command::Command,
    config_txn::{self, ConfigError, ConfigGuard, ConfigTxn},
    firewall,
    fs_root::Owner,
    php_versions::dns_package::listen,
};

const STATE_DIR: &str = "/var/lib/lpanel-agent/remote-mysql";
const STATE: &str = "/var/lib/lpanel-agent/remote-mysql/state.json";
const PENDING: &str = "/var/lib/lpanel-agent/remote-mysql/pending.json";
pub(crate) const CONFIG: &str = "/etc/mysql/mariadb.conf.d/99-lpanel-remote.cnf";
pub(crate) const UNIT: &str = "mariadb.service";
const BOOT_SQL: &str = "/etc/mysql/lpanel-remote-lock.sql";
const LISTEN: &str = "LPANEL_REMOTE_MYSQL_LISTEN";
const CERT: &str = "/etc/mysql/lpanel-remote-cert.pem";
const KEY: &str = "/etc/mysql/lpanel-remote-key.pem";
const MAX_GRANTS: usize = 1024;
const MAX_ACCOUNT_IDENTITIES: usize = 128;
const SERVICE_TIMEOUT: Duration = Duration::from_secs(25);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    name: String,
    db_user: String,
    source: Source,
}

impl Grant {
    fn belongs_to(&self, user: &str) -> bool {
        self.name
            .split_once('_')
            .is_some_and(|(owner, _)| owner == user)
    }

    fn for_database(&self, db: &DbIdentity<'_>) -> bool {
        self.name == db.name && self.db_user == db.db_user
    }

    fn grantee(&self) -> String {
        format!("`{}`@'{}'", self.db_user, self.source.mysql_host())
    }
}

#[derive(Clone, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    enabled: bool,
    #[serde(default)]
    revision: u64,
    bind: Option<IpAddr>,
    grants: BTreeSet<Grant>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    retired: BTreeSet<Grant>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    partitioned: BTreeSet<String>,
}

impl State {
    fn load(fs: &FsRoot) -> Result<Self, ResponseError> {
        let state = read::<Self>(fs, STATE)?.unwrap_or_default();
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<(), ResponseError> {
        if self.grants.len() + self.retired.len() > MAX_GRANTS
            || !self.grants.is_disjoint(&self.retired)
            || self.bind.is_none() && !self.grants.is_empty()
            || !self.enabled && self.bind.is_some()
            || self
                .bind
                .is_some_and(|ip| validate::firewall_host(ip).is_err() || ip.is_loopback())
        {
            return Err(invalid_inventory());
        }
        for grant in self.grants.union(&self.retired) {
            let (account, _) = grant.name.split_once('_').ok_or_else(invalid_inventory)?;
            validate::account_name(account)?;
            validate::db_identifier(account, &grant.name)?;
            validate::db_identifier(account, &grant.db_user)?;
        }
        if self
            .partitioned
            .iter()
            .any(|login| self.source_count(login) == 0)
        {
            return Err(invalid_inventory());
        }
        Ok(())
    }

    fn sources(&self) -> BTreeSet<Source> {
        self.grants
            .iter()
            .filter(|grant| self.partitioned.contains(&grant.db_user))
            .map(|grant| grant.source)
            .collect()
    }

    fn has_unpartitioned_logins(&self) -> bool {
        self.grants
            .iter()
            .any(|grant| !self.partitioned.contains(&grant.db_user))
    }

    fn source_count(&self, login: &str) -> u32 {
        self.grants
            .iter()
            .filter(|grant| grant.db_user == login)
            .count() as u32
    }

    fn database_sources(&self, db: &DbIdentity<'_>) -> BTreeSet<Source> {
        self.grants
            .iter()
            .filter(|grant| grant.for_database(db))
            .map(|grant| grant.source)
            .collect()
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    previous: State,
    next: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<Parent>,
    #[serde(default)]
    committed: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    local_limits: BTreeMap<String, LocalLimit>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalLimit {
    previous: u32,
    next: u32,
}

impl Pending {
    fn validate(&self) -> Result<(), ResponseError> {
        self.previous.validate()?;
        self.next.validate()?;
        if self.local_limits.keys().any(|login| {
            self.previous.source_count(login) == 0 && self.next.source_count(login) == 0
        }) {
            return Err(invalid_inventory());
        }
        Ok(())
    }

    fn boot_grants(&self) -> BTreeSet<Grant> {
        self.previous
            .grants
            .iter()
            .chain(&self.previous.retired)
            .chain(&self.next.grants)
            .chain(&self.next.retired)
            .cloned()
            .collect()
    }

    fn transitional_sources(&self) -> BTreeSet<Source> {
        self.previous
            .sources()
            .union(&self.next.sources())
            .copied()
            .collect()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Parent {
    Account {
        user: String,
        deletion: bool,
    },
    Delete {
        name: String,
        db_user: String,
    },
    Password {
        name: String,
        db_user: String,
        fingerprint: String,
        #[serde(default)]
        limit: Option<u16>,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum Removal<'a> {
    Suspension,
    AccountDelete,
    Delete(&'a DbIdentity<'a>),
    Password(&'a DbIdentity<'a>, Option<u16>),
}

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Status,
    Enable,
    Get,
    Set,
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut params = params.clone();
    let deadline = if matches!(action, Action::Enable | Action::Set) {
        dispatch_deadline(&mut params, deadline)?
    } else {
        deadline
    };
    if matches!(action, Action::Status) {
        remote_mysql::status_params(&params)?;
        let _registry = lock_registry(ops, deadline).await?;
        require_settled(&ops.fs)?;
        if ops.mysql_provider != Provider::MariaDb {
            return Ok(json!({"supported": false, "enabled": false, "accounts": {}}));
        }
        let state = State::load(&ops.fs)?;
        let mut accounts = BTreeMap::<&str, usize>::new();
        for grant in &state.grants {
            let (account, _) = grant.name.split_once('_').ok_or_else(invalid_inventory)?;
            *accounts.entry(account).or_default() += 1;
        }
        return Ok(json!({
            "supported": bind_ip(&ops.fs).is_ok(),
            "enabled": state.enabled && state.bind.is_some(),
            "accounts": accounts,
        }));
    }
    let ops = ops.clone();
    let worker = tokio::spawn(async move {
        if matches!(action, Action::Enable) {
            let enabled = remote_mysql::enabled_param(&params)?;
            require_mariadb(&ops)?;
            let _registry = lock_registry(&ops, deadline).await?;
            recover_with_service_lock(&ops, deadline, true).await?;
            let _service = timeout_at(deadline, ops.database_service.write())
                .await
                .map_err(|_| timed_out())?;
            let old = State::load(&ops.fs)?;
            let new = if enabled {
                State {
                    enabled,
                    bind: Some(match old.bind {
                        Some(bind) => bind,
                        None => bind_ip(&ops.fs)?,
                    }),
                    ..old.clone()
                }
            } else {
                State {
                    enabled: false,
                    bind: None,
                    grants: BTreeSet::new(),
                    ..old.clone()
                }
            };
            change(&ops, old, new, deadline).await?;
            return Ok(json!({"supported": true, "enabled": enabled}));
        }
        let passwd = ops.fs.system_path("/etc/passwd");
        let user = validate::account_user_param(&params, &passwd)?;
        if matches!(action, Action::Get) {
            let db = remote_mysql::database_params(&params, &passwd)?;
            let _registry = lock_registry(&ops, deadline).await?;
            require_settled(&ops.fs)?;
            return if ops.mysql_provider == Provider::MariaDb {
                view(&ops.fs, &db)
            } else {
                Ok(
                    json!({"enabled": false, "sources": [], "host": null, "certificate": null, "used": 0, "revision": 0}),
                )
            };
        }
        let remote_mysql::SourceChange {
            database: db,
            source,
            add,
            expected_revision,
            max_sources,
        } = remote_mysql::change_params(&params, &passwd)?;
        require_mariadb(&ops)?;
        let _account = ops.lock_account_database(user, deadline).await?;
        let _registry = lock_registry(&ops, deadline).await?;
        recover_with_service_lock(&ops, deadline, false).await?;
        let _service = read_service(&ops, deadline).await?;
        let old = State::load(&ops.fs)?;
        let new = edit_source(&old, &db, source, add, expected_revision)?;
        let adding = new.grants.difference(&old.grants).next().is_some();
        if adding {
            if !old.enabled || old.bind.is_none() {
                return Err(conflict(
                    "An administrator must enable the remote MySQL listener.",
                ));
            }
            if new
                .grants
                .iter()
                .filter(|grant| grant.belongs_to(user))
                .count()
                > max_sources
            {
                return Err(conflict(
                    "This plan does not allow that many remote MySQL sources.",
                ));
            }
            if new
                .grants
                .union(&old.grants)
                .filter(|grant| grant.belongs_to(user))
                .count()
                + new
                    .retired
                    .iter()
                    .filter(|grant| grant.belongs_to(user))
                    .count()
                > MAX_ACCOUNT_IDENTITIES
            {
                return Err(conflict(
                    "This account has reached its remote MySQL login limit, including logins retained by stored database objects.",
                ));
            }
            if account::ready_account(&ops.fs, user)?.1 {
                return Err(conflict("Hosting account is suspended."));
            }
            with_sql(&ops, deadline, async |session| {
                ensure_database(&ops.fs, session, user, &db).await?;
                for grant in new.grants.difference(&old.grants) {
                    if !old.retired.contains(grant) && session.predicate(&format!(
                        "SELECT EXISTS(SELECT 1 FROM mysql.global_priv WHERE BINARY User = '{}' AND Host = '{}')",
                        grant.db_user, grant.source.mysql_host(),
                    )).await.map_err(|err| sql_error("inspect remote database login", &err))? {
                        return Err(conflict("A database login already exists for this source."));
                    }
                }
                Ok(())
            }).await?;
        }
        if new.grants.len() + new.retired.len() > MAX_GRANTS {
            return Err(conflict(
                "The server has reached its remote MySQL grant limit.",
            ));
        }
        let _guard = ConfigGuard::acquire_settled(&ops.fs, deadline)
            .await
            .map_err(config_error)?;
        change(&ops, old, new, deadline).await?;
        view(&ops.fs, &db)
    });
    timeout_at(deadline, worker)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| conflict("Remote MySQL operation interrupted."))?
}

fn edit_source(
    old: &State,
    db: &DbIdentity<'_>,
    source: Source,
    add: bool,
    expected_revision: u64,
) -> Result<State, ResponseError> {
    if old.revision != expected_revision {
        return Err(conflict(
            "Remote MySQL sources changed. Review the current sources and try again.",
        ));
    }
    let mut new = old.clone();
    let grant = Grant {
        name: db.name.to_owned(),
        db_user: db.db_user.to_owned(),
        source,
    };
    if add {
        check_overlap(&grant, old.grants.union(&old.retired))?;
        new.retired.remove(&grant);
        new.grants.insert(grant);
    } else {
        new.grants.remove(&grant);
    }
    Ok(new)
}

fn check_overlap<'a>(
    candidate: &Grant,
    other_grants: impl Iterator<Item = &'a Grant>,
) -> Result<(), ResponseError> {
    // MariaDB selects one matching host account. A retained locked definer
    // must never shadow a newly authorized source for the same login.
    if other_grants
        .filter(|other| other.db_user == candidate.db_user && *other != candidate)
        .any(|other| {
            other.source.contains(candidate.source.address())
                || candidate.source.contains(other.source.address())
        })
    {
        return Err(conflict(
            "This source overlaps another remote MySQL login for the database, including logins retained by stored database objects.",
        ));
    }
    Ok(())
}

fn require_mariadb(ops: &Operations) -> Result<(), ResponseError> {
    if ops.mysql_provider == Provider::MariaDb {
        Ok(())
    } else {
        Err(conflict("Remote MySQL access requires MariaDB."))
    }
}

fn require_settled(fs: &FsRoot) -> Result<(), ResponseError> {
    if has_pending(fs)? {
        Err(conflict("Remote MySQL recovery is pending. Retry shortly."))
    } else {
        Ok(())
    }
}

fn has_pending(fs: &FsRoot) -> Result<bool, ResponseError> {
    match fs.path_exists(Path::new(PENDING)) {
        Ok(exists) => Ok(exists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(storage(error)),
    }
}

async fn ensure_database(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
    db: &DbIdentity<'_>,
) -> Result<(), ResponseError> {
    if journal::Pending::load(fs, user)?.is_some()
        || journal::Pending::load_app(fs, user)?.is_some()
        || crate::appinstall::database_update_pending(fs, user, db)?
    {
        return Err(conflict("Database recovery is pending."));
    }
    if !schema_exists(session, db).await? || !login_exists(session, db).await? {
        return Err(ResponseError::new(
            ErrorCode::NotFound,
            "Managed database not found.",
        ));
    }
    if !is_paired(fs, session, db).await? {
        return Err(conflict(
            "The database and login are not an exclusive pair.",
        ));
    }
    Ok(())
}

fn view(fs: &FsRoot, db: &DbIdentity<'_>) -> Result<Value, ResponseError> {
    let state = State::load(fs)?;
    let (account, _) = db.name.split_once('_').ok_or_else(invalid_inventory)?;
    let used = state
        .grants
        .iter()
        .filter(|grant| grant.belongs_to(account))
        .count();
    let sources = state.database_sources(db);
    let certificate = if sources.is_empty() {
        None
    } else {
        let file = fs
            .open_trusted_file(Path::new(CERT), 0o022)
            .map_err(storage)?;
        let mut pem = String::new();
        io::Read::take(file, 8192)
            .read_to_string(&mut pem)
            .map_err(storage)?;
        Some(pem)
    };
    let host = certificate.as_ref().and(state.bind).map(advertised_ip);
    Ok(
        json!({"enabled": state.enabled && state.bind.is_some(), "sources": sources, "host": host, "certificate": certificate, "used": used, "revision": state.revision}),
    )
}

pub(crate) fn firewall_sources(fs: &FsRoot) -> io::Result<BTreeSet<Source>> {
    // The optional host policy can only narrow the dedicated ingress gate.
    // Keep unrelated databases available while an operation is staged.
    State::load(fs)
        .map(|state| state.sources())
        .map_err(|error| io::Error::other(error.message))
}

pub(crate) fn ingress(fs: &FsRoot) -> io::Result<(Option<IpAddr>, BTreeSet<Source>)> {
    let state = State::load(fs).map_err(|error| io::Error::other(error.message))?;
    Ok((state.bind, state.sources()))
}

fn public_ip() -> Option<IpAddr> {
    std::env::var("LPANEL_PUBLIC_IP")
        .ok()?
        .parse()
        .ok()
        .filter(|ip| listen::usable(*ip))
}

fn advertised_ip(bind: IpAddr) -> IpAddr {
    public_ip().unwrap_or(bind)
}

fn bind_ip(fs: &FsRoot) -> Result<IpAddr, ResponseError> {
    let explicit = std::env::var(LISTEN).ok();
    resolve_bind(
        fs,
        public_ip(),
        explicit.as_deref(),
        &listen::interfaces().map_err(storage)?,
    )
}

fn resolve_bind(
    fs: &FsRoot,
    public: Option<IpAddr>,
    explicit: Option<&str>,
    interfaces: &listen::InterfaceAddresses,
) -> Result<IpAddr, ResponseError> {
    if let Some(public) = public {
        return listen::select(fs, public, explicit, LISTEN, interfaces);
    }
    let ipv4 = std::net::Ipv4Addr::UNSPECIFIED.into();
    let ipv6 = std::net::Ipv6Addr::UNSPECIFIED.into();
    let local = listen::select(fs, ipv4, explicit, LISTEN, interfaces);
    if explicit.is_some() {
        local
    } else {
        local.or_else(|_| listen::select(fs, ipv6, None, LISTEN, interfaces))
    }
}

async fn lock_registry(
    ops: &Operations,
    deadline: Instant,
) -> Result<tokio::sync::MutexGuard<'_, ()>, ResponseError> {
    timeout_at(deadline, ops.remote_mysql.lock())
        .await
        .map_err(|_| timed_out())
}

async fn read_service(
    ops: &Operations,
    deadline: Instant,
) -> Result<tokio::sync::RwLockReadGuard<'_, ()>, ResponseError> {
    timeout_at(deadline, ops.database_service.read())
        .await
        .map_err(|_| timed_out())
}

// The account database lock is already held by the caller.
pub(crate) async fn remove_account_grants(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let matches = |grant: &Grant| grant.belongs_to(user);
    if ops.mysql_provider != Provider::MariaDb {
        return Ok(());
    }
    let old = State::load(&ops.fs)?;
    let pending = read::<Pending>(&ops.fs, PENDING)?;
    if !old.grants.iter().any(matches)
        && !pending
            .as_ref()
            .is_some_and(|p| p.previous.grants.union(&p.next.grants).any(matches))
    {
        return Ok(());
    }
    let _registry = lock_registry(ops, deadline).await?;
    recover_with_service_lock(ops, deadline, false).await?;
    let _service = read_service(ops, deadline).await?;
    let old = State::load(&ops.fs)?;
    let mut new = old.clone();
    new.grants.retain(|grant| !matches(grant));
    change(ops, old, new, deadline).await
}

pub(crate) struct ParentRemoval(Pending);

impl ParentRemoval {
    pub(crate) fn attach(self, ops: Operations, txn: &mut ConfigTxn, deadline: Instant) {
        txn.revoke_remote_mysql(async move {
            stage(&ops, &self.0, deadline)
                .await
                .map_err(|error| ConfigError::RemoteMysql(error.message))
        });
    }
}

// The caller holds the account database lock. Keep the removal staged until
// the parent operation reaches its own commit point.
pub(crate) async fn with_removal<T>(
    ops: &Operations,
    user: &str,
    removal: Removal<'_>,
    deadline: Instant,
    operation: impl AsyncFnOnce(Option<ParentRemoval>) -> Result<T, ResponseError>,
) -> Result<T, ResponseError> {
    if ops.mysql_provider != Provider::MariaDb {
        return operation(None).await;
    }
    let matches = |grant: &Grant| match removal {
        Removal::Suspension | Removal::AccountDelete => grant.belongs_to(user),
        Removal::Delete(db) | Removal::Password(db, _) => grant.for_database(db),
    };
    let previous = State::load(&ops.fs)?;
    if !previous.grants.iter().any(matches)
        && !read::<Pending>(&ops.fs, PENDING)?.is_some_and(|pending| {
            pending
                .previous
                .grants
                .union(&pending.next.grants)
                .any(matches)
        })
    {
        return operation(None).await;
    }
    let registry = lock_registry(ops, deadline).await?;
    recover_with_service_lock(ops, deadline, false).await?;
    let previous = State::load(&ops.fs)?;
    if !previous.grants.iter().any(matches) {
        drop(registry);
        return operation(None).await;
    }
    let _service = read_service(ops, deadline).await?;
    let parent = match removal {
        Removal::Suspension | Removal::AccountDelete => Parent::Account {
            user: user.to_owned(),
            deletion: matches!(removal, Removal::AccountDelete),
        },
        Removal::Delete(db) => Parent::Delete {
            name: db.name.to_owned(),
            db_user: db.db_user.to_owned(),
        },
        Removal::Password(db, limit) => Parent::Password {
            name: db.name.to_owned(),
            db_user: db.db_user.to_owned(),
            fingerprint: login_fingerprint(ops, db, deadline).await?,
            limit,
        },
    };
    let mut next = previous.clone();
    next.grants.retain(|grant| !matches(grant));
    let mut pending = Pending {
        previous,
        next,
        parent: Some(parent),
        ..Pending::default()
    };
    begin(ops, &mut pending, deadline).await?;
    let result = operation(Some(ParentRemoval(pending.clone()))).await;
    let recovery_deadline = Instant::now() + SERVICE_TIMEOUT;
    if result.is_ok() {
        if let Err(error) = commit_parent(ops, &mut pending, recovery_deadline).await
            && let Err(recovery) = recover_locked(ops, Instant::now() + SERVICE_TIMEOUT).await
        {
            tracing::warn!(reason = %error.message, "remote grant removal publication failed");
            let error = report_pending(ops, recovery).await;
            if !matches!(removal, Removal::AccountDelete) {
                return Err(error);
            }
        }
    } else if let Err(error) = recover_locked(ops, recovery_deadline).await {
        return Err(report_pending(ops, error).await);
    }
    result
}

pub(super) async fn stage_parent_sql(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    removal: Option<&ParentRemoval>,
) -> Result<(), ResponseError> {
    if let Some(ParentRemoval(pending)) = removal {
        let lock = journal::phpmyadmin_lock(fs, "remote-mysql")?;
        lock_named_operation(session, "remote", &lock).await?;
        for grant in pending.previous.grants.difference(&pending.next.grants) {
            lock_and_drain(session, grant).await?;
        }
    }
    Ok(())
}

pub(crate) async fn settle_suspension(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if ops.mysql_provider == Provider::MariaDb && has_pending(&ops.fs)? {
        let _registry = lock_registry(ops, deadline).await?;
        if let Some(pending) = read::<Pending>(&ops.fs, PENDING)?
            && matches!(pending.parent, Some(Parent::Account { user: owner, .. }) if owner == user)
        {
            recover_with_service_lock(ops, deadline, false).await?;
        }
    }
    Ok(())
}

pub(crate) async fn recover(ops: &Operations) {
    if let Err(error) = retry_pending(ops).await {
        ops.recovery
            .record_issue("Remote MySQL", error.message)
            .await;
    }
}

async fn retry_pending(ops: &Operations) -> Result<(), ResponseError> {
    let deadline = Instant::now() + SERVICE_TIMEOUT;
    let _registry = lock_registry(ops, deadline).await?;
    let state = State::load(&ops.fs)?;
    if !has_pending(&ops.fs)? && state.retired.is_empty() && state.bind.is_none() {
        return Ok(());
    }
    require_mariadb(ops)?;
    recover_with_service_lock(ops, deadline, true).await?;
    let _service = read_service(ops, deadline).await?;
    let state = State::load(&ops.fs)?;
    if state.has_unpartitioned_logins() {
        lock_grants(
            ops,
            state
                .grants
                .iter()
                .filter(|grant| !state.partitioned.contains(&grant.db_user)),
            deadline,
        )
        .await?;
        let mut next = state.clone();
        next.partitioned = next
            .grants
            .iter()
            .map(|grant| grant.db_user.clone())
            .collect();
        change(ops, state, next, deadline).await?;
    }
    let state = State::load(&ops.fs)?;
    if let Some(bind) = state.bind {
        let _firewall = firewall::writer_lock(&ops.fs, deadline)
            .await
            .map_err(storage)?;
        let sources = state.sources();
        if firewall::verify_mysql_ingress(ops.runner.as_ref(), Some(bind), &sources)
            .await
            .is_err()
        {
            // Stop existing remote sessions before repairing a missing gate.
            lock_grants(ops, state.grants.union(&state.retired), deadline).await?;
            firewall::set_mysql_ports(&ops.fs, ops.runner.as_ref(), Some(bind), &sources).await?;
        }
        restore_access(ops, &state, deadline).await?;
    }
    sweep_definers(ops, deadline).await?;
    ops.recovery.clear_issue("Remote MySQL").await;
    Ok(())
}

async fn recover_with_service_lock(
    ops: &Operations,
    deadline: Instant,
    allow_listener_change: bool,
) -> Result<(), ResponseError> {
    let Some(pending) = read::<Pending>(&ops.fs, PENDING)? else {
        return Ok(());
    };
    if pending.previous.bind != pending.next.bind {
        if !allow_listener_change {
            return Err(conflict(
                "Remote MySQL listener recovery is pending. Retry shortly.",
            ));
        }
        let _service = timeout_at(deadline, ops.database_service.write())
            .await
            .map_err(|_| timed_out())?;
        recover_locked(ops, deadline).await
    } else {
        let _service = read_service(ops, deadline).await?;
        recover_locked(ops, deadline).await
    }
}

async fn recover_locked(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    let Some(mut pending) = read::<Pending>(&ops.fs, PENDING)? else {
        return Ok(());
    };
    pending.validate()?;
    // A rename can be visible after a failed directory sync.
    ops.fs
        .durable_private_directory(Path::new(STATE_DIR))
        .and_then(|directory| directory.sync_all())
        .map_err(storage)?;
    let state = State::load(&ops.fs)?;
    if state != pending.previous && (!pending.committed || state != pending.next) {
        return Err(invalid_inventory());
    }
    if !pending.committed && parent_committed(ops, &pending, deadline).await? {
        mark_committed(&ops.fs, &mut pending)?;
    }
    let result = if pending.committed {
        finish(ops, &pending, deadline).await
    } else {
        rollback(ops, &pending, deadline).await
    };
    result?;
    clear_pending(ops).await
}

async fn parent_committed(
    ops: &Operations,
    pending: &Pending,
    deadline: Instant,
) -> Result<bool, ResponseError> {
    match &pending.parent {
        None if pending.previous.bind != pending.next.bind => {
            // The listener file is covered by the config journal. Settle it
            // before deciding whether the admin restart committed.
            let _guard =
                ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            Ok(listener_config(&ops.fs).map_err(storage)?.as_deref()
                == Some(&render_listener(pending.next.bind)))
        }
        None => Ok(false),
        Some(Parent::Account { user, deletion }) => {
            validate::account_name(user)?;
            let _guard =
                ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
                    .await
                    .map_err(config_error)?;
            if *deletion {
                account::remote_deletion_committed(&ops.fs, user)
            } else {
                Ok(!account::remote_login_allowed(&ops.fs, user)?)
            }
        }
        Some(Parent::Delete { name, db_user }) => {
            let user = parent_user(name, db_user)?;
            if journal::Pending::load(&ops.fs, user)?.is_some_and(|deletion| {
                deletion.phase == Phase::DeleteCommitted
                    && deletion.identity().name == name
                    && deletion.identity().db_user == db_user
            }) {
                journal::Pending::sync_directory(&ops.fs)?;
                return Ok(true);
            }
            let db = DbIdentity { name, db_user };
            timeout_at(deadline, async {
                #[cfg(test)]
                if let Some(session) = &ops.database_session {
                    return database_removed(&mut *session.lock().await, &db).await;
                }
                database_removed(&mut connect(&ops.fs).await?, &db).await
            })
            .await
            .map_err(|_| timed_out())?
        }
        Some(Parent::Password {
            name,
            db_user,
            fingerprint,
            ..
        }) => {
            parent_user(name, db_user)?;
            let db = DbIdentity { name, db_user };
            Ok(login_fingerprint(ops, &db, deadline).await? != *fingerprint)
        }
    }
}

fn parent_user<'a>(name: &'a str, login: &str) -> Result<&'a str, ResponseError> {
    let (user, _) = name.split_once('_').ok_or_else(invalid_inventory)?;
    validate::account_name(user)?;
    validate::db_identifier(user, name)?;
    validate::db_identifier(user, login)?;
    Ok(user)
}

async fn database_removed(
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<bool, ResponseError> {
    Ok(!schema_exists(session, db).await? && !login_exists(session, db).await?)
}

pub(super) async fn fence_password(
    fs: &FsRoot,
    session: &mut impl SqlSession,
) -> Result<(), ResponseError> {
    let lock = journal::phpmyadmin_lock(fs, "remote-mysql-password")?;
    lock_named_operation(session, "remote-password", &lock).await
}

async fn login_fingerprint(
    ops: &Operations,
    db: &DbIdentity<'_>,
    deadline: Instant,
) -> Result<String, ResponseError> {
    timeout_at(deadline, async {
        #[cfg(test)]
        if let Some(session) = &ops.database_session {
            return read_fingerprint(&ops.fs, &mut *session.lock().await, db).await;
        }
        read_fingerprint(&ops.fs, &mut connect(&ops.fs).await?, db).await
    })
    .await
    .map_err(|_| timed_out())?
}

async fn read_fingerprint(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    db: &DbIdentity<'_>,
) -> Result<String, ResponseError> {
    fence_password(fs, session).await?;
    let rows = session.names(&format!(
        "SELECT SHA2(authentication_string, 256), plugin FROM mysql.user WHERE BINARY User = '{}' AND Host = 'localhost'",
        db.db_user,
    )).await.map_err(|error| sql_error("verify database password change", &error))?;
    rows.into_iter()
        .next()
        .map(|(hash, plugin)| format!("{plugin}:{hash}"))
        .ok_or_else(invalid_inventory)
}

async fn begin(
    ops: &Operations,
    pending: &mut Pending,
    deadline: Instant,
) -> Result<(), ResponseError> {
    pending.next.revision = pending
        .previous
        .revision
        .checked_add(1)
        .ok_or_else(invalid_inventory)?;
    pending.next.retired.extend(
        pending
            .previous
            .grants
            .difference(&pending.next.grants)
            .cloned(),
    );
    let logins: BTreeSet<_> = pending
        .next
        .grants
        .iter()
        .map(|grant| &grant.db_user)
        .collect();
    pending
        .next
        .partitioned
        .retain(|login| logins.contains(login));
    pending.next.partitioned.extend(
        pending
            .next
            .grants
            .difference(&pending.previous.grants)
            .map(|grant| grant.db_user.clone()),
    );
    pending.next.validate()?;
    if pending.previous.grants != pending.next.grants
        || pending.previous.partitioned != pending.next.partitioned
        || pending.previous.bind != pending.next.bind && pending.next.bind.is_some()
    {
        with_sql(ops, deadline, async |session| {
            if pending.previous.bind != pending.next.bind && pending.next.bind.is_some() {
                verify_login_inventory(session, &pending.next).await?;
            }
            plan_partitions(session, pending).await?;
            for grant in pending.next.grants.difference(&pending.previous.grants) {
                local_authentication(session, grant).await?;
                if pending.previous.retired.contains(grant) {
                    verify_staged_login(session, grant).await?;
                }
            }
            Ok(())
        })
        .await?;
    }
    check_deadline(deadline)?;
    ops.fs
        .durable_private_directory(Path::new(STATE_DIR))
        .map_err(storage)?;
    write(&ops.fs, PENDING, pending)
}

#[cfg(not(test))]
type RemoteSession = Conn;

#[cfg(test)]
enum RemoteSession {
    MariaDb(Conn),
    Fake(tokio::sync::OwnedMutexGuard<FakeSession>),
}

#[cfg(test)]
impl SqlSession for RemoteSession {
    fn provider(&self) -> Provider {
        Provider::MariaDb
    }

    async fn execute(&mut self, sql: &str) -> Result<(), Error> {
        match self {
            Self::MariaDb(session) => session.execute(sql).await,
            Self::Fake(session) => session.execute(sql).await,
        }
    }

    async fn predicate(&mut self, sql: &str) -> Result<bool, Error> {
        match self {
            Self::MariaDb(session) => session.predicate(sql).await,
            Self::Fake(session) => session.predicate(sql).await,
        }
    }

    async fn names(&mut self, sql: &str) -> Result<Vec<(String, String)>, Error> {
        match self {
            Self::MariaDb(session) => session.names(sql).await,
            Self::Fake(session) => session.names(sql).await,
        }
    }

    async fn bytes(&mut self, sql: &str) -> Result<Option<u64>, Error> {
        match self {
            Self::MariaDb(session) => session.bytes(sql).await,
            Self::Fake(session) => session.bytes(sql).await,
        }
    }

    async fn authenticates(
        &self,
        db: &DbIdentity<'_>,
        password: &str,
        deadline: Instant,
    ) -> Result<bool, ResponseError> {
        match self {
            Self::MariaDb(session) => session.authenticates(db, password, deadline).await,
            Self::Fake(session) => session.authenticates(db, password, deadline).await,
        }
    }
}

async fn with_sql<T>(
    ops: &Operations,
    deadline: Instant,
    operation: impl AsyncFnOnce(&mut RemoteSession) -> Result<T, ResponseError>,
) -> Result<T, ResponseError> {
    timeout_at(deadline, async {
        #[cfg(test)]
        let mut session = if let Some(session) = &ops.database_session {
            RemoteSession::Fake(session.clone().lock_owned().await)
        } else {
            RemoteSession::MariaDb(connect(&ops.fs).await?)
        };
        #[cfg(not(test))]
        let mut session = connect(&ops.fs).await?;
        let lock = journal::phpmyadmin_lock(&ops.fs, "remote-mysql")?;
        lock_named_operation(&mut session, "remote", &lock).await?;
        operation(&mut session).await
    })
    .await
    .map_err(|_| timed_out())?
}

fn boot_sql<'a>(grants: impl IntoIterator<Item = &'a Grant>) -> String {
    let mut sql = String::from(
        "DO 0;
",
    );
    for grant in grants {
        sql.push_str(&format!(
            "ALTER USER IF EXISTS {} ACCOUNT LOCK;
",
            grant.grantee()
        ));
    }
    sql
}

fn write_boot_sql<'a>(
    fs: &FsRoot,
    grants: impl IntoIterator<Item = &'a Grant>,
) -> Result<(), ResponseError> {
    fs.write_atomic(
        Path::new(BOOT_SQL),
        boot_sql(grants).as_bytes(),
        0o640,
        mysql_owner(fs)?,
    )
    .map_err(storage)
}

async fn set_gate(
    ops: &Operations,
    bind: Option<IpAddr>,
    sources: &BTreeSet<Source>,
) -> Result<(), ResponseError> {
    firewall::set_mysql_ports(&ops.fs, ops.runner.as_ref(), bind, sources).await
}

async fn stage(
    ops: &Operations,
    pending: &Pending,
    deadline: Instant,
) -> Result<(), ResponseError> {
    // The boot file covers every principal that could survive a crash, before
    // any SQL account can be created. MariaDB reads it before accepting clients.
    if pending.previous.bind.is_some() {
        write_boot_sql(&ops.fs, &pending.boot_grants())?;
    }
    if pending.previous.bind.is_some() || pending.next.bind.is_some() {
        let _firewall = firewall::writer_lock(&ops.fs, deadline)
            .await
            .map_err(storage)?;
        set_gate(
            ops,
            pending.previous.bind.or(pending.next.bind),
            &pending.transitional_sources(),
        )
        .await?;
    }
    let new_principals = staged_principals(pending);
    if !new_principals.is_empty() || !pending.local_limits.is_empty() || pending.parent.is_some() {
        with_sql(ops, deadline, async |session| {
            for (login, limit) in &pending.local_limits {
                if limit.next < limit.previous || limit.previous == 0 && limit.next != 0 {
                    set_connection_limit(session, login, limit.next).await?;
                    verify_partition_capacity(session, login, limit.next).await?;
                }
            }
            for grant in new_principals {
                // A retired login already has the grant and is locked.
                // Preserve its authentication until the decision is durable.
                if !pending.previous.retired.contains(grant) {
                    stage_login(session, grant).await?;
                }
                verify_staged_login(session, grant).await?;
            }
            if pending.parent.is_some() {
                for grant in pending.previous.grants.difference(&pending.next.grants) {
                    lock_and_drain(session, grant).await?;
                }
            }
            Ok(())
        })
        .await?;
    }
    if pending.previous.bind != pending.next.bind {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        apply_listener(ops, &guard, pending.next.bind, deadline).await?;
    }
    Ok(())
}

fn staged_principals(pending: &Pending) -> Vec<&Grant> {
    pending
        .next
        .grants
        .iter()
        .filter(|grant| {
            !pending.previous.grants.contains(grant)
                || !pending.previous.partitioned.contains(&grant.db_user)
                    && pending.next.partitioned.contains(&grant.db_user)
        })
        .collect()
}

fn mark_committed(fs: &FsRoot, pending: &mut Pending) -> Result<(), ResponseError> {
    pending.committed = true;
    write(fs, PENDING, pending)
}

async fn commit_parent(
    ops: &Operations,
    pending: &mut Pending,
    deadline: Instant,
) -> Result<(), ResponseError> {
    mark_committed(&ops.fs, pending)?;
    finish(ops, pending, deadline).await?;
    clear_pending(ops).await
}

async fn finish(
    ops: &Operations,
    pending: &Pending,
    deadline: Instant,
) -> Result<(), ResponseError> {
    // Registry publication is only allowed on the committed side of the
    // decision. Persist it before unlocking any newly admitted principal.
    write(&ops.fs, STATE, &pending.next)?;
    let _firewall = firewall::writer_lock(&ops.fs, deadline)
        .await
        .map_err(storage)?;
    let added = staged_principals(pending);
    if !added.is_empty() {
        let sources = pending.transitional_sources();
        if let Err(error) = verify_or_set_gate(ops, pending.next.bind, &sources).await {
            if firewall::verify_mysql_ingress(ops.runner.as_ref(), pending.next.bind, &sources)
                .await
                .is_err()
            {
                lock_grants(
                    ops,
                    pending.boot_grants().iter(),
                    Instant::now() + SERVICE_TIMEOUT,
                )
                .await?;
            }
            return Err(error);
        }
    }
    let removed: Vec<_> = pending
        .previous
        .grants
        .difference(&pending.next.grants)
        .collect();
    if !added.is_empty() || !removed.is_empty() {
        with_sql(ops, deadline, async |session| {
            for grant in removed {
                lock_and_drain(session, grant).await?;
            }
            for (login, limit) in &pending.local_limits {
                if limit.next > limit.previous || limit.next == 0 {
                    // Database deletion may have already removed the local login.
                    if local_login_exists(session, login).await? {
                        set_connection_limit(session, login, limit.next).await?;
                    }
                }
            }
            for grant in added {
                if pending.previous.retired.contains(grant) {
                    stage_login(session, grant).await?;
                }
                set_committed_access(&ops.fs, session, &pending.next, grant).await?;
            }
            Ok(())
        })
        .await?;
    }
    let sources = pending.next.sources();
    if let Err(error) = verify_or_set_gate(ops, pending.next.bind, &sources).await {
        // A failed optional policy update can leave a valid mandatory gate.
        let running = ops.runner.as_ref();
        if firewall::verify_mysql_ingress(running, pending.next.bind, &sources)
            .await
            .is_err()
            && firewall::verify_mysql_ingress(
                running,
                pending.previous.bind.or(pending.next.bind),
                &pending.transitional_sources(),
            )
            .await
            .is_err()
        {
            lock_grants(
                ops,
                pending.boot_grants().iter(),
                Instant::now() + SERVICE_TIMEOUT,
            )
            .await?;
        }
        return Err(error);
    }
    write_boot_sql(&ops.fs, pending.next.grants.union(&pending.next.retired))?;
    Ok(())
}

async fn rollback(
    ops: &Operations,
    pending: &Pending,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let _firewall = firewall::writer_lock(&ops.fs, deadline)
        .await
        .map_err(storage)?;
    if (pending.previous.bind.is_some() || pending.next.bind.is_some())
        && let Err(error) =
            verify_or_set_gate(ops, pending.previous.bind, &pending.previous.sources()).await
    {
        // Keep the exact old allowlist as the rollback target. Any
        // prepared additions are still locked under the transitional gate.
        let running = ops.runner.as_ref();
        if firewall::verify_mysql_ingress(
            running,
            pending.previous.bind,
            &pending.previous.sources(),
        )
        .await
        .is_err()
            && firewall::verify_mysql_ingress(
                running,
                pending.previous.bind.or(pending.next.bind),
                &pending.transitional_sources(),
            )
            .await
            .is_err()
        {
            lock_grants(
                ops,
                pending.boot_grants().iter(),
                Instant::now() + SERVICE_TIMEOUT,
            )
            .await?;
        }
        return Err(error);
    }
    let created: Vec<_> = pending
        .next
        .grants
        .difference(&pending.previous.grants)
        .filter(|grant| !pending.previous.retired.contains(grant))
        .collect();
    if !created.is_empty()
        || !pending.local_limits.is_empty()
        || pending.parent.is_some()
        || pending.previous.bind != pending.next.bind && !pending.previous.grants.is_empty()
    {
        with_sql(ops, deadline, async |session| {
            for grant in created {
                drop_remote_login(session, grant).await?;
            }
            for (login, limit) in &pending.local_limits {
                if local_login_exists(session, login).await? {
                    set_connection_limit(session, login, limit.previous).await?;
                }
            }
            // The old gate was verified while holding the firewall writer lock.
            // Unchanged principals retain their existing sessions.
            if pending.parent.is_some() || pending.previous.bind != pending.next.bind {
                for grant in pending.previous.grants.difference(&pending.next.grants) {
                    set_committed_access(&ops.fs, session, &pending.previous, grant).await?;
                }
            }
            Ok(())
        })
        .await?;
    }
    if pending.previous.bind.is_some() {
        write_boot_sql(
            &ops.fs,
            pending.previous.grants.union(&pending.previous.retired),
        )?;
    }
    Ok(())
}

async fn verify_or_set_gate(
    ops: &Operations,
    bind: Option<IpAddr>,
    sources: &BTreeSet<Source>,
) -> Result<(), ResponseError> {
    if firewall::verify_mysql_ingress(ops.runner.as_ref(), bind, sources)
        .await
        .is_ok()
    {
        firewall::set_host_mysql_ports(&ops.fs, ops.runner.as_ref(), sources).await
    } else {
        set_gate(ops, bind, sources).await
    }
}

async fn clear_pending(ops: &Operations) -> Result<(), ResponseError> {
    ops.fs.remove_file(Path::new(PENDING)).map_err(storage)?;
    ops.recovery.clear_issue("Remote MySQL").await;
    Ok(())
}

async fn report_pending(ops: &Operations, error: ResponseError) -> ResponseError {
    ops.recovery
        .record_issue("Remote MySQL", error.message)
        .await;
    conflict("Remote MySQL recovery is pending. Retry shortly.")
}

async fn resolve_error<T>(ops: &Operations, error: ResponseError) -> Result<T, ResponseError> {
    match recover_locked(ops, Instant::now() + SERVICE_TIMEOUT).await {
        Ok(()) => Err(error),
        Err(recovery) => Err(report_pending(ops, recovery).await),
    }
}

async fn change(
    ops: &Operations,
    previous: State,
    next: State,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if previous == next {
        return Ok(());
    }
    let mut pending = Pending {
        previous,
        next,
        ..Pending::default()
    };
    begin(ops, &mut pending, deadline).await?;
    if let Err(error) = stage(ops, &pending, deadline).await {
        return resolve_error(ops, error).await;
    }
    if let Err(error) = commit_parent(ops, &mut pending, deadline).await {
        // A visible marker must be made durable before retrying publication.
        if let Err(recovery) = recover_locked(ops, Instant::now() + SERVICE_TIMEOUT).await {
            tracing::warn!(reason = %error.message, "remote MySQL publication failed");
            return Err(report_pending(ops, recovery).await);
        }
        if State::load(&ops.fs)? != pending.next {
            return Err(error);
        }
    }
    Ok(())
}

async fn plan_partitions(
    session: &mut impl SqlSession,
    pending: &mut Pending,
) -> Result<(), ResponseError> {
    let logins: BTreeSet<_> = pending
        .previous
        .grants
        .union(&pending.next.grants)
        .map(|grant| grant.db_user.as_str())
        .collect();
    for login in logins {
        let previous_count = pending.previous.source_count(login);
        let next_count = pending.next.source_count(login);
        let partitioned = pending.previous.partitioned.contains(login);
        if partitioned && previous_count == next_count
            || !partitioned && !pending.next.partitioned.contains(login)
        {
            continue;
        }
        let rows = session
            .names(&format!(
                "SELECT CAST(max_user_connections AS CHAR), '' FROM mysql.user
             WHERE BINARY User = '{login}' AND Host = 'localhost'"
            ))
            .await
            .map_err(|error| sql_error("inspect local database connection limit", &error))?;
        let Some((previous, _)) = rows.into_iter().next() else {
            if next_count == 0 {
                continue;
            }
            return Err(invalid_inventory());
        };
        let previous: u32 = previous.parse().map_err(|_| invalid_inventory())?;
        let total = if partitioned {
            previous
                .checked_add(previous_count)
                .ok_or_else(invalid_inventory)?
        } else if previous == 0 && next_count > 0 {
            u32::from(validate::DEFAULT_DB_USER_CONNECTIONS)
        } else {
            previous
        };
        let next = match &pending.parent {
            Some(Parent::Password {
                db_user,
                limit: Some(limit),
                ..
            }) if db_user == login => u32::from(*limit),
            _ => local_share(total, next_count)?,
        };
        if pending.parent.is_none() && (previous == 0 && next != 0 || next < previous) {
            verify_partition_capacity(session, login, next).await?;
        }
        pending
            .local_limits
            .insert(login.to_owned(), LocalLimit { previous, next });
    }
    Ok(())
}

fn local_share(total: u32, remote: u32) -> Result<u32, ResponseError> {
    if remote == 0 {
        return Ok(total);
    }
    total.checked_sub(remote).filter(|local| *local > 0).ok_or_else(|| {
        conflict("Remove remote MySQL sources to leave at least one connection for the local database login.")
    })
}

pub(super) async fn verify_partition_capacity(
    session: &mut impl SqlSession,
    login: &str,
    local: u32,
) -> Result<(), ResponseError> {
    // A new lower limit does not disconnect existing sessions. Count all
    // sessions conservatively because the server can resolve peer addresses.
    if !session.predicate(&format!(
        "SELECT COUNT(*) <= {local} FROM information_schema.PROCESSLIST WHERE BINARY USER = '{login}'"
    )).await.map_err(|error| sql_error("verify database connection budget", &error))? {
        return Err(conflict("Database connections are still using the previous budget. Retry after they disconnect."));
    }
    Ok(())
}

async fn lock_grants<'a>(
    ops: &Operations,
    grants: impl Iterator<Item = &'a Grant> + Send,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let grants: Vec<_> = grants.collect();
    if grants.is_empty() {
        return Ok(());
    }
    with_sql(ops, deadline, async |session| {
        // First fence every principal. Draining any one login must not
        // delay locking the remaining accounts if the gate has failed.
        let mut failure = None;
        for grant in &grants {
            if let Err(error) = lock_remote_login(session, grant).await {
                failure = Some(error);
            }
        }
        for grant in grants {
            if let Err(error) = drain_remote_sessions(session, grant).await {
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    })
    .await
}

async fn restore_access(
    ops: &Operations,
    state: &State,
    deadline: Instant,
) -> Result<(), ResponseError> {
    if state.grants.is_empty() {
        return Ok(());
    }
    with_sql(ops, deadline, async |session| {
        let locked: BTreeSet<_> = session.names(
            "SELECT User, Host FROM mysql.global_priv WHERE Host NOT IN ('localhost','127.0.0.1','::1')
             AND JSON_EXTRACT(Priv, '$.account_locked') = 'true'",
        ).await.map_err(|error| sql_error("inspect locked remote logins", &error))?
            .into_iter().collect();
        for grant in &state.grants {
            if locked.contains(&(grant.db_user.clone(), grant.source.mysql_host())) {
                set_committed_access(&ops.fs, session, state, grant).await?;
            }
        }
        Ok(())
    })
    .await
}

async fn set_committed_access(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    state: &State,
    grant: &Grant,
) -> Result<(), ResponseError> {
    let (user, _) = grant.name.split_once('_').ok_or_else(invalid_inventory)?;
    if !state.partitioned.contains(&grant.db_user) || !account::remote_login_allowed(fs, user)? {
        return lock_and_drain(session, grant).await;
    }
    session
        .execute(&format!("ALTER USER {} ACCOUNT UNLOCK", grant.grantee()))
        .await
        .map_err(|error| sql_error("publish remote database login", &error))
}

async fn local_login_exists(
    session: &mut impl SqlSession,
    login: &str,
) -> Result<bool, ResponseError> {
    login_exists(
        session,
        &DbIdentity {
            name: login,
            db_user: login,
        },
    )
    .await
}

async fn remote_locked(
    session: &mut impl SqlSession,
    grant: &Grant,
) -> Result<bool, ResponseError> {
    session.predicate(&format!(
        "SELECT EXISTS(SELECT 1 FROM mysql.global_priv WHERE BINARY User = '{}' AND Host = '{}' AND JSON_EXTRACT(Priv, '$.account_locked') = 'true')",
        grant.db_user, grant.source.mysql_host()
    )).await.map_err(|error| sql_error("verify remote login lock", &error))
}

async fn verify_staged_login(
    session: &mut impl SqlSession,
    grant: &Grant,
) -> Result<(), ResponseError> {
    let identity = DbIdentity {
        name: &grant.name,
        db_user: &grant.db_user,
    };
    if remote_locked(session, grant).await?
        && has_grant(session, &format!(
            "BINARY User = '{}' AND Host = '{}' AND {}",
            grant.db_user, grant.source.mysql_host(), grant_for_schema(&identity),
        )).await?
        && session.predicate(&format!(
            "SELECT EXISTS(SELECT 1 FROM mysql.user WHERE BINARY User = '{}' AND Host = '{}' AND ssl_type = 'ANY' AND max_user_connections = 1 AND plugin = 'mysql_native_password')",
            grant.db_user, grant.source.mysql_host(),
        )).await.map_err(|error| sql_error("verify remote login restrictions", &error))?
    {
        Ok(())
    } else {
        Err(conflict("The staged remote MySQL login could not be verified."))
    }
}

async fn verify_login_inventory(
    session: &mut impl SqlSession,
    state: &State,
) -> Result<(), ResponseError> {
    let existing = nonlocal_logins(session).await?;
    if existing.iter().any(|(user, host)| {
        !state
            .grants
            .union(&state.retired)
            .any(|grant| &grant.db_user == user && grant.source.mysql_host() == *host)
    }) {
        return Err(conflict(
            "Unmanaged nonlocal MariaDB accounts must be reviewed before opening port 3306.",
        ));
    }
    Ok(())
}

async fn nonlocal_logins(
    session: &mut impl SqlSession,
) -> Result<BTreeSet<(String, String)>, ResponseError> {
    let rows = session
        .names("SELECT User, Host FROM mysql.global_priv WHERE Host NOT IN ('localhost','127.0.0.1','::1')")
        .await
        .map_err(|err| sql_error("inspect MariaDB listener accounts", &err))?;
    Ok(rows.into_iter().collect())
}

async fn local_authentication(
    session: &mut impl SqlSession,
    grant: &Grant,
) -> Result<Zeroizing<String>, ResponseError> {
    let Some((hash, _)) = session
        .names(&format!(
            "SELECT authentication_string, CAST(max_user_connections AS CHAR) FROM mysql.user
         WHERE BINARY User = '{}' AND Host = 'localhost' AND plugin = 'mysql_native_password'",
            grant.db_user,
        ))
        .await
        .map_err(|err| sql_error("inspect local database login", &err))?
        .into_iter()
        .next()
    else {
        return Err(conflict(
            "The local database login must use MariaDB password authentication.",
        ));
    };
    let hash = Zeroizing::new(hash);
    if hash.len() != 41
        || !hash.starts_with('*')
        || !hash.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
    {
        return Err(conflict(
            "Set a password for the local database login first.",
        ));
    }
    Ok(hash)
}

async fn stage_login(session: &mut impl SqlSession, grant: &Grant) -> Result<(), ResponseError> {
    let hash = local_authentication(session, grant).await?;
    let user = grant.grantee();
    let auth = Zeroizing::new(format!(
        "{user} IDENTIFIED VIA mysql_native_password USING '{}' REQUIRE SSL WITH MAX_USER_CONNECTIONS 1 ACCOUNT LOCK",
        hash.as_str(),
    ));
    let create = Zeroizing::new(format!("CREATE USER IF NOT EXISTS {}", auth.as_str()));
    session
        .execute(&create)
        .await
        .map_err(|err| sql_error("create remote database login", &err))?;
    let alter = Zeroizing::new(format!("ALTER USER {}", auth.as_str()));
    session
        .execute(&alter)
        .await
        .map_err(|err| sql_error("secure remote database login", &err))?;
    let schema = grant.name.replace('_', "\\_");
    session
        .execute(&format!("GRANT ALL PRIVILEGES ON `{schema}`.* TO {user}"))
        .await
        .map_err(|err| sql_error("grant remote database access", &err))
}

async fn lock_remote_login(
    session: &mut impl SqlSession,
    grant: &Grant,
) -> Result<(), ResponseError> {
    session
        .execute(&format!(
            "ALTER USER IF EXISTS {} ACCOUNT LOCK",
            grant.grantee()
        ))
        .await
        .map_err(|error| sql_error("revoke remote database access", &error))
}

async fn lock_and_drain(session: &mut impl SqlSession, grant: &Grant) -> Result<(), ResponseError> {
    lock_remote_login(session, grant).await?;
    drain_remote_sessions(session, grant).await
}

async fn drain_remote_sessions(
    session: &mut impl SqlSession,
    grant: &Grant,
) -> Result<(), ResponseError> {
    // A locked account can retain existing sessions. Drain before inspecting
    // definers so a session cannot create a new object after the check.
    timeout(DISCONNECT_TIMEOUT, async {
        let query = format!(
            "SELECT CAST(ID AS CHAR), HOST FROM information_schema.PROCESSLIST
             WHERE BINARY USER = '{}'",
            grant.db_user,
        );
        let connections = session
            .names(&query)
            .await
            .map_err(|err| sql_error("inspect remote database connections", &err))?;
        let mut requested = BTreeSet::new();
        for (id, host) in connections {
            if !matches_remote_peer(&host, grant.source) {
                continue;
            }
            let thread: u64 = id.parse().map_err(|_| invalid_inventory())?;
            requested.insert(id);
            if let Err(error) = session.execute(&format!("KILL CONNECTION {thread}")).await
                && server_code(&error) != Some(1094)
            {
                return Err(sql_error("disconnect remote database connection", &error));
            }
        }
        while !requested.is_empty() {
            let connections = session
                .names(&query)
                .await
                .map_err(|err| sql_error("verify remote database disconnects", &err))?;
            let active: BTreeSet<_> = connections.into_iter().map(|(id, _)| id).collect();
            requested.retain(|id| active.contains(id));
            if !requested.is_empty() {
                sleep(Duration::from_millis(50)).await;
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        ResponseError::new(
            ErrorCode::CommandFailed,
            "Remote MySQL sessions did not disconnect.",
        )
    })?
}

async fn has_definer(session: &mut impl SqlSession, grant: &Grant) -> Result<bool, ResponseError> {
    let definer = format!("{}@{}", grant.db_user, grant.source.mysql_host());
    let found = session
        .predicate(&format!(
            "SELECT EXISTS(
               SELECT 1 FROM information_schema.VIEWS
                 WHERE BINARY DEFINER = '{definer}'
               UNION ALL SELECT 1 FROM information_schema.ROUTINES
                 WHERE BINARY DEFINER = '{definer}'
               UNION ALL SELECT 1 FROM information_schema.TRIGGERS
                 WHERE BINARY DEFINER = '{definer}'
               UNION ALL SELECT 1 FROM information_schema.EVENTS
                 WHERE BINARY DEFINER = '{definer}'
             )"
        ))
        .await
        .map_err(|err| sql_error("inspect remote database object definers", &err))?;
    // The server can omit metadata with a warning. Keep the locked
    // identity whenever it cannot establish that the account is unused.
    if found {
        return Ok(true);
    }
    session
        .predicate("SELECT @@warning_count <> 0")
        .await
        .map_err(|err| sql_error("verify remote database object metadata", &err))
}

pub(super) async fn drop_unused_definers(
    fs: &FsRoot,
    session: &mut impl SqlSession,
    user: &str,
    schema: Option<&str>,
) -> Result<(), ResponseError> {
    if session.provider() == Provider::MariaDb {
        let state = State::load(fs)?;
        let staged = read::<Pending>(fs, PENDING)?
            .filter(|pending| {
                matches!(&pending.parent, Some(Parent::Delete { name, .. }) if schema == Some(name.as_str()))
            })
            .map_or_else(BTreeSet::new, |pending| pending.next.retired);
        let grants = state
            .retired
            .union(&staged)
            .filter(|grant| grant.belongs_to(user) && schema.is_none_or(|name| name == grant.name));
        drop_unused(session, grants).await?;
    }
    Ok(())
}

async fn drop_unused<'a>(
    session: &mut impl SqlSession,
    grants: impl Iterator<Item = &'a Grant>,
) -> Result<BTreeSet<Grant>, ResponseError> {
    let mut dropped = BTreeSet::new();
    for grant in grants {
        if !has_definer(session, grant).await? {
            drop_remote_login(session, grant).await?;
            dropped.insert(grant.clone());
        }
    }
    Ok(dropped)
}

async fn sweep_definers(ops: &Operations, deadline: Instant) -> Result<(), ResponseError> {
    let mut state = State::load(&ops.fs)?;
    if state.retired.is_empty() {
        return Ok(());
    }
    let dropped = with_sql(ops, deadline, async |session| {
        let existing = nonlocal_logins(session).await?;
        let (present, mut dropped): (BTreeSet<_>, BTreeSet<_>) =
            state.retired.iter().cloned().partition(|grant| {
                existing.contains(&(grant.db_user.clone(), grant.source.mysql_host()))
            });
        dropped.extend(drop_unused(session, present.iter()).await?);
        Ok(dropped)
    })
    .await?;
    if !dropped.is_empty() {
        state.retired.retain(|grant| !dropped.contains(grant));
        write_boot_sql(&ops.fs, state.grants.union(&state.retired))?;
        write(&ops.fs, STATE, &state)?;
    }
    Ok(())
}

async fn drop_remote_login(
    session: &mut impl SqlSession,
    grant: &Grant,
) -> Result<(), ResponseError> {
    session
        .execute(&format!("DROP USER IF EXISTS {}", grant.grantee()))
        .await
        .map_err(|err| sql_error("remove remote database login", &err))
}

fn matches_remote_peer(host: &str, source: Source) -> bool {
    // The managed listener uses skip-name-resolve. TCP processlist rows
    // include the numeric address and port, including for unbracketed IPv6.
    host.rsplit_once(':')
        .filter(|(_, port)| port.parse::<u16>().is_ok())
        .and_then(|(peer, _)| peer.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| source.contains(ip))
}

fn render_listener(bind: Option<IpAddr>) -> String {
    let loopback = "# Managed by Lpanel\n[mariadbd]\nbind-address=127.0.0.1";
    match bind {
        Some(ip) => format!(
            "{loopback},{ip}\nport=3306\nskip-networking=0\nskip-name-resolve=1\ninit-file={BOOT_SQL}\nssl=ON\nssl-cert={CERT}\nssl-key={KEY}\ntls-version=TLSv1.2,TLSv1.3\n"
        ),
        None => format!("{loopback}\ninit-file={BOOT_SQL}\n"),
    }
}

async fn apply_listener(
    ops: &Operations,
    guard: &ConfigGuard,
    bind: Option<IpAddr>,
    deadline: Instant,
) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let config = render_listener(bind);
    match listener_config(fs).map_err(storage)? {
        Some(installed) if installed == config => return Ok(()),
        None if bind.is_none() => return Ok(()),
        _ => (),
    }
    let mut txn = ConfigTxn::new(fs.clone());
    let mut paths = vec![CONFIG];
    if !fs.path_exists(Path::new(BOOT_SQL)).map_err(storage)? {
        let state = State::load(fs)?;
        txn.stage(
            BOOT_SQL,
            boot_sql(state.grants.union(&state.retired)),
            0o640,
            mysql_owner(fs)?,
        )
        .map_err(storage)?;
        paths.push(BOOT_SQL);
    }
    if let Some(ip) = bind
        && ensure_certificate(fs, &mut txn, advertised_ip(ip))?
    {
        paths.extend([CERT, KEY]);
    }
    // Install the boot SQL and TLS material before publishing their references.
    txn.stage(CONFIG, config, 0o644, owner()).map_err(storage)?;
    // The MariaDB build on Debian 12 uses the option parser in verbose
    // help mode. ConfigTxn also verifies the settings after restarting it.
    txn.test(Command::new("/usr/sbin/mariadbd", SERVICE_TIMEOUT).args([
        "--user=mysql",
        "--verbose",
        "--help",
    ]));
    txn.reload_for(
        Command::new("/usr/bin/systemctl", SERVICE_TIMEOUT).args(["restart", "--", UNIT]),
        paths,
    )
    .map_err(storage)?;
    txn.require_active_services();
    txn.apply_locked(guard, ops.runner.as_ref(), deadline, &ops.recovery)
        .await
        .map_err(config_error)
}

fn listener_config(fs: &FsRoot) -> io::Result<Option<String>> {
    match fs.open_trusted_file(Path::new(CONFIG), 0o022) {
        Ok(file) => {
            let mut config = String::new();
            file.take(4097).read_to_string(&mut config)?;
            if config.len() > 4096 {
                return Err(io::Error::other("Unrecognized remote MySQL configuration"));
            }
            Ok(Some(config))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn listener_bind(config: &str) -> io::Result<Option<IpAddr>> {
    let bind = config
        .lines()
        .find_map(|line| line.strip_prefix("bind-address=127.0.0.1,"))
        .and_then(|ip| ip.parse::<IpAddr>().ok());
    if config != render_listener(bind) {
        return Err(io::Error::other("Unrecognized remote MySQL configuration"));
    }
    Ok(bind)
}

pub(crate) async fn gate_listener(
    fs: &FsRoot,
    runner: &dyn crate::command::CommandRunner,
) -> io::Result<()> {
    let Some(config) = listener_config(fs)? else {
        return Ok(());
    };
    let Some(bind) = listener_bind(&config)? else {
        return Ok(());
    };
    let _firewall = firewall::writer_lock(fs, Instant::now() + SERVICE_TIMEOUT).await?;
    let state = State::load(fs).map_err(|error| io::Error::other(error.message))?;
    // MariaDB starts with every managed remote account locked. This helper
    // is best effort; the agent will verify the gate before unlocking.
    firewall::set_mysql_ingress(runner, Some(bind), &state.sources())
        .await
        .map_err(|error| io::Error::other(error.message))
}

pub(crate) async fn verify_listener(
    fs: &FsRoot,
    runner: &dyn crate::command::CommandRunner,
    deadline: Instant,
) -> Result<(), ConfigError> {
    let config = listener_config(fs).map_err(|source| ConfigError::File {
        action: "read MariaDB listener configuration",
        path: CONFIG.into(),
        source,
    })?;
    let probe = listener_probe(config.clone())?;
    config_txn::run_before_deadline(runner, &probe, "MariaDB listener verification", deadline)
        .await?;
    if let Some(config) = config
        && let Some(bind) =
            listener_bind(&config).map_err(|error| ConfigError::RemoteMysql(error.to_string()))?
    {
        let state = State::load(fs).map_err(|error| ConfigError::RemoteMysql(error.message))?;
        firewall::verify_mysql_ingress(runner, Some(bind), &state.sources())
            .await
            .map_err(|error| ConfigError::RemoteMysql(error.message))?;
    }
    Ok(())
}

fn listener_probe(config: Option<String>) -> Result<Command, ConfigError> {
    let sql = if let Some(config) = config {
        let bind = listener_bind(&config).map_err(|source| ConfigError::File {
            action: "verify MariaDB listener configuration",
            path: CONFIG.into(),
            source,
        })?;
        let condition = bind.map_or_else(
            || format!("@@bind_address = '127.0.0.1' AND @@init_file = '{BOOT_SQL}'"),
            |ip| {
                format!(
                    "@@bind_address = '127.0.0.1,{ip}' AND @@port = 3306 AND @@skip_networking = 0
             AND @@skip_name_resolve = 1 AND @@init_file = '{BOOT_SQL}'
             AND @@have_ssl = 'YES' AND @@ssl_cert = '{CERT}' AND @@ssl_key = '{KEY}'"
                )
            },
        );
        // Force a nonzero client exit when the running settings differ.
        format!("SET @probe = IF({condition}, 'SELECT 1', 'INVALID'); PREPARE probe FROM @probe")
    } else {
        "SELECT 1".to_owned()
    };
    Ok(Command::new("/usr/bin/mariadb", SERVICE_TIMEOUT).args([
        "--no-defaults",
        "--protocol=socket",
        &format!("--socket={SOCKET}"),
        "--user=root",
        "--execute",
        &sql,
    ]))
}

fn ensure_certificate(fs: &FsRoot, txn: &mut ConfigTxn, ip: IpAddr) -> Result<bool, ResponseError> {
    let key = fs.path_exists(Path::new(KEY)).map_err(storage)?;
    let cert = fs.path_exists(Path::new(CERT)).map_err(storage)?;
    if key && cert {
        // Keep the server certificate clients already trust across toggles.
        let mut certificate = fs
            .open_trusted_file(Path::new(CERT), 0o022)
            .map_err(storage)?;
        let mut bytes = Vec::new();
        io::Read::by_ref(&mut certificate)
            .take(8192)
            .read_to_end(&mut bytes)
            .map_err(storage)?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(&bytes).map_err(storage)?;
        let cert = pem.parse_x509().map_err(storage)?;
        let matching_ip = cert
            .subject_alternative_name()
            .map_err(storage)?
            .is_some_and(|names| {
                names
                    .value
                    .general_names
                    .iter()
                    .any(|name| match (name, ip) {
                        (
                            x509_parser::extensions::GeneralName::IPAddress(bytes),
                            IpAddr::V4(ip),
                        ) => *bytes == ip.octets(),
                        (
                            x509_parser::extensions::GeneralName::IPAddress(bytes),
                            IpAddr::V6(ip),
                        ) => *bytes == ip.octets(),
                        _ => false,
                    })
            });
        if matching_ip && cert.validity().is_valid() {
            fs.open_trusted_file(Path::new(KEY), 0o037)
                .map_err(storage)?;
            return Ok(false);
        }
    }
    let key = KeyPair::generate().map_err(storage)?;
    let mut params = CertificateParams::new(vec![ip.to_string()]).map_err(storage)?;
    params
        .distinguished_name
        .push(DnType::CommonName, ip.to_string());
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(3650);
    let cert = params.self_signed(&key).map_err(storage)?;
    txn.stage(CERT, cert.pem(), 0o644, owner())
        .map_err(storage)?;
    txn.stage(KEY, key.serialize_pem(), 0o640, mysql_owner(fs)?)
        .map_err(storage)?;
    Ok(true)
}

pub(super) async fn lock_plan(
    ops: &Operations,
    deadline: Instant,
) -> Result<Option<tokio::sync::MutexGuard<'_, ()>>, ResponseError> {
    if ops.mysql_provider != Provider::MariaDb {
        return Ok(None);
    }
    let guard = lock_registry(ops, deadline).await?;
    require_settled(&ops.fs)?;
    if State::load(&ops.fs)?.has_unpartitioned_logins() {
        return Err(conflict(
            "Remote MySQL connection budget recovery is pending.",
        ));
    }
    Ok(Some(guard))
}

pub(super) fn plan_limits(
    fs: &FsRoot,
    limits: &mut BTreeMap<String, u32>,
) -> Result<(), ResponseError> {
    let state = State::load(fs)?;
    for (login, limit) in limits {
        *limit = limit
            .checked_add(state.source_count(login))
            .ok_or_else(invalid_inventory)?;
    }
    Ok(())
}

pub(super) fn plan_share(
    fs: &FsRoot,
    login: &str,
    total: u32,
) -> Result<(u32, bool), ResponseError> {
    let count = State::load(fs)?.source_count(login);
    Ok((local_share(total, count)?, count > 0))
}

pub(super) fn inventory_filter(fs: &FsRoot, user: &str) -> Result<String, ResponseError> {
    let state = State::load(fs)?;
    let owned = state.grants.union(&state.retired)
        .filter(|grant| grant.belongs_to(user))
        .map(|grant| format!(
            "(BINARY s.SCHEMA_NAME = '{}' AND BINARY g.User = '{}' AND BINARY other.User = '{}' AND other.Host = '{}')",
            grant.name, grant.db_user, grant.db_user, grant.source.mysql_host(),
        )).collect::<Vec<_>>();
    if owned.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!(" AND NOT ({})", owned.join(" OR ")))
    }
}

pub(super) fn grant_filter(fs: &FsRoot, db: &DbIdentity<'_>) -> Result<String, ResponseError> {
    let state = State::load(fs)?;
    let hosts = state
        .grants
        .union(&state.retired)
        .filter(|grant| grant.for_database(db))
        .map(|grant| grant.source.mysql_host())
        .collect::<Vec<_>>();
    if hosts.is_empty() {
        return Ok(String::new());
    }
    let hosts = hosts
        .iter()
        .map(|host| format!("'{host}'"))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        " AND NOT (BINARY User = '{}' AND {} AND Host IN ({hosts}))",
        db.db_user,
        grant_for_schema(db)
    ))
}

fn mysql_owner(fs: &FsRoot) -> Result<Owner, ResponseError> {
    let mut ownership = owner();
    if fs.system_path("/") == Path::new("/") {
        ownership.gid = Group::from_name("mysql")
            .map_err(storage)?
            .ok_or_else(|| conflict("MariaDB system group is missing."))?
            .gid
            .as_raw();
    }
    Ok(ownership)
}

fn owner() -> Owner {
    Owner {
        uid: geteuid().as_raw(),
        gid: getegid().as_raw(),
    }
}

fn read<T: DeserializeOwned>(fs: &FsRoot, path: &str) -> Result<Option<T>, ResponseError> {
    match fs.open_trusted_file(Path::new(path), 0o077) {
        Ok(file) => serde_json::from_reader(io::Read::take(file, 1024 * 1024))
            .map(Some)
            .map_err(storage),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(storage(err)),
    }
}

fn write(fs: &FsRoot, path: &str, value: &impl Serialize) -> Result<(), ResponseError> {
    let bytes = serde_json::to_vec(value).map_err(storage)?;
    fs.write_atomic(Path::new(path), &bytes, 0o600, owner())
        .map_err(storage)
}

fn storage(error: impl std::fmt::Display) -> ResponseError {
    tracing::warn!(%error, "remote MySQL configuration error");
    ResponseError::new(
        ErrorCode::Internal,
        "Could not read or update remote MySQL configuration.",
    )
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future, os::unix::process::ExitStatusExt, pin::Pin, process::Output, sync::Arc,
    };

    use super::*;
    use crate::{command::CommandRunner, config_txn::RecoveryHealth};

    const HASH: &str = "*0123456789ABCDEF0123456789ABCDEF01234567";

    fn grant(source: &str) -> Grant {
        Grant {
            name: "alice_store".into(),
            db_user: "alice_app".into(),
            source: Source::try_from(source.to_owned()).unwrap(),
        }
    }

    #[derive(Default)]
    struct IngressRunner(
        std::sync::Mutex<String>,
        std::sync::Mutex<Option<&'static str>>,
    );

    impl CommandRunner for IngressRunner {
        fn run<'a>(
            &'a self,
            command: &'a Command,
        ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
            Box::pin(async move {
                assert_eq!(
                    command.program, "/usr/sbin/nft",
                    "tenant grant changed a service"
                );
                let mut active = self.0.lock().unwrap();
                let stdout = match command.args[0].to_str().unwrap() {
                    "--check" => Vec::new(),
                    "--file" => {
                        *active =
                            String::from_utf8(command.stdin_bytes().unwrap().to_vec()).unwrap();
                        Vec::new()
                    }
                    "list" => {
                        if self
                            .1
                            .lock()
                            .unwrap()
                            .is_some_and(|source| active.contains(source))
                        {
                            Vec::new()
                        } else {
                            active.as_bytes().to_vec()
                        }
                    }
                    other => panic!("unexpected nft operation {other}"),
                };
                Ok(Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout,
                    stderr: Vec::new(),
                })
            })
        }
    }

    fn fixture() -> (tempfile::TempDir, Operations, Arc<IngressRunner>) {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let runner = Arc::new(IngressRunner::default());
        let mut ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
        let mut session = FakeSession::provisioned();
        session.remote_auth = Some((HASH, "7"));
        ops.database_session = Some(Arc::new(tokio::sync::Mutex::new(session)));
        fs.durable_private_directory(Path::new(STATE_DIR)).unwrap();
        let accounts = Path::new("/var/lib/lpanel-agent/accounts");
        fs.durable_private_directory(accounts).unwrap();
        std::fs::create_dir_all(fs.system_path("/etc/mysql/mariadb.conf.d")).unwrap();
        std::fs::write(fs.system_path("/etc/passwd"), "").unwrap();
        let record = serde_json::to_vec(&json!({
            "disk_mb": null,
            "state": { "phase": "ready", "owner": { "uid": 2000, "gid": 2000 },
                "suspended": false, "quota_enforced": false }
        }))
        .unwrap();
        fs.write_atomic(accounts.join("alice.json"), &record, 0o600, owner())
            .unwrap();
        (root, ops, runner)
    }

    fn prepared_listener() -> State {
        State {
            enabled: true,
            bind: Some("203.0.113.8".parse().unwrap()),
            ..State::default()
        }
    }

    fn live_grants(sources: &[&str]) -> State {
        State {
            grants: sources.iter().map(|source| grant(source)).collect(),
            partitioned: ["alice_app".to_owned()].into(),
            ..prepared_listener()
        }
    }

    async fn install_grants(ops: &Operations, sources: &[&str], deadline: Instant) -> State {
        let old = prepared_listener();
        write(&ops.fs, STATE, &old).unwrap();
        change(ops, old, live_grants(sources), deadline)
            .await
            .unwrap();
        State::load(&ops.fs).unwrap()
    }

    #[test]
    fn public_listener_uses_a_local_address_on_nat_hosts() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let internal = "10.0.0.4".parse().unwrap();
        let alternate = "10.0.1.8".parse().unwrap();
        let public = "203.0.113.8".parse().unwrap();
        std::fs::create_dir_all(fs.system_path("/proc/net")).unwrap();
        std::fs::write(
            fs.system_path("/proc/net/route"),
            "eth0 00000000 0100000A 0003 0 0 100 00000000\n",
        )
        .unwrap();
        let mut interfaces = vec![("eth0".into(), internal), ("eth1".into(), alternate)];
        assert_eq!(
            resolve_bind(&fs, Some(public), None, &interfaces).unwrap(),
            internal
        );
        assert_eq!(
            resolve_bind(&fs, Some(public), Some("10.0.1.8"), &interfaces).unwrap(),
            alternate
        );
        assert!(resolve_bind(&fs, Some(public), Some("203.0.113.9"), &interfaces).is_err());
        interfaces.push(("eth1".into(), public));
        assert_eq!(
            resolve_bind(&fs, Some(public), None, &interfaces).unwrap(),
            public
        );
    }

    #[tokio::test]
    async fn recovery_locks_remote_logins_when_the_live_gate_cannot_be_verified() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let previous = install_grants(&ops, &["198.51.100.8"], deadline).await;
        let allowed = grant("198.51.100.8");
        let session = ops.database_session.as_ref().unwrap();
        *runner.1.lock().unwrap() = Some("ip saddr 198.51.100.8 accept");
        assert!(retry_pending(&ops).await.is_err());
        assert!(State::load(&ops.fs).unwrap() == previous);
        assert_eq!(
            session.lock().await.remote_logins.get(&allowed.grantee()),
            Some(&true)
        );
        *runner.1.lock().unwrap() = None;
        retry_pending(&ops).await.unwrap();
        assert_eq!(
            session.lock().await.remote_logins.get(&allowed.grantee()),
            Some(&false)
        );
    }

    #[tokio::test]
    async fn public_start_requires_a_verified_gate_even_with_a_settled_registry() {
        let (_root, ops, runner) = fixture();
        let old = live_grants(&["198.51.100.8"]);
        write(&ops.fs, STATE, &old).unwrap();
        std::fs::create_dir_all(ops.fs.system_path(CONFIG).parent().unwrap()).unwrap();
        ops.fs
            .write_atomic(CONFIG, render_listener(old.bind).as_bytes(), 0o644, owner())
            .unwrap();

        *runner.1.lock().unwrap() = Some("ip saddr 198.51.100.8 accept");
        assert!(gate_listener(&ops.fs, runner.as_ref()).await.is_err());
        *runner.1.lock().unwrap() = None;
        gate_listener(&ops.fs, runner.as_ref()).await.unwrap();
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.8 accept")
        );

        runner.0.lock().unwrap().clear();
        retry_pending(&ops).await.unwrap();
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.8 accept")
        );
        let pending = Pending {
            previous: old,
            next: prepared_listener(),
            ..Pending::default()
        };
        write(&ops.fs, PENDING, &pending).unwrap();
        gate_listener(&ops.fs, runner.as_ref()).await.unwrap();
        let rules = runner.0.lock().unwrap();
        assert!(rules.contains("daddr 203.0.113.8 tcp dport 3306 jump mysql_listener"));
        assert!(rules.contains("ip saddr 198.51.100.8 accept"));
    }

    #[tokio::test]
    async fn failed_firewall_publication_restores_the_previous_grant_registry_and_access() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let mut previous = install_grants(&ops, &["198.51.100.8"], deadline).await;
        let other_tenant = Grant {
            name: "bob_store".into(),
            db_user: "bob_app".into(),
            ..grant("192.0.2.4")
        };
        previous.partitioned.insert(other_tenant.db_user.clone());
        previous.grants.insert(other_tenant.clone());
        write(&ops.fs, STATE, &previous).unwrap();
        set_gate(&ops, previous.bind, &previous.sources())
            .await
            .unwrap();
        let session = ops.database_session.as_ref().unwrap();
        session
            .lock()
            .await
            .remote_logins
            .insert(other_tenant.grantee(), false);
        session.lock().await.statements.clear();
        *runner.1.lock().unwrap() = Some("ip saddr 198.51.100.9 accept");
        let mut next = previous.clone();
        next.grants.remove(&grant("198.51.100.8"));
        next.grants.insert(grant("198.51.100.9"));
        assert!(
            change(&ops, previous.clone(), next, deadline)
                .await
                .is_err()
        );
        assert!(State::load(&ops.fs).unwrap() == previous);
        assert!(!has_pending(&ops.fs).unwrap());
        let session = session.lock().await;
        assert_eq!(
            session.remote_logins.get(&other_tenant.grantee()),
            Some(&false)
        );
        assert!(
            session
                .statements
                .iter()
                .all(|sql| !sql.contains("bob_app"))
        );
        let rules = runner.0.lock().unwrap();
        assert!(rules.contains("ip saddr 192.0.2.4 accept"));
        assert!(rules.contains("ip saddr 198.51.100.8 accept"));
        assert!(!rules.contains("ip saddr 198.51.100.9 accept"));
    }

    #[tokio::test]
    async fn a_failed_unlock_retries_the_committed_edit_without_interrupting_previous_sources() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let previous = install_grants(&ops, &["198.51.100.10"], deadline).await;
        let session = ops.database_session.as_ref().unwrap();
        let unlock = format!(
            "ALTER USER {} ACCOUNT UNLOCK",
            grant("198.51.100.8").grantee()
        );
        let next = live_grants(&["198.51.100.10", "198.51.100.8"]);
        session.lock().await.remote_unlock_failure = Some(unlock);
        assert!(
            change(&ops, previous, next.clone(), deadline)
                .await
                .is_err()
        );
        assert_eq!(State::load(&ops.fs).unwrap().grants, next.grants);
        assert!(
            read::<Pending>(&ops.fs, PENDING)
                .unwrap()
                .unwrap()
                .committed
        );
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.10 accept")
        );
        {
            let mut session = session.lock().await;
            assert_eq!(
                session.remote_logins.get(&grant("198.51.100.10").grantee()),
                Some(&false)
            );
            assert_eq!(
                session.remote_logins.get(&grant("198.51.100.8").grantee()),
                Some(&true)
            );
            session.remote_unlock_failure = None;
        }
        recover_locked(&ops, deadline).await.unwrap();
        assert!(!has_pending(&ops.fs).unwrap());
        assert_eq!(
            session
                .lock()
                .await
                .remote_logins
                .get(&grant("198.51.100.8").grantee()),
            Some(&false)
        );
    }

    #[tokio::test]
    async fn a_rejected_suspension_restores_remote_access() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let previous = install_grants(&ops, &["198.51.100.8"], deadline).await;
        let params = json!({"user": "alice"});
        // The ready record exists but the local Unix account is missing.
        assert!(
            account::dispatch(
                &ops,
                account::Action::Suspend,
                params.as_object().unwrap(),
                deadline
            )
            .await
            .is_err()
        );
        assert!(account::remote_login_allowed(&ops.fs, "alice").unwrap());
        assert!(State::load(&ops.fs).unwrap() == previous);
        assert!(!has_pending(&ops.fs).unwrap());
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.8 accept")
        );
    }

    #[tokio::test]
    async fn rejected_database_delete_and_password_sql_preserve_the_old_login_and_grants() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let previous = install_grants(&ops, &["198.51.100.8"], deadline).await;
        let session = ops.database_session.as_ref().unwrap();
        let params = json!({"user": "alice", "name": "alice_store", "db_user": "alice_app"});
        // The receipt belongs to a different provisioning request.
        let mut delete = params.clone();
        delete["request_id"] = json!("0123456789abcdef0123456789abcdef");
        assert!(
            super::super::dispatch(
                &ops,
                super::super::Action::Delete,
                delete.as_object().unwrap(),
                deadline
            )
            .await
            .unwrap_err()
            .message
            .contains("original provisioning request")
        );
        assert!(State::load(&ops.fs).unwrap() == previous);

        let mut reset = params;
        reset["password"] = json!("a test value ; # !");
        session.lock().await.rejected = Some((
            "SET PASSWORD FOR `alice_app`@'localhost' = PASSWORD('a test value ; # !')",
            1819,
        ));
        assert!(
            super::super::dispatch(
                &ops,
                super::super::Action::SetPassword,
                reset.as_object().unwrap(),
                deadline
            )
            .await
            .is_err()
        );
        assert!(!session.lock().await.remote_password_changed);
        assert!(State::load(&ops.fs).unwrap() == previous);
        assert!(!has_pending(&ops.fs).unwrap());
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.8 accept")
        );
    }

    #[tokio::test]
    async fn a_committed_delete_never_restores_access_after_a_failed_drop() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        install_grants(&ops, &["198.51.100.8"], deadline).await;
        let session = ops.database_session.as_ref().unwrap();
        session.lock().await.rejected = Some(("DROP DATABASE IF EXISTS `alice_store`", 1205));
        let params = json!({"user": "alice", "name": "alice_store", "db_user": "alice_app"});
        assert!(
            super::super::dispatch(
                &ops,
                super::super::Action::Delete,
                params.as_object().unwrap(),
                deadline
            )
            .await
            .is_err()
        );
        assert!(journal::Pending::load(&ops.fs, "alice").unwrap().is_some());
        assert!(State::load(&ops.fs).unwrap().grants.is_empty());
        assert!(!has_pending(&ops.fs).unwrap());
        assert!(!runner.0.lock().unwrap().contains("ip saddr"));
    }

    #[tokio::test]
    async fn recovery_uses_the_committed_password_when_the_parent_loses_its_reply() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let previous = install_grants(&ops, &["198.51.100.8"], deadline).await;
        let db = DbIdentity {
            name: "alice_store",
            db_user: "alice_app",
        };
        let mut pending = Pending {
            previous,
            next: prepared_listener(),
            parent: Some(Parent::Password {
                name: db.name.to_owned(),
                db_user: db.db_user.to_owned(),
                fingerprint: login_fingerprint(&ops, &db, deadline).await.unwrap(),
                limit: None,
            }),
            ..Pending::default()
        };
        begin(&ops, &mut pending, deadline).await.unwrap();
        stage(&ops, &pending, deadline).await.unwrap();
        ops.database_session
            .as_ref()
            .unwrap()
            .lock()
            .await
            .remote_password_changed = true;
        recover_locked(&ops, deadline).await.unwrap();
        assert!(State::load(&ops.fs).unwrap().grants.is_empty());
        assert!(!has_pending(&ops.fs).unwrap());
        assert!(!runner.0.lock().unwrap().contains("ip saddr"));
    }

    #[tokio::test]
    async fn local_and_remote_principals_share_one_connection_budget() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let shared = install_grants(&ops, &["198.51.100.8", "198.51.100.9"], deadline).await;
        let session = ops.database_session.as_ref().unwrap();
        {
            let session = session.lock().await;
            assert_eq!(session.remote_local_limit, Some(5));
            assert_eq!(
                session
                    .statements
                    .iter()
                    .filter(|sql| sql.starts_with("CREATE USER IF NOT EXISTS")
                        && sql.ends_with("MAX_USER_CONNECTIONS 1 ACCOUNT LOCK"))
                    .count(),
                2
            );
        }
        let mut limits = BTreeMap::from([("alice_app".to_owned(), 5)]);
        plan_limits(&ops.fs, &mut limits).unwrap();
        assert_eq!(limits["alice_app"], 7);
        assert_eq!(plan_share(&ops.fs, "alice_app", 4).unwrap(), (2, true));
        assert!(plan_share(&ops.fs, "alice_app", 2).is_err());
        let too_many = live_grants(&[
            "198.51.100.8",
            "198.51.100.9",
            "198.51.100.10",
            "198.51.100.11",
            "198.51.100.12",
            "198.51.100.13",
            "198.51.100.14",
        ]);
        let statement_count = session.lock().await.statements.len();
        let live_gate = runner.0.lock().unwrap().clone();
        assert!(
            change(&ops, shared.clone(), too_many, deadline)
                .await
                .is_err()
        );
        assert!(!has_pending(&ops.fs).unwrap());
        assert_eq!(session.lock().await.statements.len(), statement_count);
        assert_eq!(*runner.0.lock().unwrap(), live_gate);
        change(&ops, shared, prepared_listener(), deadline)
            .await
            .unwrap();
        assert_eq!(session.lock().await.remote_local_limit, Some(7));
    }

    #[tokio::test]
    async fn recovery_partitions_legacy_grants_before_admitting_their_sources() {
        let (_root, ops, runner) = fixture();
        let mut legacy = live_grants(&["198.51.100.8", "198.51.100.9"]);
        legacy.partitioned.clear();
        write(&ops.fs, STATE, &legacy).unwrap();
        assert!(ingress(&ops.fs).unwrap().1.is_empty());
        retry_pending(&ops).await.unwrap();
        let state = State::load(&ops.fs).unwrap();
        assert_eq!(state.grants, legacy.grants);
        assert_eq!(state.partitioned, ["alice_app".to_owned()].into());
        assert_eq!(
            ops.database_session
                .as_ref()
                .unwrap()
                .lock()
                .await
                .remote_local_limit,
            Some(5)
        );
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.9 accept")
        );
    }

    #[tokio::test]
    async fn legacy_access_closes_and_sources_can_be_removed_until_the_budget_fits() {
        let (_root, ops, runner) = fixture();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let mut old = live_grants(&["198.51.100.8", "198.51.100.9", "198.51.100.10"]);
        old.partitioned.clear();
        write(&ops.fs, STATE, &old).unwrap();
        ops.database_session
            .as_ref()
            .unwrap()
            .lock()
            .await
            .remote_local_limit = Some(2);
        firewall::set_mysql_ingress(
            runner.as_ref(),
            old.bind,
            &old.grants.iter().map(|grant| grant.source).collect(),
        )
        .await
        .unwrap();
        let old_gate = runner.0.lock().unwrap().clone();
        assert!(retry_pending(&ops).await.is_err());
        assert_eq!(*runner.0.lock().unwrap(), old_gate);

        for address in ["198.51.100.10", "198.51.100.9"] {
            let mut next = old.clone();
            next.grants.remove(&grant(address));
            change(&ops, old, next.clone(), deadline).await.unwrap();
            old = next;
            assert!(!runner.0.lock().unwrap().contains("ip saddr"));
        }
        retry_pending(&ops).await.unwrap();
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.8 accept")
        );
    }

    #[test]
    fn missing_remote_directory_is_settled_on_existing_installations() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        require_settled(&fs).unwrap();
        assert!(!State::load(&fs).unwrap().enabled);
        assert!(firewall_sources(&fs).unwrap().is_empty());
    }

    #[test]
    fn source_replacement_rejects_a_stale_baseline() {
        let revoked = grant("198.51.100.8");
        let db = DbIdentity {
            name: &revoked.name,
            db_user: &revoked.db_user,
        };
        let add = grant("198.51.100.9").source;
        let current = State {
            revision: 2,
            ..prepared_listener()
        };
        let error = edit_source(&current, &db, add, true, 0).err().unwrap();
        assert!(matches!(error.code, ErrorCode::Conflict));
    }

    #[test]
    fn a_locked_definer_cannot_shadow_new_sources_and_can_be_reauthorized() {
        let retired = grant("198.51.100.8");
        let db = DbIdentity {
            name: &retired.name,
            db_user: &retired.db_user,
        };
        let state = State {
            retired: [retired.clone()].into(),
            ..prepared_listener()
        };
        assert!(edit_source(&state, &db, grant("198.51.100.0/24").source, true, 0).is_err());
        let restored = edit_source(&state, &db, retired.source, true, 0).unwrap();
        assert!(restored.retired.is_empty());
        assert!(restored.grants.contains(&retired));
    }

    #[tokio::test]
    async fn source_writes_leave_administrator_listener_recovery_to_the_agent() {
        let (_root, ops, runner) = fixture();
        let pending = Pending {
            previous: State::default(),
            next: prepared_listener(),
            ..Pending::default()
        };
        write(&ops.fs, PENDING, &pending).unwrap();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let error = recover_with_service_lock(&ops, deadline, false)
            .await
            .unwrap_err();
        assert!(matches!(error.code, ErrorCode::Conflict));
        assert!(has_pending(&ops.fs).unwrap());
        assert!(
            ops.database_session
                .as_ref()
                .unwrap()
                .lock()
                .await
                .statements
                .is_empty()
        );
        assert!(runner.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn every_grant_transaction_prefix_recovers_from_its_durable_decision() {
        let added = grant("198.51.100.8");
        let existing = grant("198.51.100.10");
        for step in 0..=8 {
            let (_root, ops, runner) = fixture();
            let deadline = Instant::now() + SERVICE_TIMEOUT;
            let previous = install_grants(&ops, &["198.51.100.10"], deadline).await;
            let mut pending = Pending {
                previous,
                next: live_grants(&["198.51.100.10", "198.51.100.8"]),
                ..Pending::default()
            };
            let session = ops.database_session.as_ref().unwrap();
            session.lock().await.statements.clear();
            begin(&ops, &mut pending, deadline).await.unwrap();
            if step >= 1 {
                write_boot_sql(&ops.fs, &pending.boot_grants()).unwrap();
            }
            if step >= 2 {
                set_gate(&ops, pending.previous.bind, &pending.transitional_sources())
                    .await
                    .unwrap();
            }
            if step >= 3 {
                let mut sql = session.lock().await;
                set_connection_limit(&mut *sql, &added.db_user, 5)
                    .await
                    .unwrap();
                stage_login(&mut *sql, &added).await.unwrap();
            }
            if step >= 4 {
                stage(&ops, &pending, deadline).await.unwrap();
            }
            if step >= 5 {
                mark_committed(&ops.fs, &mut pending).unwrap();
            }
            if step >= 6 {
                write(&ops.fs, STATE, &pending.next).unwrap();
            }
            if step >= 7 {
                set_committed_access(&ops.fs, &mut *session.lock().await, &pending.next, &added)
                    .await
                    .unwrap();
            }
            if step >= 8 {
                finish(&ops, &pending, deadline).await.unwrap();
            }
            // Apply the rendered init-file statements as a server restart would.
            let boot = std::fs::read_to_string(ops.fs.system_path(BOOT_SQL)).unwrap();
            for sql in boot.lines().skip(1) {
                session
                    .lock()
                    .await
                    .execute(sql.trim_end_matches(';'))
                    .await
                    .unwrap();
            }
            assert!(
                session
                    .lock()
                    .await
                    .remote_logins
                    .values()
                    .all(|locked| *locked)
            );
            firewall::restore_at_boot(&ops.fs, runner.as_ref(), 0)
                .await
                .unwrap();
            retry_pending(&ops).await.unwrap();
            assert!(!has_pending(&ops.fs).unwrap(), "step {step}");
            let committed = step >= 5;
            let state = State::load(&ops.fs).unwrap();
            assert_eq!(state.grants.contains(&added), committed, "step {step}");
            assert!(state.grants.contains(&existing));
            let sql = session.lock().await;
            assert_eq!(
                sql.remote_logins.get(&added.grantee()),
                committed.then_some(&false)
            );
            assert_eq!(sql.remote_logins.get(&existing.grantee()), Some(&false));
            let rules = runner.0.lock().unwrap();
            assert!(rules.contains("ip saddr 198.51.100.10 accept"));
            assert_eq!(rules.contains("ip saddr 198.51.100.8 accept"), committed);
        }
    }

    #[tokio::test]
    async fn first_and_last_grants_only_change_ingress_and_revocation_preserves_definers() {
        let (_root, ops, runner) = fixture();
        let empty = prepared_listener();
        let grant = grant("198.51.100.8");
        let live = State {
            grants: [grant.clone()].into(),
            partitioned: [grant.db_user.clone()].into(),
            ..empty.clone()
        };
        write(&ops.fs, STATE, &empty).unwrap();
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        change(&ops, empty.clone(), live.clone(), deadline)
            .await
            .unwrap();
        assert!(
            runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.8 accept")
        );
        let session = ops.database_session.as_ref().unwrap();
        {
            let mut session = session.lock().await;
            session.statements.clear();
            session.remote_definer = true;
            session.remote_connections = vec![("42", "198.51.100.8:40202")];
        }
        change(&ops, State::load(&ops.fs).unwrap(), empty, deadline)
            .await
            .unwrap();
        let state = State::load(&ops.fs).unwrap();
        assert!(state.grants.is_empty());
        assert_eq!(state.bind, Some("203.0.113.8".parse().unwrap()));
        assert!(state.retired.contains(&grant));
        assert!(
            !runner
                .0
                .lock()
                .unwrap()
                .contains("ip saddr 198.51.100.8 accept")
        );
        let db = DbIdentity {
            name: &grant.name,
            db_user: &grant.db_user,
        };
        assert!(grant_filter(&ops.fs, &db).unwrap().contains("198.51.100.8"));
        {
            let mut session = session.lock().await;
            assert_eq!(
                session.statements,
                [
                    format!("ALTER USER IF EXISTS {} ACCOUNT LOCK", grant.grantee()),
                    "KILL CONNECTION 42".to_owned(),
                    "ALTER USER `alice_app`@'localhost' WITH MAX_USER_CONNECTIONS 7".to_owned(),
                ]
            );
            assert!(
                session
                    .name_queries
                    .iter()
                    .any(|query| query.contains("PROCESSLIST"))
            );
            assert_eq!(session.remote_logins.get(&grant.grantee()), Some(&true));
            session.remote_definer = false;
            session.remote_definer_warning = true;
        }
        sweep_definers(&ops, deadline).await.unwrap();
        assert!(State::load(&ops.fs).unwrap().retired.contains(&grant));
        session.lock().await.remote_definer_warning = false;
        sweep_definers(&ops, deadline).await.unwrap();
        assert!(State::load(&ops.fs).unwrap().retired.is_empty());
        assert!(
            !session
                .lock()
                .await
                .remote_logins
                .contains_key(&grant.grantee())
        );
    }

    #[tokio::test]
    async fn inventory_includes_databases_with_registered_remote_hosts() {
        let (_root, ops, _) = fixture();
        let allowed = grant("198.51.100.8");
        install_grants(&ops, &["198.51.100.8"], Instant::now() + SERVICE_TIMEOUT).await;
        let mut session = ops.database_session.as_ref().unwrap().lock().await;
        session.list_rows = vec![("alice_store", "alice_app")];
        let databases = list_databases(&ops.fs, &mut *session, "alice")
            .await
            .unwrap();
        assert_eq!(databases.len(), 1);
        assert_eq!(databases[0].name, allowed.name);
        session
            .remote_logins
            .insert(grant("198.51.100.9").grantee(), true);
        let databases = list_databases(&ops.fs, &mut *session, "alice")
            .await
            .unwrap();
        assert!(databases.is_empty());
    }

    #[tokio::test]
    async fn remote_grant_is_locked_tls_only_limited_and_scoped_to_the_database() {
        let mut session = FakeSession::default();
        session.remote_auth = Some((HASH, "7"));
        let grant = Grant {
            name: "alice_store".into(),
            db_user: "alice_app".into(),
            source: Source::try_from("198.51.100.33/24".to_owned()).unwrap(),
        };
        stage_login(&mut session, &grant).await.unwrap();
        let login = "`alice_app`@'198.51.100.0/255.255.255.0'";
        let auth = format!(
            "{login} IDENTIFIED VIA mysql_native_password USING '{HASH}' REQUIRE SSL WITH MAX_USER_CONNECTIONS 1 ACCOUNT LOCK"
        );
        assert_eq!(
            session.statements,
            [
                format!("CREATE USER IF NOT EXISTS {auth}"),
                format!("ALTER USER {auth}"),
                format!("GRANT ALL PRIVILEGES ON `alice\\_store`.* TO {login}"),
            ]
        );
        assert!(session.name_queries[0].contains("Host = 'localhost'"));

        session.statements.clear();
        session.remote_connections = vec![
            ("41", "198.51.100.9:40201"),
            ("42", "::ffff:198.51.100.10:40202"),
            ("43", "192.0.2.22:40203"),
            ("44", "localhost"),
            ("45", "localhost:40205"),
            ("46", "remote.example.test:40206"),
        ];
        lock_and_drain(&mut session, &grant).await.unwrap();
        assert_eq!(
            drop_unused(&mut session, [&grant].into_iter())
                .await
                .unwrap(),
            [grant.clone()].into()
        );
        assert_eq!(
            session.statements,
            [
                format!("ALTER USER IF EXISTS {login} ACCOUNT LOCK"),
                "KILL CONNECTION 41".to_owned(),
                "KILL CONNECTION 42".to_owned(),
                format!("DROP USER IF EXISTS {login}"),
            ]
        );
        assert_eq!(
            session.remote_connections,
            [
                ("43", "192.0.2.22:40203"),
                ("44", "localhost"),
                ("45", "localhost:40205"),
                ("46", "remote.example.test:40206"),
            ]
        );
        assert_eq!(session.name_queries.len(), 3);
    }

    #[test]
    fn listener_uses_loopback_and_only_the_selected_interface() {
        let bind = "2001:db8::5".parse().unwrap();
        let open = render_listener(Some(bind));
        assert!(open.contains("bind-address=127.0.0.1,2001:db8::5\n"));
        assert!(open.contains("tls-version=TLSv1.2,TLSv1.3"));
        assert!(open.contains(&format!("ssl-key={KEY}")));
        let closed = render_listener(None);
        assert_eq!(
            closed,
            format!(
                "# Managed by Lpanel\n[mariadbd]\nbind-address=127.0.0.1\ninit-file={BOOT_SQL}\n"
            )
        );
        let probe = listener_probe(Some(open)).unwrap();
        assert!(
            probe
                .args
                .last()
                .unwrap()
                .to_string_lossy()
                .contains("@@have_ssl = 'YES'")
        );
        assert!(listener_probe(Some(closed.replace("127.0.0.1", "0.0.0.0"))).is_err());
    }

    #[tokio::test]
    async fn listener_toggle_restarts_once_and_rolls_back_a_failed_probe() {
        struct Runner {
            fs: FsRoot,
            restarts: std::sync::Mutex<Vec<String>>,
            reject_closed: std::sync::atomic::AtomicBool,
        }

        impl CommandRunner for Runner {
            fn run<'a>(
                &'a self,
                command: &'a Command,
            ) -> Pin<Box<dyn Future<Output = io::Result<Output>> + Send + 'a>> {
                Box::pin(async move {
                    let mut status = 0;
                    let mut stdout = Vec::new();
                    match command.program.to_str().unwrap() {
                        "/usr/bin/systemctl" => match command.args[0].to_str().unwrap() {
                            "is-active" => (),
                            "show" => stdout = b"ActiveState=active\nJob=\n".to_vec(),
                            "restart" => self
                                .restarts
                                .lock()
                                .unwrap()
                                .push(listener_config(&self.fs)?.unwrap()),
                            other => panic!("unexpected service action {other}"),
                        },
                        "/usr/sbin/mariadbd" => {
                            assert_eq!(command.args, ["--user=mysql", "--verbose", "--help"]);
                        }
                        "/usr/bin/mariadb" => {
                            let settings = command.args.last().unwrap().to_string_lossy();
                            if self
                                .reject_closed
                                .load(std::sync::atomic::Ordering::Relaxed)
                                && !settings.contains("127.0.0.1,198.51.100.24")
                            {
                                status = 1;
                            }
                        }
                        "/usr/sbin/nft" => {
                            let bind = Some("198.51.100.24".parse().unwrap());
                            stdout = crate::firewall::test_mysql_ingress_listing(bind).into_bytes();
                        }
                        other => panic!("unexpected program {other}"),
                    }
                    Ok(Output {
                        status: std::process::ExitStatus::from_raw(status << 8),
                        stdout,
                        stderr: Vec::new(),
                    })
                })
            }
        }

        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        let previous = render_listener(Some("198.51.100.24".parse().unwrap()));
        std::fs::create_dir_all(fs.system_path(CONFIG).parent().unwrap()).unwrap();
        fs.write_atomic(Path::new(CONFIG), previous.as_bytes(), 0o644, owner())
            .unwrap();
        let runner = Arc::new(Runner {
            fs: fs.clone(),
            restarts: Default::default(),
            reject_closed: true.into(),
        });
        let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());
        let deadline = Instant::now() + SERVICE_TIMEOUT;
        let guard = ConfigGuard::acquire(&fs, runner.as_ref(), deadline, &ops.recovery)
            .await
            .unwrap();

        assert!(apply_listener(&ops, &guard, None, deadline).await.is_err());
        assert_eq!(listener_config(&fs).unwrap(), Some(previous.clone()));
        assert_eq!(
            *runner.restarts.lock().unwrap(),
            [render_listener(None), previous.clone()]
        );
        assert!(fs.journals().unwrap().is_empty());
        assert!(!fs.path_exists(Path::new(BOOT_SQL)).unwrap());

        runner
            .reject_closed
            .store(false, std::sync::atomic::Ordering::Relaxed);
        runner.restarts.lock().unwrap().clear();
        apply_listener(&ops, &guard, None, deadline).await.unwrap();
        let bind = "198.51.100.24".parse().unwrap();
        apply_listener(&ops, &guard, Some(bind), deadline)
            .await
            .unwrap();
        assert_eq!(
            *runner.restarts.lock().unwrap(),
            [render_listener(None), previous]
        );
        assert_eq!(
            std::fs::read_to_string(fs.system_path(BOOT_SQL)).unwrap(),
            "DO 0;\n"
        );
    }
}
