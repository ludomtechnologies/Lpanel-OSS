mod logs;
pub(crate) use logs::ssh_executable;
mod rules;
mod state;

use std::{
    collections::BTreeSet,
    io::{self, Read},
    net::IpAddr,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, FirewallAccess, FirewallPolicy, remote_mysql::Source as MysqlSource},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::{Instant, MissedTickBehavior, timeout_at};
use zeroize::Zeroizing;

use crate::{
    command::{Command, CommandRunner},
    config_txn::{self, ServiceRecoveryError},
    database::remote::firewall_sources,
    fs_root::FsRoot,
    operations::Operations,
    php_versions::dns_package,
};
use logs::{Attempts, Event, Source};

use state::{Journal, Status};

const NGINX_REAL_IP: &str = "/etc/nginx/conf.d/lpanel-00-realip.conf";
const FTP_PORTS_OPEN: &str = "/run/lpanel-ftps-firewall-open";
const FTP_FIREWALL_FAILURE: &str = "/run/lpanel-ftps-firewall-failed";
const FTP_FIREWALL_MESSAGE: &str = "FTPS ports are closed because the port reservation, socket cgroup filter or connection limits could not be applied.";
const NFT: &str = "/usr/sbin/nft";
const BOOT_RESTORE_FAILURE: &str = "/run/lpanel-firewall-boot-failed";
const PREVIEW: Duration = Duration::from_secs(90);
const BAN_SECONDS: u64 = 15 * 60;
const MAX_BANS: usize = 1024;
const POLL: Duration = Duration::from_secs(5);

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    policy: FirewallPolicy,
    access: Option<FirewallAccess>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    cloudflare: bool,
    #[serde(default)]
    proxy_networks: Vec<String>,
}

impl Configuration {
    fn new(fs: &FsRoot, policy: FirewallPolicy, access: FirewallAccess) -> Self {
        let mut proxy_networks = Vec::new();
        if access.client_ip != access.ingress_ip {
            let trusted = trusted_proxies(fs);
            if trusted
                .iter()
                .any(|net| logs::matches_network(access.ingress_ip, net))
            {
                proxy_networks = trusted;
            }
        }
        Self {
            policy,
            access: Some(access),
            cloudflare: !proxy_networks.is_empty(),
            proxy_networks,
        }
    }

    fn uses_cloudflare(&self) -> bool {
        // Records written before the mode was persisted still carry the ranges.
        self.cloudflare || !self.proxy_networks.is_empty()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    config: Configuration,
    expires_at: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ban {
    ip: IpAddr,
    source: Source,
    expires_at: u64,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    config: Configuration,
    pending: Option<Pending>,
    revision: u32,
    bans: Vec<Ban>,
}

impl State {
    fn status(&self, now: u64) -> Value {
        json!({
            "policy": self.config.policy,
            "revision": self.revision,
            "protected_ip": self.config.access.map(|access| access.client_ip),
            "pending": self.pending.as_ref().map(|pending| json!({
                "policy": pending.config.policy,
                "protected_ip": pending.config.access.map(|access| access.client_ip),
                "expires_at": pending.expires_at,
                "remaining_seconds": pending.expires_at.saturating_sub(now),
            })),
            "bans": self.bans.iter().filter(|ban| ban.expires_at > now).collect::<Vec<_>>(),
        })
    }
}

#[derive(Default)]
pub(crate) struct Firewall {
    state: Option<State>,
    journal: Journal,
    recovering: bool,
    preview_deadline: Option<Instant>,
    attempts: Attempts,
}

#[derive(Clone, Copy)]
pub(crate) enum Action {
    Status,
    Stage,
    Confirm,
    Cancel,
    Unban,
}

enum Request {
    Status,
    Stage(FirewallPolicy, u32, FirewallAccess),
    Decide(u32, FirewallAccess, bool),
    Unban(IpAddr),
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: Action,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let request = match action {
        Action::Status => {
            validate::firewall_status_params(params)?;
            Request::Status
        }
        Action::Stage => {
            let (policy, revision, access) = validate::firewall_change_params(params)?;
            Request::Stage(policy, revision, access)
        }
        Action::Confirm | Action::Cancel => {
            let (revision, access) = validate::firewall_decision_params(params)?;
            Request::Decide(revision, access, matches!(action, Action::Confirm))
        }
        Action::Unban => Request::Unban(validate::firewall_unban_params(params)?),
    };
    let mut firewall = timeout_at(deadline, ops.firewall.lock())
        .await
        .map_err(|_| crate::operations::timed_out())?;
    let _writer = writer_lock(&ops.fs, deadline)
        .await
        .map_err(storage_error)?;
    firewall.settle(ops, unix_time(), Instant::now()).await?;
    if Instant::now() >= deadline {
        return Err(crate::operations::timed_out());
    }
    firewall
        .handle(ops, request, unix_time(), Instant::now(), deadline)
        .await
}

// Called by the root-owned Cloudflare refresh after nginx has verified the
// new fragment, while the caller holds the shared configuration lock.
pub(crate) async fn refresh_proxies(
    ops: &Operations,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    validate::firewall_status_params(params)?;
    let mut firewall = timeout_at(deadline, ops.firewall.lock())
        .await
        .map_err(|_| crate::operations::timed_out())?;
    let _writer = writer_lock(&ops.fs, deadline)
        .await
        .map_err(storage_error)?;
    firewall.settle(ops, unix_time(), Instant::now()).await?;
    check_deadline(Some(deadline))?;
    firewall
        .refresh_proxies(ops, unix_time(), Some(deadline))
        .await?;
    Ok(json!({}))
}

impl Firewall {
    async fn settle(
        &mut self,
        ops: &Operations,
        now: u64,
        tick: Instant,
    ) -> Result<(), ResponseError> {
        if self.state.is_none() {
            let (journal, state) = Journal::load(&ops.fs)?;
            self.journal = journal;
            self.recovering = state.is_some();
            self.state = Some(state.unwrap_or_default());
        }
        let state = self.state.as_ref().ok_or_else(uninitialized)?;
        let expired =
            state.pending.is_some() && self.preview_deadline.is_none_or(|end| end <= tick);
        if !self.recovering && !expired {
            return Ok(());
        }
        let next = confirmed(state.clone());
        self.preview_deadline = None;
        if self.recovering {
            let rules = rules::render(
                &next,
                now,
                None,
                ftp_ports_open(&ops.fs).map_err(storage_error)?,
                dns_package::firewall_address(&ops.fs).map_err(storage_error)?,
                &firewall_sources(&ops.fs).map_err(storage_error)?,
            );
            if !verify(ops.runner.as_ref(), &rules).await {
                install(ops.runner.as_ref(), &rules).await?;
            }
            self.state = Some(next);
            self.recovering = false;
        } else {
            self.change(ops, next, now, None, None).await?;
        }
        Ok(())
    }

    async fn handle(
        &mut self,
        ops: &Operations,
        request: Request,
        now: u64,
        tick: Instant,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let old = self.state.as_ref().ok_or_else(uninitialized)?;
        let mut next = old.clone();
        match request {
            Request::Status => return Ok(old.status(now)),
            Request::Stage(policy, revision, access) => {
                self.require_revision(revision)?;
                require_no_preview(old)?;
                let _config_lock = lock_proxy_config(&ops.fs)?;
                next.pending = Some(Pending {
                    config: Configuration::new(&ops.fs, policy, access),
                    expires_at: now + PREVIEW.as_secs(),
                });
                next.revision = old.revision.wrapping_add(1);
                self.change(ops, next, now, Some(tick), Some(deadline))
                    .await?;
            }
            Request::Decide(revision, access, confirm) => {
                self.require_revision(revision)?;
                let _config_lock = if confirm {
                    lock_proxy_config(&ops.fs)?
                } else {
                    None
                };
                let pending = next
                    .pending
                    .take()
                    .ok_or_else(|| conflict("There is no firewall change to review."))?;
                if confirm {
                    if pending
                        .config
                        .access
                        .is_none_or(|origin| origin.client_ip != access.client_ip)
                    {
                        return Err(conflict(
                            "Confirm the change from the same client IP that applied it.",
                        ));
                    }
                    let config = Configuration::new(&ops.fs, pending.config.policy, access);
                    if config.policy.enabled
                        && config.proxy_networks != pending.config.proxy_networks
                    {
                        return Err(conflict(
                            "Cloudflare IP ranges changed. Review the firewall again.",
                        ));
                    }
                    next.config = config;
                    next.bans.retain(|ban| !protected(&next.config, ban.ip));
                    if !next.config.policy.enabled || !next.config.policy.brute_force {
                        next.bans.clear();
                    }
                }
                next.revision = old.revision.wrapping_add(1);
                let deadline = if confirm {
                    let preview_end = self
                        .preview_deadline
                        .ok_or_else(|| conflict("The firewall review period has ended."))?;
                    deadline.min(preview_end)
                } else {
                    deadline
                };
                self.change(ops, next, now, None, Some(deadline)).await?;
            }
            Request::Unban(ip) => {
                require_no_preview(old)?;
                if !next
                    .bans
                    .iter()
                    .any(|ban| ban.ip == ip && ban.expires_at > now)
                {
                    return Err(ResponseError::new(
                        ErrorCode::NotFound,
                        "Temporary ban not found.",
                    ));
                }
                next.bans.retain(|ban| ban.ip != ip);
                self.change(ops, next, now, None, Some(deadline)).await?;
                self.attempts.clear(ip);
            }
        }
        Ok(self.state.as_ref().ok_or_else(uninitialized)?.status(now))
    }

    fn require_revision(&self, revision: u32) -> Result<(), ResponseError> {
        if self
            .state
            .as_ref()
            .is_some_and(|state| state.revision == revision)
        {
            return Ok(());
        }
        Err(conflict(
            "Firewall settings changed. Refresh and try again.",
        ))
    }

    async fn change(
        &mut self,
        ops: &Operations,
        mut next: State,
        now: u64,
        preview: Option<Instant>,
        deadline: Option<Instant>,
    ) -> Result<(), ResponseError> {
        let old = self.state.as_ref().ok_or_else(uninitialized)?;
        next.bans.retain(|ban| ban.expires_at > now);
        let rules = rules::render(
            &next,
            now,
            preview.map(|_| PREVIEW.as_secs()),
            ftp_ports_open(&ops.fs).map_err(storage_error)?,
            dns_package::firewall_address(&ops.fs).map_err(storage_error)?,
            &firewall_sources(&ops.fs).map_err(storage_error)?,
        );
        check(ops.runner.as_ref(), &rules).await?;
        check_deadline(deadline)?;
        let status = if preview.is_some() {
            Status::Previewing
        } else {
            Status::Applying
        };
        self.journal.begin(&ops.fs, &next, status)?;
        self.recovering = true;
        let result = async {
            check_deadline(deadline)?;
            apply(ops.runner.as_ref(), &rules).await?;
            if status == Status::Applying {
                check_deadline(deadline)?;
                self.journal.commit(&ops.fs, &next)?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            // Restore confirmed rules if a command or publication failed. A
            // failed recovery is retried by the watchdog; its intent is durable.
            self.preview_deadline = None;
            let previous = confirmed(old.clone());
            if let Err(rollback) = self.restore(ops, previous, unix_time()).await {
                tracing::warn!(
                    message = rollback.message,
                    "firewall rollback will be retried"
                );
            }
            return Err(error);
        }
        self.state = Some(next);
        self.recovering = false;
        self.preview_deadline = preview.map(|tick| tick + PREVIEW);
        Ok(())
    }

    async fn restore(
        &mut self,
        ops: &Operations,
        mut previous: State,
        now: u64,
    ) -> Result<(), ResponseError> {
        previous.bans.retain(|ban| ban.expires_at > now);
        install(
            ops.runner.as_ref(),
            &rules::render(
                &previous,
                now,
                None,
                ftp_ports_open(&ops.fs).map_err(storage_error)?,
                dns_package::firewall_address(&ops.fs).map_err(storage_error)?,
                &firewall_sources(&ops.fs).map_err(storage_error)?,
            ),
        )
        .await?;
        self.state = Some(previous);
        self.recovering = false;
        Ok(())
    }

    async fn sync_proxies(&mut self, ops: &Operations, now: u64) -> Result<(), ResponseError> {
        // nginx publishes its real-IP fragment before validating and reloading.
        // Wait for the writer to commit or restore it before trusting the ranges.
        let _config_lock = match ops.fs.lock_configuration_for_read() {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(storage_error(error)),
        };
        self.refresh_proxies(ops, now, None).await
    }

    async fn refresh_proxies(
        &mut self,
        ops: &Operations,
        now: u64,
        deadline: Option<Instant>,
    ) -> Result<(), ResponseError> {
        let old = self.state.as_ref().ok_or_else(uninitialized)?;
        let using_cloudflare =
            |config: &Configuration| config.policy.enabled && config.uses_cloudflare();
        let pending = old
            .pending
            .as_ref()
            .filter(|pending| using_cloudflare(&pending.config));
        if !using_cloudflare(&old.config) && pending.is_none() {
            return Ok(());
        }
        let networks = trusted_proxies(&ops.fs);
        let changed =
            |config: &Configuration| using_cloudflare(config) && config.proxy_networks != networks;
        let confirmed_changed = changed(&old.config);
        if !confirmed_changed && !pending.is_some_and(|pending| changed(&pending.config)) {
            return Ok(());
        }
        // An administrator must review the new rules after their proxy exceptions change.
        let mut next = confirmed(old.clone());
        if confirmed_changed {
            next.config.cloudflare = true;
            next.config.proxy_networks = networks;
            let config = &next.config;
            next.bans.retain(|ban| !protected(config, ban.ip));
        }
        self.change(ops, next, now, None, deadline).await
    }

    async fn observe(
        &mut self,
        ops: &Operations,
        events: Vec<Event>,
        now: u64,
        tick: Instant,
    ) -> Result<(), ResponseError> {
        let old = self.state.as_ref().ok_or_else(uninitialized)?;
        if !monitoring(old) || self.recovering {
            return Ok(());
        }
        let mut next = old.clone();
        next.bans.retain(|ban| ban.expires_at > now);
        let existing = next.bans.len();
        let trusted = if events
            .iter()
            .any(|event| matches!(event.source, Source::Panel | Source::Nginx))
        {
            trusted_proxies(&ops.fs)
        } else {
            Vec::new()
        };
        let mut attempts = self.attempts.clone();
        attempts.prune(tick);
        for event in events {
            let Event { ip, source, .. } = event;
            if next.bans.len() == MAX_BANS
                || next.bans.iter().any(|ban| ban.ip == ip)
                || protected(&next.config, ip)
                || trusted.iter().any(|net| logs::matches_network(ip, net))
            {
                continue;
            }
            if attempts.record(event, tick) {
                next.bans.push(Ban {
                    ip,
                    source,
                    expires_at: now + BAN_SECONDS,
                });
            }
        }
        if next.bans.len() != existing {
            self.change(ops, next, now, None, None).await?;
        }
        self.attempts = attempts;
        Ok(())
    }
}

fn confirmed(mut state: State) -> State {
    if state.pending.take().is_some() {
        state.revision = state.revision.wrapping_add(1);
    }
    state
}

pub(crate) fn boot_restore_issue(fs: &FsRoot) -> Option<ServiceRecoveryError> {
    fs.open_trusted_file(Path::new(BOOT_RESTORE_FAILURE), 0o022)
        .ok()?;
    let message = "firewall boot restore failed";
    tracing::warn!("{message}");
    Some(ServiceRecoveryError {
        service: "lpanel-panel-firewall.service".into(),
        message: message.into(),
    })
}

pub(crate) async fn restore_smtp_network(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
) -> io::Result<()> {
    let mut passwd = String::new();
    fs.open_trusted_file(Path::new("/etc/passwd"), 0o022)?
        .take(4 * 1024 * 1024)
        .read_to_string(&mut passwd)?;
    let mut trusted = BTreeSet::from([0]);
    let mut local_uids = BTreeSet::new();
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let name = fields.next();
        if let Some(uid) = fields.nth(1).and_then(|uid| uid.parse::<u32>().ok()) {
            if matches!(name, Some("lpanel" | "postfix" | "lpanel-account")) {
                trusted.insert(uid);
            }
            local_uids.insert(uid);
        }
    }
    let portal_uid = crate::account::ACCOUNT_PORTAL_WORKER_UID;
    if crate::account::account_portal_installed(fs) {
        if !local_uids.contains(&portal_uid)
            && !crate::account::account_portal_worker_has_subuid_conflict(fs).unwrap_or(true)
        {
            trusted.insert(portal_uid);
        } else if !trusted.contains(&portal_uid) {
            tracing::warn!(
                uid = portal_uid,
                "account portal SMTP UID overlaps a host login or subordinate UID grant"
            );
        }
    }
    let relays = local_uids
        .into_iter()
        .map(|uid| {
            format!(
                "{} . {uid}",
                crate::hosted_runtime::network::submission_source(uid)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let prefix = crate::hosted_runtime::network::SMTP_RELAY_PREFIX;
    let trusted = trusted
        .into_iter()
        .map(|uid| uid.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let rules = format!(
        "add table inet lpanel_smtp_local\n         delete table inet lpanel_smtp_local\n         table inet lpanel_smtp_local {{\n           set relay_uids {{ typeof ip6 saddr . meta skuid; elements = {{ {relays} }}; }}\n           chain output {{\n             type filter hook output priority filter; policy accept;\n             oifname \"lo\" tcp dport 25 meta skuid != {{ {trusted} }} reject with tcp reset\n             ip saddr 127.255.0.0/16 tcp dport {{ 465, 587 }} meta skuid != 0 reject with tcp reset\n             ip6 saddr {prefix} tcp dport {{ 465, 587 }} ip6 saddr . meta skuid != @relay_uids reject with tcp reset\n           }}\n         }}\n"
    );
    for args in [&["-c", "-f", "-"][..], &["-f", "-"][..]] {
        let output = runner
            .run(
                &nft()
                    .args(args.iter().copied())
                    .input(zeroize::Zeroizing::new(rules.as_bytes().to_vec())),
            )
            .await?;
        if !output.status.success() {
            return Err(io::Error::other(
                "could not install local SMTP socket restrictions",
            ));
        }
    }
    let route = Command::new("/usr/sbin/ip", Duration::from_secs(3))
        .args([
            "-6",
            "route",
            "replace",
            "local",
            crate::hosted_runtime::network::SMTP_RELAY_PREFIX,
            "dev",
            "lo",
        ])
        .clear_environment();
    if !runner
        .run(&route)
        .await
        .is_ok_and(|output| output.status.success())
    {
        tracing::warn!("could not install the IPv6 route for per-account SMTP relay connections");
    }
    Ok(())
}

pub(crate) async fn restore_at_boot(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    now: u64,
) -> io::Result<()> {
    let (mysql_bind, mysql_sources) = crate::database::remote::ingress(fs)?;
    if mysql_bind.is_some() {
        set_mysql_ingress(runner, mysql_bind, &mysql_sources)
            .await
            .map_err(response_io)?;
    }
    let state = Journal::load(fs).map_err(response_io)?.1;
    if state.is_some() || crate::ftp::enabled(fs)? {
        // The FTP slice has not started yet. Keep its ports closed until the
        // agent installs and verifies the socket filter for the live slice.
        let rules = rules::render(
            &state.unwrap_or_default(),
            now,
            None,
            false,
            dns_package::firewall_address(fs)?,
            &mysql_sources,
        );
        check(runner, &rules).await.map_err(response_io)?;
        // nft acknowledges the entire transaction. A separate read can fail
        // after that commit, when it is too late to leave the old table intact.
        apply_batch(runner, &rules).await.map_err(response_io)?;
    }
    Ok(())
}

pub(crate) fn ftp_ports_open(fs: &FsRoot) -> io::Result<bool> {
    match fs.open_trusted_file(Path::new(FTP_PORTS_OPEN), 0o077) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) async fn writer_lock(
    fs: &FsRoot,
    deadline: Instant,
) -> io::Result<nix::fcntl::Flock<std::fs::File>> {
    loop {
        match state::lock(fs) {
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            result => return result,
        }
    }
}

// The DNS transaction holds the firewall writer lock through its config
// commit. Update just the listener chain so an active preview stays intact.
pub(crate) async fn set_dns_ports(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    address: Option<IpAddr>,
) -> Result<(), ResponseError> {
    let Some(state) = Journal::load(fs)?.1 else {
        return Ok(());
    };
    let chain = ["inet", rules::TABLE, rules::DNS];
    let list = || nft().args(["list", "chain"]).args(chain);
    let current = runner.run(&list()).await.map_err(storage_error)?;
    if !current.status.success() {
        // Bring forward a firewall table from a release without this chain.
        // Such a table can only hold the old agent's confirmed policy.
        return install(
            runner,
            &rules::render(
                &confirmed(state),
                unix_time(),
                None,
                ftp_ports_open(fs).map_err(storage_error)?,
                address,
                &firewall_sources(fs).map_err(storage_error)?,
            ),
        )
        .await;
    }
    let rule = rules::dns_rule(address);
    let name = chain.join(" ");
    let marker = address.map_or_else(
        || "Lpanel DNS closed".to_owned(),
        |ip| format!("Lpanel DNS {ip}"),
    );
    let rendered = rules::Rules {
        batch: format!("flush chain {name}\nadd rule {name} {rule} comment \"{marker}\"\n"),
        marker,
    };
    check(runner, &rendered).await?;
    apply_batch(runner, &rendered).await?;
    let output = runner.run(&list()).await.map_err(storage_error)?;
    if output.status.success() && String::from_utf8_lossy(&output.stdout).contains(&rendered.marker)
    {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "Could not verify the live DNS firewall rules.",
        ))
    }
}

pub(crate) async fn set_mysql_ports(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    bind: Option<IpAddr>,
    sources: &BTreeSet<MysqlSource>,
) -> Result<(), ResponseError> {
    set_host_mysql_ports(fs, runner, sources).await?;
    set_mysql_ingress(runner, bind, sources).await
}

pub(crate) async fn set_host_mysql_ports(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    sources: &BTreeSet<MysqlSource>,
) -> Result<(), ResponseError> {
    let Some(state) = Journal::load(fs)?.1 else {
        return Ok(());
    };
    let chain = ["inet", rules::TABLE, rules::MYSQL];
    let list = || nft().args(["list", "chain"]).args(chain);
    let output = runner.run(&list()).await.map_err(storage_error)?;
    let (entries, marker) = rules::mysql_rules(sources);
    if output.status.success() {
        let name = chain.join(" ");
        let mut batch = format!("flush chain {name}\n");
        for rule in entries {
            batch.push_str(&format!("add rule {name} {rule}\n"));
        }
        let rendered = rules::Rules {
            batch,
            marker: marker.clone(),
        };
        check(runner, &rendered).await?;
        apply_batch(runner, &rendered).await?;
    } else {
        install(
            runner,
            &rules::render(
                &confirmed(state),
                unix_time(),
                None,
                ftp_ports_open(fs).map_err(storage_error)?,
                dns_package::firewall_address(fs).map_err(storage_error)?,
                sources,
            ),
        )
        .await?;
    }
    let output = runner.run(&list()).await.map_err(storage_error)?;
    if output.status.success() && String::from_utf8_lossy(&output.stdout).contains(&marker) {
        Ok(())
    } else {
        Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "Could not verify the live MySQL firewall rules.",
        ))
    }
}

pub(crate) async fn set_mysql_ingress(
    runner: &dyn CommandRunner,
    bind: Option<IpAddr>,
    sources: &BTreeSet<MysqlSource>,
) -> Result<(), ResponseError> {
    let rules = rules::mysql_ingress(bind, sources);
    check(runner, &rules).await?;
    apply_batch(runner, &rules).await?;
    verify_mysql_ingress(runner, bind, sources).await
}

#[cfg(test)]
pub(crate) fn test_mysql_ingress_listing(bind: Option<IpAddr>) -> String {
    rules::mysql_ingress(bind, &BTreeSet::new()).batch
}

pub(crate) async fn verify_mysql_ingress(
    runner: &dyn CommandRunner,
    bind: Option<IpAddr>,
    sources: &BTreeSet<MysqlSource>,
) -> Result<(), ResponseError> {
    let rules = rules::mysql_ingress(bind, sources);
    let command = if bind.is_some() {
        nft().args(["list", "table", "inet", rules::MYSQL_INGRESS])
    } else {
        nft().args(["list", "tables", "inet"])
    };
    let output = runner.run(&command).await.map_err(storage_error)?;
    let text = String::from_utf8_lossy(&output.stdout);
    let verified = match bind {
        Some(bind) => {
            let (entries, _) = rules::mysql_rules(sources);
            let lines: Vec<_> = text.lines().map(str::trim).collect();
            let selector = format!("daddr {bind} tcp dport 3306 jump {}", rules::MYSQL);
            let comment = format!(r#"comment "{}""#, rules.marker);
            let chain = format!("chain {} {{", rules::MYSQL);
            lines
                .iter()
                .any(|line| line.contains(&selector) && line.ends_with(&comment))
                && lines
                    .iter()
                    .any(|line| line.starts_with("type filter hook input "))
                && lines
                    .iter()
                    .position(|line| *line == chain)
                    .is_some_and(|index| {
                        lines
                            .get(index + 1..index + 1 + entries.len())
                            .is_some_and(|live| {
                                live.iter().copied().eq(entries.iter().map(String::as_str))
                            })
                            && lines.get(index + 1 + entries.len()) == Some(&"}")
                    })
        }
        None => !text
            .lines()
            .any(|line| line == format!("table inet {}", rules::MYSQL_INGRESS)),
    };
    if !output.status.success()
        || output.stdout.len() == crate::command::MAX_CAPTURE_BYTES
        || !verified
    {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "Could not verify the remote MySQL ingress rules.",
        ));
    }
    Ok(())
}

pub(crate) fn ftps_firewall_issue(fs: &FsRoot) -> Option<ServiceRecoveryError> {
    fs.open_trusted_file(Path::new(FTP_FIREWALL_FAILURE), 0o077)
        .ok()?;
    Some(ServiceRecoveryError {
        service: crate::ftp::UNIT.into(),
        message: FTP_FIREWALL_MESSAGE.into(),
    })
}

fn remove_ftp_marker(fs: &FsRoot, path: &str) -> io::Result<()> {
    match fs.remove_file(Path::new(path)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

async fn ftps_chain(runner: &dyn CommandRunner) -> io::Result<Option<String>> {
    let output = runner
        .run(&nft().args([
            "--numeric",
            "list",
            "chain",
            "inet",
            rules::TABLE,
            rules::FTPS,
        ]))
        .await?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned()))
}

// Called under the configuration transaction lock. Only replace the listener
// chain on an initialized firewall, so previews and conntrack counters survive.
pub(crate) async fn refresh_ftp(fs: &FsRoot, runner: &dyn CommandRunner) -> io::Result<()> {
    let _writer = writer_lock(fs, Instant::now() + Duration::from_secs(8)).await?;
    let desired = crate::ftp::enabled(fs)?;
    if ftps_chain(runner).await?.is_none() {
        let state = Journal::load(fs).map_err(response_io)?.1;
        if !desired && state.is_none() {
            return remove_ftp_marker(fs, FTP_PORTS_OPEN);
        }
        // Initialize the chain or migrate a table written by the old agent.
        // Across agent starts the journal owns only the confirmed policy.
        install(
            runner,
            &rules::render(
                &state.map(confirmed).unwrap_or_default(),
                unix_time(),
                None,
                false,
                dns_package::firewall_address(fs)?,
                &firewall_sources(fs)?,
            ),
        )
        .await
        .map_err(response_io)?;
    }
    if !desired {
        remove_ftp_marker(fs, FTP_PORTS_OPEN)?;
        return replace_ftps_chain(runner, false).await;
    }

    let result = async {
        crate::ftp::ports::verify_tenant_policy(fs, runner).await?;
        config_txn::run(
            runner,
            &Command::new("/usr/bin/systemctl", Duration::from_secs(5))
                .args(["start", crate::ftp::SLICE]),
            "start the dedicated FTPS slice",
        )
        .await
        .map_err(io::Error::other)?;
        replace_ftps_chain(runner, true).await?;
        fs.write_atomic(FTP_PORTS_OPEN, b"1\n", 0o600, crate::site::agent_owner())?;
        remove_ftp_marker(fs, FTP_FIREWALL_FAILURE)
    }
    .await;
    if let Err(error) = result {
        tracing::warn!(%error, "{FTP_FIREWALL_MESSAGE}");
        remove_ftp_marker(fs, FTP_PORTS_OPEN)?;
        replace_ftps_chain(runner, false).await?;
        fs.write_atomic(
            FTP_FIREWALL_FAILURE,
            b"1\n",
            0o600,
            crate::site::agent_owner(),
        )?;
        return Err(io::Error::other(FTP_FIREWALL_MESSAGE));
    }
    Ok(())
}

async fn replace_ftps_chain(runner: &dyn CommandRunner, open: bool) -> io::Result<()> {
    use std::fmt::Write as _;

    let chain = format!("inet {} {}", rules::TABLE, rules::FTPS);
    let mut rendered = String::new();
    rules::ftp_rules(&mut rendered, "", open);
    let mut batch = format!("flush chain {chain}\n");
    for rule in rendered.lines() {
        let _ = writeln!(batch, "add rule {chain} {rule}");
    }
    let command = |args: &[&str]| {
        nft()
            .args(args.iter().copied())
            .input(Zeroizing::new(batch.as_bytes().to_vec()))
    };
    config_txn::run(
        runner,
        &command(&["--check", "--file", "-"]),
        "validate FTPS socket rules",
    )
    .await
    .map_err(io::Error::other)?;
    config_txn::run(
        runner,
        &command(&["--file", "-"]).wait_for_exit_on_failure(),
        "apply FTPS socket rules",
    )
    .await
    .map_err(io::Error::other)?;
    if ftps_chain(runner)
        .await?
        .is_some_and(|rules| rules.contains(rules::ftp_verdict_marker(open)))
    {
        Ok(())
    } else {
        Err(io::Error::other(
            "could not verify the live FTPS socket rules",
        ))
    }
}

fn response_io(error: ResponseError) -> io::Error {
    io::Error::other(error.message)
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), ResponseError> {
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(crate::operations::timed_out());
    }
    Ok(())
}

fn trusted_proxies(fs: &FsRoot) -> Vec<String> {
    const LIMIT: u64 = 64 * 1024;
    let Ok(file) = fs.open_trusted_file(Path::new(NGINX_REAL_IP), 0o022) else {
        return Vec::new();
    };
    let mut content = String::new();
    if file.take(LIMIT + 1).read_to_string(&mut content).is_err() || content.len() as u64 > LIMIT {
        return Vec::new();
    }
    // Read the effective, root-owned vhost fragment. The downloadable cache
    // lives under an API-owned directory and may differ from nginx's config.
    content
        .lines()
        .filter_map(|line| line.strip_prefix("set_real_ip_from "))
        .filter_map(|line| line.strip_suffix(';'))
        .filter_map(|net| validate::firewall_network(net).ok())
        .collect()
}

fn lock_proxy_config(
    fs: &FsRoot,
) -> Result<Option<nix::fcntl::Flock<std::fs::File>>, ResponseError> {
    fs.lock_configuration_for_read().map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            conflict("System configuration is being changed. Try again shortly.")
        } else {
            storage_error(error)
        }
    })
}

fn protected(config: &Configuration, ip: IpAddr) -> bool {
    ip.is_loopback()
        || config.access.is_some_and(|access| {
            access.client_ip == ip || (!config.uses_cloudflare() && access.ingress_ip == ip)
        })
        || config
            .policy
            .allow
            .iter()
            .any(|entry| logs::matches_network(ip, entry))
        || config
            .proxy_networks
            .iter()
            .any(|entry| logs::matches_network(ip, entry))
}

fn require_no_preview(state: &State) -> Result<(), ResponseError> {
    if state.pending.is_some() {
        return Err(conflict(
            "Confirm or roll back the pending firewall change first.",
        ));
    }
    Ok(())
}

fn monitoring(state: &State) -> bool {
    state.config.policy.enabled && state.config.policy.brute_force && state.pending.is_none()
}

pub(crate) fn submission_ports_allowed(fs: &FsRoot) -> Result<bool, ResponseError> {
    let (_, saved) = Journal::load(fs)?;
    let allowed = |policy: &FirewallPolicy| {
        !policy.enabled
            || !policy.default_drop
            || [465, 587]
                .iter()
                .all(|port| policy.tcp_ports.contains(port))
    };
    Ok(saved.is_none_or(|state| {
        allowed(&state.config.policy)
            && state
                .pending
                .as_ref()
                .is_none_or(|pending| allowed(&pending.config.policy))
    }))
}

pub(crate) async fn watch(ops: &Operations) {
    let mut logs = logs::Logs::new(unix_time());
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut next_poll = Instant::now();
    loop {
        let tick = interval.tick().await;
        let mut firewall = ops.firewall.lock().await;
        let Ok(_writer) = state::lock(&ops.fs) else {
            continue;
        };
        let enabled = match firewall.settle(ops, unix_time(), Instant::now()).await {
            Ok(()) => {
                if let Err(error) = firewall.sync_proxies(ops, unix_time()).await {
                    tracing::warn!(
                        message = error.message,
                        "could not refresh firewall proxy ranges"
                    );
                }
                !firewall.recovering && firewall.state.as_ref().is_some_and(monitoring)
            }
            Err(error) => {
                tracing::warn!(message = error.message, "firewall recovery is pending");
                false
            }
        };
        if !enabled {
            next_poll = tick;
        } else if tick >= next_poll {
            let mut page = logs.clone();
            let (events, full) = page.poll(ops.runner.as_ref(), unix_time()).await;
            next_poll = if full { tick } else { tick + POLL };
            match firewall
                .observe(ops, events, unix_time(), Instant::now())
                .await
            {
                Ok(()) => logs = page,
                Err(error) => {
                    tracing::warn!(
                        message = error.message,
                        "could not install temporary firewall bans"
                    );
                }
            }
        }
    }
}

pub(crate) async fn remove(
    fs: &FsRoot,
    runner: &dyn CommandRunner,
    restore_on_error: bool,
) -> io::Result<()> {
    let state = if restore_on_error {
        Journal::load(fs).map_err(response_io)?.1
    } else {
        None
    };
    // The uninstall runner stops the agent before removing its table.
    let batch = format!("add table inet {0}\ndelete table inet {0}\n", rules::TABLE);
    let command = |args: &[&str]| {
        nft()
            .args(args.iter().copied())
            .input(Zeroizing::new(batch.as_bytes().to_vec()))
    };
    config_txn::run(
        runner,
        &command(&["--check", "--file", "-"]),
        "firewall removal validation",
    )
    .await
    .map_err(io::Error::other)?;
    let result = async {
        config_txn::run(
            runner,
            &command(&["--file", "-"]).wait_for_exit_on_failure(),
            "firewall removal",
        )
        .await
        .map_err(io::Error::other)?;
        verify_removed(runner).await
    }
    .await;
    if result.is_err()
        && let Some(state) = state
        && let Err(error) = install(
            runner,
            &rules::render(
                &state,
                unix_time(),
                None,
                ftp_ports_open(fs)?,
                dns_package::firewall_address(fs)?,
                &firewall_sources(fs)?,
            ),
        )
        .await
    {
        tracing::error!(
            message = error.message,
            "could not restore the confirmed firewall after failed removal"
        );
    }
    result
}

async fn verify_removed(runner: &dyn CommandRunner) -> io::Result<()> {
    let output = runner.run(&nft().args(["list", "tables", "inet"])).await?;
    let table = format!("table inet {}", rules::TABLE);
    if !output.status.success()
        || output.stdout.len() == crate::command::MAX_CAPTURE_BYTES
        || String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.trim() == table)
    {
        return Err(io::Error::other(
            "could not verify removal of the panel firewall",
        ));
    }
    Ok(())
}

pub(crate) fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn check(runner: &dyn CommandRunner, rules: &rules::Rules) -> Result<(), ResponseError> {
    let command = nft()
        .args(["--check", "--file", "-"])
        .input(Zeroizing::new(rules.batch.as_bytes().to_vec()));
    config_txn::run(runner, &command, "firewall validation")
        .await
        .map_err(|error| {
            nft_error(
                ErrorCode::ConfigTestFailed,
                "nftables rejected the firewall rules.",
                error,
            )
        })
}

async fn apply(runner: &dyn CommandRunner, rules: &rules::Rules) -> Result<(), ResponseError> {
    apply_batch(runner, rules).await?;
    if verify(runner, rules).await {
        return Ok(());
    }
    Err(ResponseError::new(
        ErrorCode::CommandFailed,
        "Could not verify the active firewall rules.",
    ))
}

async fn apply_batch(
    runner: &dyn CommandRunner,
    rules: &rules::Rules,
) -> Result<(), ResponseError> {
    let command = nft()
        .wait_for_exit_on_failure()
        .args(["--file", "-"])
        .input(Zeroizing::new(rules.batch.as_bytes().to_vec()));
    config_txn::run(runner, &command, "firewall apply")
        .await
        .map_err(|error| {
            nft_error(
                ErrorCode::CommandFailed,
                "Could not apply the firewall rules.",
                error,
            )
        })
}

async fn verify(runner: &dyn CommandRunner, rules: &rules::Rules) -> bool {
    let command = nft().args(["list", "chain", "inet", rules::TABLE, "input"]);
    runner.run(&command).await.is_ok_and(|output| {
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains(&rules.marker)
    })
}

async fn install(runner: &dyn CommandRunner, rendered: &rules::Rules) -> Result<(), ResponseError> {
    check(runner, rendered).await?;
    apply(runner, rendered).await
}

fn nft() -> Command {
    Command::new(NFT, Duration::from_secs(3)).clear_environment()
}

fn storage_error(error: impl std::fmt::Display) -> ResponseError {
    tracing::warn!(%error, "firewall state I/O failed");
    ResponseError::new(
        ErrorCode::Internal,
        "Could not read or write firewall state.",
    )
}

fn nft_error(code: ErrorCode, message: &str, error: impl std::fmt::Display) -> ResponseError {
    tracing::warn!(%error, "nftables command failed");
    ResponseError::new(code, message)
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}
fn uninitialized() -> ResponseError {
    ResponseError::new(ErrorCode::Internal, "Firewall state is unavailable.")
}

#[cfg(test)]
mod tests;
