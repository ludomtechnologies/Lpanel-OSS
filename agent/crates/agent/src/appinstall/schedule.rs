pub(super) mod laravel_units;

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    process::Output,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use lpanel_proto::{ErrorCode, ResponseError};
use nix::fcntl::Flock;
use tokio::{
    task::JoinSet,
    time::{Instant, timeout_at},
};

use super::{
    Pending, ScopedCommand, fs_error, laravel,
    state::{self, Installed},
    wordpress,
};
use crate::{
    account::config_error,
    command::RealRunner,
    config_txn::stop_transient_unit,
    fs_root::{FsRoot, SiteDocroot, appinstall::app_root},
    operations::{Operations, ServiceState, timed_out, transient_service_state},
    site,
};

const DIRECTORY: &str = "/var/lib/lpanel-agent/app-cron";
const LEGACY_CURSOR: &str = "/var/lib/lpanel-agent/app-cron/next-minute";
const CONCURRENCY: usize = 8;
const SCOPE_START_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_millis(50);
const LARAVEL_RETRY_DELAY: Duration = Duration::from_millis(250);

type Checkpoint = HashMap<String, [Option<u64>; 4]>;

pub(super) fn current_minute() -> Result<u64, ResponseError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| fs_error(io::Error::other(error)))?
        .as_secs()
        / 60)
}

pub(crate) async fn tick(fs: FsRoot) -> Result<(), ResponseError> {
    let ops = Operations::new(fs, Arc::new(RealRunner), Default::default());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| fs_error(io::Error::other(error)))?;
    let until_next_minute = Duration::from_secs(60)
        - (Duration::from_secs(now.as_secs() % 60)
            + Duration::from_nanos(now.subsec_nanos().into()));
    // Leave time for the oneshot to exit before the next calendar event.
    let launch_window = until_next_minute.saturating_sub(Duration::from_secs(1));
    tick_before(&ops, now.as_secs() / 60, Instant::now() + launch_window).await
}

#[cfg(test)]
pub(super) async fn tick_at(ops: &Operations, now: u64) -> Result<(), ResponseError> {
    tick_with_budget(ops, now, Duration::from_secs(10)).await
}

#[cfg(test)]
pub(super) async fn tick_with_budget(
    ops: &Operations,
    now: u64,
    budget: Duration,
) -> Result<(), ResponseError> {
    tick_before(ops, now, Instant::now() + budget).await
}

async fn tick_before(ops: &Operations, now: u64, launch_by: Instant) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let _tick = match fs.lock_app_schedule(Path::new(DIRECTORY)) {
        Ok(lock) => lock,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
        Err(error) => return Err(fs_error(error)),
    };
    dispatch_due(ops, now, launch_by).await
}

async fn dispatch_due(ops: &Operations, now: u64, launch_by: Instant) -> Result<(), ResponseError> {
    let fs = &ops.fs;
    let schedules = loop {
        match fs.lock_configuration_for_schedule() {
            Ok(_lock) => break schedules_by_site(fs)?,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= launch_by {
                    tracing::warn!("app schedules deferred while the configuration lock is busy");
                    return Ok(());
                }
                wait_for_launch(launch_by).await;
            }
            Err(error) => return Err(fs_error(error)),
        }
    };
    let legacy = legacy_cursor(fs)?;
    let mut ready = Vec::new();
    for ((user, domain), apps) in schedules {
        match SiteJobs::plan(fs, user, domain, &apps, now, legacy) {
            Ok(site) if !site.due.is_empty() => ready.push(site),
            Ok(_) => (),
            Err(error) => tracing::warn!(error = %error.message, "cannot plan app schedules"),
        }
    }
    ready.sort_by_key(SiteJobs::last_run);
    let mut ready = VecDeque::from(ready);
    let mut running = JoinSet::new();
    let mut unsettled_slots = 0;

    // Each site has one slot. Give waiting sites a turn before returning
    // to a site with additional jobs, and start with the longest waiting.
    loop {
        while running.len() + unsettled_slots < CONCURRENCY && Instant::now() < launch_by {
            let Some(site) = ready.pop_front() else {
                break;
            };
            let ops = ops.clone();
            running.spawn(async move {
                let mut unsettled = false;
                let next = site.run_next(&ops, launch_by, &mut unsettled).await;
                (next, unsettled)
            });
        }
        match running.join_next().await {
            Some(Ok((result, unsettled))) => {
                unsettled_slots += usize::from(unsettled);
                match result {
                    Ok(Some(site)) => ready.push_back(site),
                    Ok(None) => (),
                    Err(error) => {
                        tracing::warn!(error = %error.message, "app schedule worker failed")
                    }
                }
            }
            Some(Err(error)) => {
                unsettled_slots += 1;
                tracing::warn!(%error, "app schedule worker failed");
            }
            None => break,
        }
    }
    Ok(())
}

type Sites = BTreeMap<(String, String), Vec<Arc<Installed>>>;

fn schedules_by_site(fs: &FsRoot) -> Result<Sites, ResponseError> {
    let mut sites = Sites::new();
    for directory in state::manifest_directories(fs)? {
        for app in read_schedules(fs, &directory) {
            sites
                .entry((app.user.clone(), app.domain.clone()))
                .or_default()
                .push(app);
        }
    }
    Ok(sites)
}

fn read_schedules(fs: &FsRoot, directory: &Path) -> Vec<Arc<Installed>> {
    let paths = match state::records(fs, directory) {
        Ok(paths) => paths,
        Err(error) => {
            tracing::warn!(path = %directory.display(), error = %error.message, "cannot list app schedules");
            return Vec::new();
        }
    };
    paths.into_iter().filter_map(|path| match state::read(fs, &path) {
        Ok(Some(app)) if !app.cron.is_empty()
            || app.wordpress.as_ref().is_some_and(|wordpress| wordpress.schedule.is_some()) => Some(Arc::new(app)),
        Ok(_) => None,
        Err(error) => {
            tracing::warn!(path = %path.display(), error = %error.message, "cannot read app schedule");
            None
        }
    }).collect()
}

struct Due {
    app: Arc<Installed>,
    index: usize,
    minute: u64,
}

enum Launch {
    Attempted,
    Stale,
    Changed(Vec<Arc<Installed>>),
    Deferred,
}

pub(super) struct SiteJobs {
    user: String,
    domain: String,
    now: u64,
    legacy: Option<u64>,
    checkpoint: Checkpoint,
    due: VecDeque<Due>,
}

impl SiteJobs {
    pub(super) fn plan(
        fs: &FsRoot,
        user: String,
        domain: String,
        apps: &[Arc<Installed>],
        now: u64,
        legacy: Option<u64>,
    ) -> Result<Self, ResponseError> {
        let mut checkpoint = read_checkpoint(fs, &user, &domain)?;
        let installed: HashSet<_> = apps.iter().map(|app| &app.id).collect();
        checkpoint.retain(|id, _| installed.contains(id));
        let mut due = Vec::new();
        for app in apps {
            let attempts = checkpoint.entry(app.id.clone()).or_default();
            if let Some((schedule, first)) = app
                .wordpress
                .as_ref()
                .and_then(|wordpress| wordpress.schedule)
                .zip(app.scheduled_from)
            {
                if let Some(elapsed) = now.checked_sub(first) {
                    let minute = now - elapsed % wordpress::interval(schedule);
                    if attempts[0].is_none_or(|last| minute > last) {
                        due.push(Due {
                            app: app.clone(),
                            index: 0,
                            minute,
                        });
                    }
                }
                continue;
            }
            let first = match (app.scheduled_from, legacy) {
                (Some(first), Some(cursor)) => first.max(cursor),
                (Some(first), None) | (None, Some(first)) => first,
                // Older manifests without a start minute can run the latest due occurrence.
                (None, None) => 0,
            };
            for (index, cron) in app.cron.iter().enumerate() {
                if laravel::legacy_queue(&cron.argv) {
                    continue;
                }
                let interval = u64::from(cron.every_minutes);
                let minute = now - now % interval;
                if minute >= first && attempts[index].is_none_or(|last| minute > last) {
                    due.push(Due {
                        app: app.clone(),
                        index,
                        minute,
                    });
                }
            }
        }
        // Coalesce missed occurrences to the latest due minute for each job.
        due.sort_by(|left, right| {
            let priority = |job: &Due| (checkpoint[&job.app.id][job.index], job.index);
            priority(left)
                .cmp(&priority(right))
                .then_with(|| left.app.id.cmp(&right.app.id))
        });
        Ok(Self {
            user,
            domain,
            now,
            legacy,
            checkpoint,
            due: due.into(),
        })
    }

    fn last_run(&self) -> Option<u64> {
        self.checkpoint.values().flatten().flatten().copied().max()
    }

    pub(super) async fn run_next(
        mut self,
        ops: &Operations,
        launch_by: Instant,
        unsettled: &mut bool,
    ) -> Result<Option<Self>, ResponseError> {
        let Some(job) = self.due.pop_front() else {
            return Ok(None);
        };
        let laravel = job
            .app
            .cron
            .get(job.index)
            .is_some_and(|cron| laravel::is_schedule(&cron.argv));
        let launch = run_job(ops, &job, laravel, launch_by, unsettled).await.inspect_err(|error| {
            tracing::warn!(user = %self.user, domain = %self.domain, error = %error.message, "cannot launch app schedule");
        });
        let launch = match launch {
            Ok(launch) => launch,
            Err(_) if laravel => Launch::Stale,
            Err(error) => return Err(error),
        };
        match launch {
            Launch::Attempted => {
                self.checkpoint.entry(job.app.id.clone()).or_default()[job.index] =
                    Some(job.minute);
                let bytes =
                    serde_json::to_vec(&self.checkpoint).map_err(|error| fs_error(error.into()))?;
                ops.fs
                    .write_atomic(
                        checkpoint_path(&self.user, &self.domain),
                        &bytes,
                        0o600,
                        site::agent_owner(),
                    )
                    .map_err(fs_error)?;
            }
            Launch::Stale => (),
            Launch::Changed(apps) => {
                self = Self::plan(
                    &ops.fs,
                    self.user,
                    self.domain,
                    &apps,
                    self.now,
                    self.legacy,
                )?;
            }
            Launch::Deferred => {
                if laravel {
                    // Give other due jobs a turn while this Laravel schedule is active.
                    self.due.push_back(job);
                    tokio::time::sleep_until(launch_by.min(Instant::now() + LARAVEL_RETRY_DELAY))
                        .await;
                } else {
                    self.due.push_front(job);
                    wait_for_launch(launch_by).await;
                }
            }
        }
        Ok((!self.due.is_empty()).then_some(self))
    }
}

async fn wait_for_launch(deadline: Instant) {
    tokio::time::sleep_until(deadline.min(Instant::now() + RETRY_DELAY)).await;
}

fn legacy_cursor(fs: &FsRoot) -> Result<Option<u64>, ResponseError> {
    let file = match fs.open_trusted_file(Path::new(LEGACY_CURSOR), 0o077) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(fs_error(error)),
    };
    let mut contents = String::new();
    file.take(21)
        .read_to_string(&mut contents)
        .map_err(fs_error)?;
    contents
        .parse()
        .map(Some)
        .map_err(|error| fs_error(io::Error::other(error)))
}

fn account_dir(user: &str) -> PathBuf {
    Path::new(DIRECTORY).join("accounts").join(user)
}

fn checkpoint_path(user: &str, domain: &str) -> PathBuf {
    account_dir(user).join(format!("{}.json", state::site_key(user, domain)))
}

fn read_checkpoint(fs: &FsRoot, user: &str, domain: &str) -> Result<Checkpoint, ResponseError> {
    for path in [
        checkpoint_path(user, domain),
        account_dir(user).join("checkpoint.json"),
    ] {
        match fs.open_trusted_file(&path, 0o077) {
            Ok(file) => {
                return serde_json::from_reader(file).map_err(|error| fs_error(error.into()));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(fs_error(error)),
        }
    }
    Ok(Checkpoint::new())
}

pub(crate) struct ScheduleAccountLock {
    _intent: Flock<File>,
    _launches: Flock<File>,
}

// An exclusive intent lock excludes new launches while a lifecycle operation
// waits for any launcher that already holds the shared account lock.
pub(crate) async fn lock_schedule_account(
    ops: &Operations,
    user: &str,
    domain: Option<&str>,
    deadline: Instant,
) -> Result<ScheduleAccountLock, ResponseError> {
    let lock = lock_account_launches(&ops.fs, user, deadline).await?;
    if domain.is_none() {
        Pending::interrupt_scope(ops, user, deadline).await?;
    }
    wordpress::interrupt(ops, user, domain, deadline).await?;
    laravel_units::cancel_account(&ops.fs, ops.runner.as_ref(), user, domain, deadline).await?;
    Ok(lock)
}

pub(crate) async fn lock_schedule_account_for_resume(
    ops: &Operations,
    user: &str,
    deadline: Instant,
) -> Result<ScheduleAccountLock, ResponseError> {
    let lock = lock_account_launches(&ops.fs, user, deadline).await?;
    wordpress::interrupt(ops, user, None, deadline).await?;
    Ok(lock)
}

pub(super) async fn lock_account_launches(
    fs: &FsRoot,
    user: &str,
    deadline: Instant,
) -> Result<ScheduleAccountLock, ResponseError> {
    let intent = wait_for_lock(deadline, || fs.lock_app_schedule(&intent_dir(user))).await?;
    let launches = wait_for_lock(deadline, || fs.lock_app_schedule(&account_dir(user))).await?;
    Ok(ScheduleAccountLock {
        _intent: intent,
        _launches: launches,
    })
}

async fn wait_for_lock(
    deadline: Instant,
    try_lock: impl Fn() -> io::Result<Flock<File>>,
) -> Result<Flock<File>, ResponseError> {
    loop {
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        match try_lock() {
            Ok(lock) => return Ok(lock),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_for_launch(deadline).await
            }
            Err(error) => return Err(fs_error(error)),
        }
    }
}

fn intent_dir(user: &str) -> PathBuf {
    account_dir(user).join("intent")
}

pub(super) fn lock_launch_intent(fs: &FsRoot, user: &str) -> io::Result<Flock<File>> {
    fs.lock_app_schedule_for_launch(&intent_dir(user))
}

fn wordpress_dir(user: &str) -> PathBuf {
    account_dir(user).join("wordpress")
}

pub(super) fn lock_wordpress_update(fs: &FsRoot, user: &str) -> io::Result<Flock<File>> {
    fs.lock_app_schedule(&wordpress_dir(user))
}

async fn run_job(
    ops: &Operations,
    job: &Due,
    laravel_schedule: bool,
    launch_by: Instant,
    unsettled: &mut bool,
) -> Result<Launch, ResponseError> {
    let app = &job.app;
    let fs = &ops.fs;
    if laravel_schedule && !laravel_units::ready(ops, &app.user, &app.domain, launch_by).await? {
        return Ok(Launch::Deferred);
    }
    let account = match lock_account_for_launch(fs, &app.user) {
        Ok(lock) => lock,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(Launch::Deferred),
        Err(error) => return Err(fs_error(error)),
    };
    let _site = match lock_site_job(fs, &app.user, &app.domain) {
        Ok(lock) => lock,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(Launch::Deferred),
        Err(error) => return Err(fs_error(error)),
    };
    let unit = site_unit(&app.user, &app.domain);
    if !laravel_schedule && !scope_idle(ops, &unit).await {
        return Ok(Launch::Deferred);
    }
    let config = if app.wordpress.is_some() {
        fs.lock_configuration_for_read()
    } else {
        fs.lock_configuration_for_schedule()
    };
    let config = match config {
        Ok(lock) => lock,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(Launch::Deferred),
        Err(error) => return Err(fs_error(error)),
    };
    if laravel_schedule && Pending::laravel_update_pending(fs, &app.user, &app.domain)? {
        return Ok(Launch::Deferred);
    }
    if state::read(fs, &app.file())?.as_ref() != Some(app.as_ref()) {
        return Ok(Launch::Changed(read_schedules(
            fs,
            &state::site_dir(&app.user, &app.domain),
        )));
    }
    let Ok(site) = active_site(fs, app) else {
        return Ok(Launch::Stale);
    };
    if Instant::now() >= launch_by {
        return Ok(Launch::Deferred);
    }
    if app.wordpress.is_some() {
        let _update = match lock_wordpress_update(fs, &app.user) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(Launch::Deferred),
            Err(error) => return Err(fs_error(error)),
        };
        if let Err(error) = wordpress::run_update(ops, &site, app, &unit, account, config).await {
            tracing::warn!(user = %app.user, domain = %app.domain, error = %error.message, "WordPress update failed");
        }
        return Ok(Launch::Attempted);
    }
    let workdir = match workdir(fs, &site, app) {
        Ok(workdir) => workdir,
        Err(error) => {
            tracing::warn!(user = %app.user, domain = %app.domain, error = %error.message, "cannot open app schedule working directory");
            return Ok(Launch::Stale);
        }
    };
    if Instant::now() >= launch_by {
        return Ok(Launch::Deferred);
    }
    if laravel_schedule {
        let Some(limits) = app.queue_limits else {
            tracing::warn!(user = %app.user, domain = %app.domain, "Laravel schedule requires hosting plan limits");
            return Ok(Launch::Stale);
        };
        let php = laravel::Php::for_site(fs, &app.user)?;
        let job = laravel_units::Job {
            site: &site,
            workdir: &workdir,
            php: &php,
            limits,
        };
        return job.run(ops, launch_by).await;
    }
    drop(config);
    let home = site.app_home(fs).map_err(fs_error)?;
    let argv = app.cron[job.index].argv.iter().map(Into::into).collect();
    let command = ScopedCommand {
        slice: crate::account_slice::name(&site.user),
        workdir: &workdir,
        home: &home,
        owner: site.owner,
        argv,
        input: None,
        input_file: None,
        output: None,
        seconds: 30,
        memory: 256,
        cleanup_timeout: Duration::from_secs(10),
    };
    let deadline = Instant::now() + Duration::from_secs(35);
    let run = command.run(ops, deadline, &unit, unsettled);
    tokio::pin!(run);
    let result = tokio::select! {
        result = &mut run => result,
        () = wait_for_scope(ops, &unit) => {
            // The scope exists. Lifecycle operations may proceed while the
            // command runs, and this worker still owns the site's slot.
            drop(account);
            run.await
        }
    };
    if let Err(error) = result {
        tracing::warn!(user = %app.user, domain = %app.domain, error = %error.message, "app schedule failed");
    }
    Ok(Launch::Attempted)
}

pub(crate) fn lock_account_for_launch(fs: &FsRoot, user: &str) -> io::Result<Flock<File>> {
    let _intent = lock_launch_intent(fs, user)?;
    fs.lock_app_schedule_for_launch(&account_dir(user))
}

pub(super) async fn lock_account_for_next_phase(
    fs: &FsRoot,
    user: &str,
    deadline: Instant,
) -> Result<Flock<File>, ResponseError> {
    wait_for_lock(deadline, || lock_account_for_launch(fs, user)).await
}

pub(super) fn lock_site_job(fs: &FsRoot, user: &str, domain: &str) -> io::Result<Flock<File>> {
    fs.lock_app_schedule(&account_dir(user).join(state::site_key(user, domain)))
}

pub(crate) fn lock_site_for_image_job(
    fs: &FsRoot,
    user: &str,
    domain: &str,
) -> Result<(Flock<File>, Flock<File>), ResponseError> {
    let account = lock_account_for_launch(fs, user).map_err(schedule_busy)?;
    let site = lock_site_job(fs, user, domain).map_err(schedule_busy)?;
    Ok((account, site))
}

pub(super) fn schedule_busy(error: io::Error) -> ResponseError {
    if error.kind() == io::ErrorKind::WouldBlock {
        ResponseError::new(ErrorCode::Conflict, "site app command is busy")
    } else {
        fs_error(error)
    }
}

pub(super) fn site_unit(user: &str, domain: &str) -> String {
    Pending::unit(&state::site_key(user, domain))
}

pub(super) async fn scope_idle(ops: &Operations, unit: &str) -> bool {
    // A previous invocation may have exited before verifying scope shutdown.
    matches!(
        transient_service_state(ops.runner.as_ref(), unit).await,
        Some(ServiceState::Inactive | ServiceState::Failed)
    )
}

pub(super) struct LaunchLocks {
    pub account: Flock<File>,
    pub config: Option<Flock<File>>,
}

pub(super) async fn run_scope(
    command: ScopedCommand<'_>,
    ops: &Operations,
    unit: &str,
    user: &str,
    deadline: Instant,
    locks: LaunchLocks,
    unsettled: &mut bool,
) -> Result<Output, ResponseError> {
    // If a lifecycle operation is already waiting, do not start another scope.
    drop(lock_launch_intent(&ops.fs, user).map_err(schedule_busy)?);
    let LaunchLocks { account, config } = locks;
    let cleanup_timeout = command.cleanup_timeout;
    let outcome = {
        let run = command.run(ops, deadline, unit, unsettled);
        tokio::pin!(run);
        let start_by = deadline.min(Instant::now() + SCOPE_START_TIMEOUT);
        tokio::select! {
            result = &mut run => Some(result),
            started = timeout_at(start_by, wait_for_scope(ops, unit)) => {
                if started.is_ok() {
                    // systemd owns the scope. Suspension can stop it independently
                    // of the launcher, which still owns the update slot.
                    drop(account);
                    drop(config);
                    Some(run.await)
                } else {
                    None
                }
            }
        }
    };
    if let Some(outcome) = outcome {
        return outcome;
    }
    *unsettled = true;
    stop_transient_unit(ops.runner.as_ref(), unit, Instant::now() + cleanup_timeout)
        .await
        .map_err(config_error)?;
    *unsettled = false;
    Err(timed_out())
}

pub(super) async fn wait_for_scope(ops: &Operations, unit: &str) {
    loop {
        tokio::time::sleep(RETRY_DELAY).await;
        if transient_service_state(ops.runner.as_ref(), unit).await == Some(ServiceState::Active) {
            break;
        }
    }
}

pub(super) fn active_site(fs: &FsRoot, app: &Installed) -> Result<SiteDocroot, ResponseError> {
    let (site, _) = site::active_app_site(fs, &app.user, &app.domain)?;
    if site.app_site_identity(fs).map_err(fs_error)? != app.site {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "installed application site changed",
        ));
    }
    Ok(site)
}

pub(super) fn workdir(
    fs: &FsRoot,
    site: &SiteDocroot,
    app: &Installed,
) -> Result<PathBuf, ResponseError> {
    let root = app_root(app.project.as_deref(), app.base.as_deref());
    site.app_workdir(fs, &app.path, &root).map_err(fs_error)
}
