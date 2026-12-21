use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::fd::{AsFd, AsRawFd},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{
        self,
        hosting_tools::{self, AccountSelector, CronJob, CronKind, CronUpdate, Schedule},
    },
};
use nix::{
    fcntl::{FcntlArg, FdFlag, OFlag, OpenHow, ResolveFlag, fcntl, open, openat2},
    sys::stat::Mode,
    unistd::{execve, execveat, fchdir, getegid, geteuid},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use tokio::{
    task::JoinSet,
    time::{Instant, MissedTickBehavior},
};
use zeroize::Zeroizing;

use crate::{
    account::{config_error, ready_account},
    appinstall::{ScopedCommand, lock_account_for_launch},
    command::Command,
    config_txn::{ConfigGuard, ConfigTxn},
    fs_root::FsRoot,
    operations::Operations,
    site::{agent_owner, check_dispatch_deadline},
    ssh::php,
};

const STATE: &str = "/var/lib/lpanel-agent/cron";
const CONCURRENCY: usize = 16;
const RUNTIME_SECONDS: u64 = 30;
const LAUNCHER: &str = "/opt/lpanel/current/bin/lpanel-agent";

#[derive(Clone, Default, Serialize)]
struct JobStatus {
    last_run: Option<i64>,
    missed_runs: u64,
}

#[derive(Default)]
pub(crate) struct Status(Mutex<HashMap<(String, String), JobStatus>>);

impl Status {
    fn update(&self, due: &Due, update: impl FnOnce(&mut JobStatus)) {
        if let Ok(mut jobs) = self.0.lock() {
            update(
                jobs.entry((due.user.clone(), due.job_id.clone()))
                    .or_default(),
            );
        }
    }

    fn missed(&self, due: &Due) {
        self.update(due, |job| {
            job.missed_runs = job.missed_runs.saturating_add(1)
        });
    }

    fn retain_account_jobs(&self, user: &str, state: &CronState) {
        if let Ok(mut jobs) = self.0.lock() {
            jobs.retain(|(account, id), _| {
                account != user || state.current_jobs().any(|saved| saved.job.id == *id)
            });
        }
    }

    fn view(&self, fs: &FsRoot, user: &str, state: &CronState) -> Value {
        let status = self.0.lock().ok();
        let stats: Map<String, Value> = state
            .current_jobs()
            .map(|saved| {
                let value = status
                    .as_ref()
                    .and_then(|jobs| jobs.get(&(user.to_owned(), saved.job.id.clone())))
                    .cloned()
                    .unwrap_or_default();
                (saved.job.id.clone(), json!(value))
            })
            .collect();
        let jobs: Vec<_> = state.current_jobs().map(|saved| &saved.job).collect();
        let legacy_jobs = state.jobs.len() - jobs.len();
        let php_versions =
            validate::installed_php_versions(&fs.system_path(crate::system_info::PHP_ROOT))
                .unwrap_or_default()
                .into_iter()
                .filter(|version| php_program(fs, version).is_ok())
                .collect::<Vec<_>>();
        json!({"revision": state.revision, "jobs": jobs, "stats": stats, "php_versions": php_versions,
            "legacy_jobs": legacy_jobs})
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CronState {
    revision: u64,
    recipient: Option<String>,
    jobs: Vec<StoredJob>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum StoredJob {
    Current(VersionedJob),
    Legacy(LegacyJob),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VersionedJob {
    revision: String,
    job: CronJob,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LegacyJob {
    id: String,
    schedule: String,
    argv: Vec<String>,
    mail_output: bool,
}

impl CronState {
    fn current_jobs(&self) -> impl Iterator<Item = &VersionedJob> {
        self.jobs.iter().filter_map(|job| match job {
            StoredJob::Current(saved) => Some(saved),
            StoredJob::Legacy(_) => None,
        })
    }

    fn updated(&self, input: CronUpdate) -> Result<Option<Self>, ResponseError> {
        if self.recipient == input.recipient
            && self.jobs.len() == input.jobs.len()
            && self.current_jobs().map(|saved| &saved.job).eq(&input.jobs)
        {
            return Ok(None);
        }
        let mut jobs = Vec::with_capacity(input.jobs.len());
        for job in input.jobs {
            let revision = self
                .current_jobs()
                .find(|old| {
                    old.job == job && (!job.mail_output || self.recipient == input.recipient)
                })
                .map(|old| old.revision.clone());
            let revision = match revision {
                Some(revision) => revision,
                None => {
                    use ring::rand::{SecureRandom, SystemRandom};
                    let mut bytes = [0; 16];
                    SystemRandom::new().fill(&mut bytes).map_err(|_| {
                        state_error(io::Error::other("cannot allocate cron job revision"))
                    })?;
                    data_encoding::HEXLOWER.encode(&bytes)
                }
            };
            jobs.push(StoredJob::Current(VersionedJob { revision, job }));
        }
        Ok(Some(Self {
            revision: self
                .revision
                .checked_add(1)
                .ok_or_else(|| conflict("cron revision is exhausted"))?,
            recipient: input.recipient,
            jobs,
        }))
    }
}

fn path(user: &str) -> PathBuf {
    Path::new(STATE).join(format!("{user}.json"))
}

fn state_user(path: &Path) -> Option<&str> {
    let user = path.file_name()?.to_str()?.strip_suffix(".json")?;
    validate::account_name(user).ok()?;
    Some(user)
}

pub(crate) fn is_schedule_state(path: &Path) -> bool {
    path.parent() == Some(Path::new(STATE)) && state_user(path).is_some()
}

fn read(fs: &FsRoot, user: &str) -> Result<Option<CronState>, ResponseError> {
    match fs.open_trusted_file(&path(user), 0o077) {
        Ok(file) => serde_json::from_reader(file)
            .map(Some)
            .map_err(|error| state_error(error.into())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(state_error(error)),
    }
}

fn scope_name(user: &str, id: &str) -> String {
    format!("lpanel-cron-{user}-{id}.scope")
}

pub(crate) fn usage_units(fs: &FsRoot, user: &str) -> Result<Vec<(String, String)>, ResponseError> {
    let state = read(fs, user)?.unwrap_or_default();
    Ok(state
        .current_jobs()
        .filter(|saved| validate::hosted_runtime::valid_id(&saved.job.id))
        .map(|saved| {
            (
                scope_name(user, &saved.job.id),
                format!("Cron job {}", saved.job.id),
            )
        })
        .collect())
}

pub(crate) fn stage_removal(
    fs: &FsRoot,
    txn: &mut ConfigTxn,
    user: &str,
) -> Result<(), ResponseError> {
    if read(fs, user)?.is_some() {
        txn.stage_removal(path(user)).map_err(state_error)?;
    }
    Ok(())
}

pub(crate) async fn dispatch(
    ops: &Operations,
    params: &Map<String, Value>,
    update: bool,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let passwd = ops.fs.system_path("/etc/passwd");
    let mut params = params.clone();
    let cutoff = if update {
        validate::take_dispatch_deadline(&mut params)?
    } else {
        None
    };
    let (user, input) = if update {
        let input: CronUpdate = hosting_tools::params(&params)?;
        input.validate(&passwd)?;
        (input.user.clone(), Some(input))
    } else {
        let selector: AccountSelector = hosting_tools::params(&params)?;
        validate::username_at(&selector.user, &passwd)?;
        (selector.user, None)
    };
    let ops = ops.clone();
    tokio::spawn(async move {
        let guard = ConfigGuard::acquire(&ops.fs, ops.runner.as_ref(), deadline, &ops.recovery)
            .await
            .map_err(config_error)?;
        check_dispatch_deadline(cutoff)?;
        let (_, suspended) = ready_account(&ops.fs, &user)?;
        let mut state = read(&ops.fs, &user)?.unwrap_or_default();
        if let Some(input) = input {
            if suspended {
                return Err(conflict(
                    "cron jobs can only be changed for an active account",
                ));
            }
            if input.revision != state.revision {
                return Err(conflict("cron jobs have changed; reload them and retry"));
            }
            // A lower plan limit must still allow updates and removals of existing jobs.
            if input.jobs.len() > input.limit
                && input
                    .jobs
                    .iter()
                    .any(|job| !state.current_jobs().any(|old| old.job.id == job.id))
            {
                return Err(conflict(
                    "the account has reached its plan's cron job limit",
                ));
            }
            let Some(updated) = state.updated(input)? else {
                return Ok(ops.cron_status.view(&ops.fs, &user, &state));
            };
            for saved in updated.current_jobs() {
                if let CronKind::Php { php_version, .. } = &saved.job.kind
                    && !state
                        .current_jobs()
                        .any(|old| old.revision == saved.revision)
                {
                    php_program(&ops.fs, php_version)?;
                }
            }
            state = updated;
            ops.fs
                .durable_private_directory(Path::new(STATE))
                .map_err(state_error)?;
            let mut txn = ConfigTxn::new(ops.fs.clone());
            txn.stage(
                path(&user),
                serde_json::to_vec(&state).map_err(|error| state_error(error.into()))?,
                0o600,
                agent_owner(),
            )
            .map_err(state_error)?;
            txn.apply_locked(&guard, ops.runner.as_ref(), deadline, &ops.recovery)
                .await
                .map_err(config_error)?;
            ops.cron_status.retain_account_jobs(&user, &state);
        }
        Ok(ops.cron_status.view(&ops.fs, &user, &state))
    })
    .await
    .map_err(|_| state_error(io::Error::other("cron configuration worker failed")))?
}

struct Due {
    user: String,
    revision: String,
    job_id: String,
    minute: i64,
}

#[derive(Default)]
struct Pending {
    order: VecDeque<String>,
    jobs: HashMap<String, VecDeque<Due>>,
}

impl Pending {
    fn account_queue(&mut self, user: &str) -> &mut VecDeque<Due> {
        self.jobs.entry(user.to_owned()).or_insert_with(|| {
            self.order.push_back(user.to_owned());
            VecDeque::new()
        })
    }

    fn append(&mut self, due: Due, status: &Status) {
        let queue = self.account_queue(&due.user);
        if let Some(index) = queue.iter().position(|queued| queued.job_id == due.job_id) {
            if queue[index].revision == due.revision {
                status.missed(&due);
                return;
            }
            status.missed(&queue[index]);
            queue.remove(index);
        }
        queue.push_back(due);
    }

    fn retry(&mut self, due: Due, status: &Status) {
        let queue = self.account_queue(&due.user);
        if let Some(index) = queue.iter().position(|queued| queued.job_id == due.job_id) {
            if queue[index].revision != due.revision {
                status.missed(&due);
                return;
            }
            status.missed(&queue[index]);
            queue.remove(index);
        }
        queue.push_front(due);
    }

    fn take(&mut self, busy: impl Fn(&str) -> bool) -> Option<Due> {
        for _ in 0..self.order.len() {
            let user = self.order.pop_front()?;
            if busy(&user) {
                self.order.push_back(user);
                continue;
            }
            let queue = self.jobs.get_mut(&user)?;
            let due = queue.pop_front();
            if queue.is_empty() {
                self.jobs.remove(&user);
            } else {
                self.order.push_back(user);
            }
            return due;
        }
        None
    }
}

pub(crate) async fn run(ops: Arc<Operations>) {
    let mut last_minute = OffsetDateTime::now_utc().unix_timestamp().div_euclid(60);
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut running = JoinSet::<Option<Due>>::new();
    let mut active = HashMap::new();
    let mut blocked = HashSet::new();
    let mut pending = Pending::default();
    loop {
        tokio::select! {
            _ = timer.tick() => blocked.clear(),
            result = running.join_next_with_id(), if !running.is_empty() => match result {
                Some(Ok((id, retry))) => {
                    active.remove(&id);
                    if let Some(due) = retry {
                        blocked.insert(due.user.clone());
                        pending.retry(due, &ops.cron_status);
                    }
                }
                Some(Err(error)) => {
                    let account = active.remove(&error.id());
                    tracing::warn!(?account, %error, "cron worker exited unexpectedly");
                }
                None => (),
            }
        }
        let now = OffsetDateTime::now_utc();
        let minute = now.unix_timestamp().div_euclid(60);
        if minute > last_minute {
            let next = last_minute + 1;
            let stamp = OffsetDateTime::from_unix_timestamp(next * 60).unwrap_or(now);
            match due_jobs(&ops.fs, stamp) {
                Ok(jobs) => {
                    for due in jobs {
                        pending.append(due, &ops.cron_status);
                    }
                    last_minute = next;
                }
                Err(error) if matches!(error.code, ErrorCode::Conflict) => (),
                Err(error) => tracing::warn!(error = %error.message, "cannot read cron schedules"),
            }
        }
        while running.len() < CONCURRENCY {
            let Some(due) = pending.take(|user| {
                blocked.contains(user) || active.values().any(|active_user| active_user == user)
            }) else {
                break;
            };
            let ops = ops.clone();
            let user = due.user.clone();
            let worker = running.spawn(async move {
                match execute(&ops, &due).await {
                    Ok(true) => None,
                    Ok(false) => Some(due),
                    Err(error) => {
                        tracing::warn!(account = %due.user, job = %due.job_id, minute = due.minute, error = %error.message, "cron job failed");
                        None
                    }
                }
            });
            active.insert(worker.id(), user);
        }
    }
}

fn due_jobs(fs: &FsRoot, now: OffsetDateTime) -> Result<Vec<Due>, ResponseError> {
    let _guard = fs.lock_configuration_for_schedule().map_err(lock_error)?;
    let names = match fs.protected_names(Path::new(STATE)) {
        Ok(names) => names,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(state_error(error)),
    };
    let stamp = [
        now.minute(),
        now.hour(),
        now.day(),
        now.month() as u8,
        now.weekday().number_days_from_sunday(),
    ];
    let minute = now.unix_timestamp().div_euclid(60);
    let mut due = Vec::new();
    for user in names.iter().filter_map(|name| state_user(Path::new(name))) {
        let state = match read(fs, user) {
            Ok(Some(state)) => state,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(account = user, error = %error.message, "cannot read cron schedule");
                continue;
            }
        };
        due.extend(
            state
                .current_jobs()
                .filter(|saved| {
                    Schedule::parse(&saved.job.schedule)
                        .is_ok_and(|schedule| schedule.matches(stamp))
                })
                .map(|saved| Due {
                    user: user.to_owned(),
                    revision: saved.revision.clone(),
                    job_id: saved.job.id.clone(),
                    minute,
                }),
        );
    }
    Ok(due)
}

async fn execute(ops: &Operations, due: &Due) -> Result<bool, ResponseError> {
    let (_lifecycle, owner, job, recipient) = {
        let locks = lock_account_for_launch(&ops.fs, &due.user).and_then(|account| {
            ops.fs
                .lock_configuration_for_schedule()
                .map(|configuration| (account, configuration))
        });
        let (lifecycle, _config) = match locks {
            Ok(locks) => locks,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(state_error(error)),
        };
        let (owner, suspended) = ready_account(&ops.fs, &due.user)?;
        let Some(state) = read(&ops.fs, &due.user)? else {
            return Ok(true);
        };
        let Some(saved) = state.current_jobs().find(|saved| {
            saved.job.id == due.job_id && saved.revision == due.revision && !suspended
        }) else {
            if state.current_jobs().any(|saved| saved.job.id == due.job_id) {
                ops.cron_status.missed(due);
            }
            return Ok(true);
        };
        let recipient = state.recipient.clone().filter(|_| saved.job.mail_output);
        (lifecycle, owner, saved.job.clone(), recipient)
    };
    let home = Path::new("/home").join(&due.user);
    let cli = match php::policy(&ops.fs, ops.runner.as_ref(), &due.user).await {
        Ok(cli) => cli,
        Err(error) if matches!(&job.kind, CronKind::Script { .. }) => {
            tracing::warn!(account = %due.user, %error, "could not read cron PHP policy");
            php::PhpCli::default()
        }
        Err(error) => {
            ops.cron_status.missed(due);
            return Err(state_error(error));
        }
    };
    if let CronKind::Php { php_version, .. } = &job.kind {
        if let Err(error) = php_program(&ops.fs, php_version) {
            ops.cron_status.missed(due);
            return Err(error);
        }
        if !cli.versions.contains(php_version) {
            ops.cron_status.missed(due);
            return Err(conflict(
                "the selected PHP CLI version is no longer allowed by the plan",
            ));
        }
    }
    let php_bin = php::cron_bin(&ops.fs, &cli).map_err(state_error)?;
    let unit = scope_name(&due.user, &job.id);
    let input = serde_json::to_vec(&Launch {
        user: due.user.clone(),
        job,
        php_bin: php_bin.path().to_owned(),
    })
    .map_err(|error| state_error(error.into()))?;
    let command = ScopedCommand {
        slice: crate::account_slice::name(&due.user),
        workdir: &home,
        home: &home,
        owner,
        argv: [LAUNCHER, "cron-exec"]
            .into_iter()
            .map(Into::into)
            .collect(),
        input: Some(Zeroizing::new(input)),
        input_file: None,
        output: None,
        seconds: RUNTIME_SECONDS,
        memory: 256,
        cleanup_timeout: Duration::from_secs(10),
    };
    ops.cron_status.update(due, |job| {
        job.last_run = Some(OffsetDateTime::now_utc().unix_timestamp())
    });
    let mut unsettled = false;
    let output = command
        .run_to_completion(
            ops,
            Instant::now() + Duration::from_secs(RUNTIME_SECONDS + 5),
            &unit,
            &mut unsettled,
            true,
        )
        .await;
    // Retain the account lock and worker slot until the scope has stopped.
    while unsettled {
        tokio::time::sleep(Duration::from_secs(1)).await;
        unsettled = crate::config_txn::stop_transient_unit(
            ops.runner.as_ref(),
            &unit,
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .is_err();
    }
    drop(_lifecycle);
    let output = output?;
    if let Some(recipient) =
        recipient.filter(|_| !output.stdout.is_empty() || !output.stderr.is_empty())
    {
        let body = format!(
            "To: {recipient}\nSubject: LUDOM PANEL cron output for {}\nContent-Type: text/plain; charset=UTF-8\n\n{}{}",
            due.user,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let mail = Command::new("/usr/sbin/sendmail", Duration::from_secs(5))
            .args(["-oi", "--", &recipient])
            .clear_environment()
            .input(Zeroizing::new(body.into_bytes()));
        if !ops
            .runner
            .run(&mail)
            .await
            .map_err(state_error)?
            .status
            .success()
        {
            return Err(ResponseError::new(
                ErrorCode::CommandFailed,
                "cannot send cron output",
            ));
        }
    }
    if !output.status.success() {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "cron executable returned a failure",
        ));
    }
    Ok(true)
}

fn php_program(fs: &FsRoot, version: &str) -> Result<PathBuf, ResponseError> {
    validate::php_version_at(version, &fs.system_path(crate::system_info::PHP_ROOT))?;
    let path = Path::new("/usr/bin").join(format!("php{version}"));
    fs.open_trusted_file(&path, 0o022).map_err(|_| {
        ResponseError::new(
            ErrorCode::Validation,
            "the selected PHP CLI version is unavailable",
        )
    })?;
    Ok(path)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    user: String,
    job: CronJob,
    php_bin: PathBuf,
}

pub(crate) fn launch() -> io::Result<()> {
    let input = io::stdin();
    // Leave room for quoted arguments and the agent-generated PHP command directory.
    let launch: Launch = serde_json::from_reader(input.lock().take(32 * 1024))?;
    let Launch { user, job, php_bin } = launch;
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid cron job");
    validate::account_name(&user).map_err(|_| invalid())?;
    job.kind.validate().map_err(|_| invalid())?;
    if !hosting_tools::cron_args(&job.args)
        || geteuid().as_raw() < 1000
        || getegid().as_raw() < 1000
    {
        return Err(invalid());
    }
    let home = Path::new("/home").join(&user);
    let flags = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let homes = open("/home", flags, Mode::empty())?;
    let directory = File::from(openat2(
        &homes,
        user.as_str(),
        OpenHow::new().flags(flags).resolve(
            ResolveFlag::RESOLVE_BENEATH
                | ResolveFlag::RESOLVE_NO_SYMLINKS
                | ResolveFlag::RESOLVE_NO_XDEV,
        ),
    )?);
    let uid = geteuid().as_raw();
    let metadata = directory.metadata()?;
    if metadata.uid() != uid || metadata.gid() != getegid().as_raw() {
        return Err(invalid());
    }
    fchdir(&directory)?;
    let file = open_job_file(&directory, &job.kind, uid)?;
    let args = job
        .args
        .into_iter()
        .map(CString::new)
        .collect::<Result<Vec<_>, _>>()?;
    let php_bin_name = php_bin
        .strip_prefix("/run/lpanel/php-cli")
        .map_err(|_| invalid())?;
    let name = php_bin_name.to_str().ok_or_else(invalid)?;
    if !name.strip_prefix("cron-").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    }) {
        return Err(invalid());
    }
    let env = [
        CString::new(format!("HOME={}", home.display()))?,
        CString::new(format!("TMPDIR={}", home.display()))?,
        CString::new(format!("PATH={}", php_bin.display()))?,
    ];
    let error = match job.kind {
        CronKind::Script { path } => {
            let mut argv = vec![CString::new(path)?];
            argv.extend(args);
            execveat(
                file.as_fd(),
                c"",
                &argv,
                &env,
                nix::fcntl::AtFlags::AT_EMPTY_PATH,
            )
        }
        CronKind::Php { php_version, .. } => {
            // PHP receives the already-open file, regardless of later path changes.
            fcntl(&file, FcntlArg::F_SETFD(FdFlag::empty()))?;
            let php = CString::new(format!("/usr/bin/php{php_version}"))?;
            let mut argv = vec![
                php.clone(),
                CString::new("-f")?,
                CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?,
                CString::new("--")?,
            ];
            argv.extend(args);
            execve(&php, &argv, &env)
        }
    };
    error.map(|never| match never {}).map_err(Into::into)
}

fn open_job_file(home: &File, kind: &CronKind, uid: u32) -> io::Result<File> {
    kind.validate()
        .map_err(|error| io::Error::other(error.message))?;
    let file = File::from(openat2(
        home,
        Path::new(kind.path()).as_os_str(),
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_SYMLINKS
                    | ResolveFlag::RESOLVE_NO_XDEV,
            ),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o6000 != 0 {
        return Err(io::Error::other(
            "cron file must be regular, account-owned and free of set-ID bits",
        ));
    }
    if matches!(kind, CronKind::Script { .. }) {
        let mut magic = [0; 4];
        file.read_exact_at(&mut magic, 0)?;
        if magic != *b"\x7fELF" || metadata.mode() & 0o100 == 0 {
            return Err(io::Error::other(
                "cron scripts must be native executables; use PHP for PHP scripts",
            ));
        }
    }
    Ok(file)
}

fn lock_error(error: io::Error) -> ResponseError {
    if error.kind() == io::ErrorKind::WouldBlock {
        conflict("account or configuration is busy")
    } else {
        state_error(error)
    }
}

fn conflict(message: &str) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

fn state_error(error: io::Error) -> ResponseError {
    ResponseError::new(ErrorCode::Internal, format!("cron state: {error}"))
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::process::ExitStatusExt, process::Output};

    use super::*;
    use crate::{command::test_support::FakeRunner, config_txn::RecoveryHealth};

    fn due(user: &str, job: &str, minute: i64) -> Due {
        Due {
            user: user.into(),
            job_id: job.into(),
            revision: "first".into(),
            minute,
        }
    }

    #[test]
    fn pending_jobs_survive_new_minutes_rotate_and_coalesce() {
        let mut pending = Pending::default();
        let status = Status::default();
        for index in 0..CONCURRENCY {
            let user = format!("busy{index}");
            pending.append(due(&user, "first", 5), &status);
            pending.append(due(&user, "second", 5), &status);
        }
        pending.append(due("alice", "daily", 5), &status);
        let running: HashSet<_> = (0..CONCURRENCY)
            .map(|_| pending.take(|_| false).unwrap().user)
            .collect();
        assert_eq!(running.len(), CONCURRENCY);
        pending.append(due("busy0", "second", 6), &status);
        pending.append(due("bob", "hourly", 6), &status);
        let alice = pending.take(|user| running.contains(user)).unwrap();
        assert_eq!((alice.user.as_str(), alice.minute), ("alice", 5));
        pending.retry(alice, &status);
        let bob = pending
            .take(|user| user == "alice" || running.contains(user))
            .unwrap();
        assert_eq!((bob.user.as_str(), bob.minute), ("bob", 6));
        let oldest = pending.take(|user| user == "alice").unwrap();
        assert_eq!((oldest.job_id.as_str(), oldest.minute), ("second", 5));
        assert_eq!(
            status.0.lock().unwrap()[&("busy0".into(), "second".into())].missed_runs,
            1
        );
    }

    #[test]
    fn relative_launch_rejects_symlinks_and_interpreter_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let home = File::open(dir.path()).unwrap();
        let uid = geteuid().as_raw();
        let kind = |path: &str| CronKind::Script { path: path.into() };
        fs::create_dir(dir.path().join("bin")).unwrap();
        let file = dir.path().join("bin/file");
        fs::write(&file, b"#! /bin/sh\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(open_job_file(&home, &kind("bin/file"), uid).is_err());
        fs::write(&file, b"\x7fELF").unwrap();
        assert!(open_job_file(&home, &kind("bin/file"), uid).is_ok());
        symlink("bin", dir.path().join("linked")).unwrap();
        symlink("bin/file", dir.path().join("file-link")).unwrap();
        for path in ["linked/file", "file-link", "../file", "/usr/bin/sh"] {
            assert!(open_job_file(&home, &kind(path), uid).is_err(), "{path}");
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o4700)).unwrap();
        assert!(open_job_file(&home, &kind("bin/file"), uid).is_err());
    }

    #[test]
    fn revisions_change_only_for_edited_jobs() {
        let state = CronState::default();
        let job = |id: &str| CronJob {
            id: id.repeat(32),
            schedule: "* * * * *".into(),
            kind: CronKind::Script {
                path: "bin/job".into(),
            },
            args: vec![],
            mail_output: false,
        };
        let jobs = vec![job("a"), job("b")];
        let input = |jobs| CronUpdate {
            user: "alice".into(),
            revision: 0,
            limit: 2,
            recipient: None,
            jobs,
        };
        let state = state.updated(input(jobs.clone())).unwrap().unwrap();
        assert!(state.updated(input(jobs.clone())).unwrap().is_none());
        let mut edited = jobs;
        edited[0].args.push("new".into());
        let changed = state.updated(input(edited)).unwrap().unwrap();
        let before: Vec<_> = state.current_jobs().map(|row| &row.revision).collect();
        let after: Vec<_> = changed.current_jobs().map(|row| &row.revision).collect();
        assert_ne!(before[0], after[0]);
        assert_eq!(before[1], after[1]);
    }

    #[tokio::test]
    async fn cron_launch_uses_current_account_and_literal_arguments() {
        let root = tempfile::tempdir().unwrap();
        let fs = FsRoot::new(root.path()).unwrap();
        fs::create_dir(root.path().join("etc")).unwrap();
        fs::create_dir_all(root.path().join("run/lpanel")).unwrap();
        fs::write(
            root.path().join("etc/passwd"),
            "alice:x:23001:23002:Lpanel hosting account:/home/alice:/usr/sbin/nologin\n",
        )
        .unwrap();
        fs::write(root.path().join("etc/group"), "alice:x:23002:\n").unwrap();
        fs.write_atomic(
            "/etc/shadow",
            b"alice:!:20000:0:99999:7:::\n",
            0o600,
            agent_owner(),
        )
        .unwrap();
        fs.durable_private_directory(Path::new("/var/lib/lpanel-agent/accounts"))
            .unwrap();
        let account = "/var/lib/lpanel-agent/accounts/alice.json";
        let write_account = |suspended| {
            fs.write_atomic(
                account,
                &serde_json::to_vec(&json!({
                    "disk_mb": null,
                    "state": {"phase": "ready", "owner": {"uid": 23001, "gid": 23002},
                              "suspended": suspended, "quota_enforced": false}
                }))
                .unwrap(),
                0o600,
                agent_owner(),
            )
            .unwrap();
        };
        write_account(false);
        fs.durable_private_directory(Path::new(STATE)).unwrap();
        let mut state = CronState {
            revision: 1,
            recipient: Some("client@example.test".into()),
            jobs: vec![StoredJob::Current(VersionedJob {
                revision: "one".into(),
                job: CronJob {
                    id: "a".repeat(32),
                    schedule: "* * * * *".into(),
                    kind: CronKind::Script {
                        path: "bin/job".into(),
                    },
                    args: vec!["literal %s; $HOME".into(), "".into()],
                    mail_output: true,
                },
            })],
        };
        let save = |state: &CronState| {
            fs.write_atomic(
                path("alice"),
                &serde_json::to_vec(state).unwrap(),
                0o600,
                agent_owner(),
            )
            .unwrap();
        };
        save(&state);
        let due = due_jobs(&fs, OffsetDateTime::UNIX_EPOCH)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let output = |stdout: &[u8]| {
            Ok(Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: stdout.into(),
                stderr: vec![],
            })
        };
        let runner = Arc::new(FakeRunner::new([
            Err(io::Error::other("fixture PHP policy lookup unavailable")),
            Ok(Output {
                status: std::process::ExitStatus::from_raw(nix::libc::SIGKILL),
                stdout: b"job output\n".to_vec(),
                stderr: vec![],
            }),
            output(b""),
            output(b"ActiveState=inactive\nJob=\n"),
            output(b""),
        ]));
        let ops = Operations::new(fs.clone(), runner.clone(), RecoveryHealth::default());

        write_account(true);
        execute(&ops, &due).await.unwrap();
        write_account(false);
        let StoredJob::Current(saved) = &mut state.jobs[0] else {
            panic!("expected current job")
        };
        saved.job.id = "b".repeat(32);
        save(&state);
        execute(&ops, &due).await.unwrap();
        assert!(runner.calls().is_empty());

        let StoredJob::Current(saved) = &mut state.jobs[0] else {
            panic!("expected current job")
        };
        saved.job.id = due.job_id.clone();
        save(&state);
        let lock = fs.lock_configuration().unwrap();
        assert!(!execute(&ops, &due).await.unwrap());
        assert!(runner.calls().is_empty());
        drop(lock);
        assert!(matches!(
            execute(&ops, &due).await.unwrap_err().code,
            ErrorCode::CommandFailed
        ));
        let calls = runner.calls();
        assert_eq!(calls.len(), 5);
        assert!(
            calls[0]
                .args
                .ends_with(&["php-cli-policy", "alice"].map(Into::into))
        );
        let command = &calls[1];
        assert_eq!(command.program, "/usr/bin/systemd-run");
        for arg in [
            "--slice=lpanel-acct-alice.slice",
            "--reuid=23001",
            "--regid=23002",
            "--clear-groups",
            "--no-new-privs",
            "--chdir=/home/alice",
        ] {
            assert!(command.args.iter().any(|value| value == arg));
        }
        assert!(
            command
                .args
                .ends_with(&[LAUNCHER, "cron-exec"].map(Into::into))
        );
        let launch: Launch = serde_json::from_slice(command.stdin_bytes().unwrap()).unwrap();
        assert_eq!(launch.job.args, ["literal %s; $HOME", ""]);
        assert_eq!(calls[4].program, "/usr/sbin/sendmail");
        assert!(
            calls[4]
                .stdin_bytes()
                .unwrap()
                .ends_with(b"\n\njob output\n")
        );
    }
}
