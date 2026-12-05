use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    ffi::OsStr,
    fs::File,
    io,
    num::NonZeroU64,
    ops::Bound::{Excluded, Included, Unbounded},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, MutexGuard},
    time::{Duration, SystemTime},
};

use lpanel_proto::{ErrorCode, ResponseError, validate::GuardSeverity};
use nix::{
    errno::Errno,
    sys::inotify::{AddWatchFlags as Event, InitFlags, Inotify, WatchDescriptor},
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::{Instant, MissedTickBehavior, interval};

use super::{ClamStatus, FileScan, ScanResult, ScanTarget, Scanner, Status, files, is_skip, store};
use crate::{account, fs_root::directory_path, operations::Operations};

const POLL: Duration = Duration::from_millis(250);
const ENABLE_LEASE: Duration = Duration::from_secs(60);
const DISCOVER: Duration = Duration::from_secs(10);
const RECONCILE: Duration = Duration::from_secs(60);
const RECONCILE_SLICE: Duration = Duration::from_secs(1);
const TURN: Duration = Duration::from_secs(2);
const MAX_WATCHES: usize = 32768;
const MAX_ACCOUNT_WATCHES: usize = 2048;
const MAX_PATHS: usize = 4096;
const MAX_ACCOUNT_PATHS: usize = 64;
const MAX_EVENT_READS: usize = 8;
const MAX_SWEEP_ENTRIES: usize = 32;
const MAX_HINTS: usize = 8;
const RETRY_SCAN: Duration = Duration::from_secs(2);
const WEB: &str = "web";

#[derive(Default)]
pub(super) struct Watcher {
    enabled_until: Option<Instant>,
    accounts: BTreeMap<String, AccountWatch>,
    watches: usize,
    paths: usize,
    last: String,
    last_alert: String,
}

#[derive(Default)]
struct AccountWatch {
    home: Option<(NonZeroU64, String)>,
    source: Option<Inotify>,
    watches: HashMap<WatchDescriptor, DirectoryWatch>,
    inodes: HashMap<(u64, u64), WatchDescriptor>,
    paths: VecDeque<FileHint>,
    dirty: bool,
    sweep: Option<Sweep>,
    generation: u64,
    retry: Option<Instant>,
    reconcile_at: Option<Instant>,
    alerts: Option<String>,
    clamav_expected: bool,
}

struct FileHint {
    path: PathBuf,
    ready: Instant,
}

impl AccountWatch {
    fn open_source(&mut self) {
        if self.source.is_none() {
            match Inotify::init(InitFlags::IN_NONBLOCK | InitFlags::IN_CLOEXEC) {
                Ok(source) => self.source = Some(source),
                Err(error) => tracing::debug!(%error, "Guard cannot open account inotify queue"),
            }
        }
    }

    fn reset_source(&mut self) {
        self.source = None;
        self.inodes.clear();
        self.watches.clear();
        // Keep an in-progress cursor moving. A follow-up pass covers paths
        // visited before the loss of events.
        self.dirty = true;
    }

    fn remove_watch(&mut self, wd: WatchDescriptor) {
        if let Some(watch) = self.watches.remove(&wd) {
            self.inodes.remove(&watch.inode);
            if let Some(source) = &self.source {
                let _ = source.rm_watch(wd);
            }
        }
    }

    fn queue(&mut self, total: &mut usize, path: PathBuf, ready: Instant) -> bool {
        if self.paths.len() == MAX_ACCOUNT_PATHS || *total == MAX_PATHS {
            return false;
        }
        self.paths.push_back(FileHint { path, ready });
        *total += 1;
        true
    }

    fn schedule_sweep(&mut self, after: Duration) {
        let ready = Instant::now() + after;
        self.retry = Some(self.retry.map_or(ready, |previous| ready.min(previous)));
    }

    fn retry_path(&mut self, total: &mut usize, path: PathBuf) {
        if self.paths.iter().any(|hint| hint.path == path) {
            return;
        }
        if !self.queue(total, path, Instant::now() + RETRY_SCAN) {
            self.schedule_sweep(RETRY_SCAN);
        }
    }

    fn ready_path(&self, now: Instant) -> Option<usize> {
        self.paths.iter().position(|hint| now >= hint.ready)
    }

    fn pending(&self, now: Instant) -> bool {
        self.ready_path(now).is_some() || self.sweep_ready(now)
    }

    fn sweep_ready(&self, now: Instant) -> bool {
        self.urgent(now)
            || self.sweep.as_ref().is_some_and(|sweep| !sweep.periodic)
            || self.reconcile_at.is_some_and(|at| now >= at)
    }

    fn urgent(&self, now: Instant) -> bool {
        self.dirty || self.retry.is_some_and(|retry| now >= retry)
    }
}

#[derive(PartialEq, Eq)]
struct DirectoryIdentity {
    inode: (u64, u64),
    created: Option<SystemTime>,
}

impl DirectoryIdentity {
    fn read(directory: &File) -> io::Result<Self> {
        Ok(Self {
            inode: files::identity(directory)?,
            created: directory.metadata()?.created().ok(),
        })
    }
}

struct DirectoryWatch {
    path: PathBuf,
    inode: (u64, u64),
    generation: u64,
}

struct Sweep {
    generation: u64,
    web: Option<DirectoryIdentity>,
    cursor: Vec<files::Position>,
    periodic: bool,
}

#[derive(Serialize)]
pub(super) struct UploadAlert<'a> {
    user: &'a str,
    account_id: NonZeroU64,
    incarnation: &'a str,
    id: &'a str,
}

enum Hint<'a> {
    File(&'a OsStr),
    Created(&'a OsStr),
    Rescan,
    Ignore,
}

fn hint<'a>(path: &Path, mask: Event, name: Option<&'a OsStr>) -> Hint<'a> {
    if mask.intersects(
        Event::IN_DELETE_SELF | Event::IN_MOVE_SELF | Event::IN_IGNORED | Event::IN_UNMOUNT,
    ) {
        return Hint::Rescan;
    }
    let Some(name) = name.filter(|name| {
        !name.is_empty() && *name != "." && *name != ".." && !name.as_bytes().contains(&b'/')
    }) else {
        return Hint::Ignore;
    };
    if path.as_os_str().is_empty() {
        return if name == WEB {
            Hint::Rescan
        } else {
            Hint::Ignore
        };
    }
    if mask.contains(Event::IN_ISDIR) {
        return Hint::Rescan;
    }
    if mask.intersects(Event::IN_CLOSE_WRITE | Event::IN_MOVED_TO) {
        return Hint::File(name);
    }
    if mask.contains(Event::IN_CREATE) {
        return Hint::Created(name);
    }
    Hint::Ignore
}

impl Watcher {
    pub(super) fn pending(&mut self, enabled: bool) -> Option<String> {
        if !enabled {
            if self.enabled_until.is_some() {
                *self = Self::default();
            }
            return None;
        }
        self.enabled();
        self.enabled_until = Some(Instant::now() + ENABLE_LEASE);
        self.next()
    }

    fn enabled(&mut self) -> bool {
        let Some(until) = self.enabled_until else {
            return false;
        };
        if Instant::now() >= until {
            *self = Self::default();
            return false;
        }
        true
    }

    fn reconcile(&mut self, names: Vec<String>) {
        let names: HashSet<String> = names.into_iter().collect();
        let gone: Vec<String> = self
            .accounts
            .keys()
            .filter(|user| !names.contains(*user))
            .cloned()
            .collect();
        for user in gone {
            self.remove_account(&user);
        }
        for user in names {
            self.accounts.entry(user).or_insert_with(|| AccountWatch {
                dirty: true,
                ..AccountWatch::default()
            });
        }
    }

    fn remove_account(&mut self, user: &str) {
        if let Some(account) = self.accounts.remove(user) {
            self.paths -= account.paths.len();
            self.watches -= account.watches.len();
        }
    }

    fn next(&mut self) -> Option<String> {
        let now = Instant::now();
        let (user, _) = next_account(&self.accounts, &mut self.last, |account| {
            account.pending(now)
        })?;
        Some(user.clone())
    }

    pub(super) fn pending_alert(&mut self) -> Option<UploadAlert<'_>> {
        if !self.enabled() {
            return None;
        }
        let (user, account) = next_account(&self.accounts, &mut self.last_alert, |account| {
            account.alerts.is_some()
        })?;
        let (account_id, incarnation) = account.home.as_ref()?;
        Some(UploadAlert {
            user,
            account_id: *account_id,
            incarnation,
            id: account.alerts.as_deref()?,
        })
    }

    fn register(&mut self, user: &str, path: PathBuf, directory: &File, generation: u64) -> bool {
        let Some(account) = self.accounts.get_mut(user) else {
            return false;
        };
        let Some(source) = &account.source else {
            return false;
        };
        let Ok(inode) = files::identity(directory) else {
            return false;
        };
        if let Some(watch) = account
            .inodes
            .get(&inode)
            .and_then(|wd| account.watches.get_mut(wd))
        {
            watch.path = path;
            watch.generation = generation;
            return true;
        }
        if self.watches >= MAX_WATCHES || account.watches.len() >= MAX_ACCOUNT_WATCHES {
            return false;
        }
        let mut flags = Event::IN_ONLYDIR
            | Event::IN_CREATE
            | Event::IN_MOVE
            | Event::IN_DELETE
            | Event::IN_DELETE_SELF
            | Event::IN_MOVE_SELF;
        if !path.as_os_str().is_empty() {
            flags |= Event::IN_CLOSE_WRITE;
        }
        // The proc-fd link refers to a directory already opened with openat2.
        let Ok(wd) = source.add_watch(&directory_path(directory), flags) else {
            return false;
        };
        account.inodes.insert(inode, wd);
        account.watches.insert(
            wd,
            DirectoryWatch {
                path,
                inode,
                generation,
            },
        );
        self.watches += 1;
        true
    }

    fn collect(&mut self) {
        for (user, account) in &mut self.accounts {
            let watches = account.watches.len();
            account.collect(user, &mut self.paths);
            self.watches -= watches - account.watches.len();
        }
    }

    fn retry_path(&mut self, user: &str, path: PathBuf) {
        if let Some(account) = self.accounts.get_mut(user) {
            account.retry_path(&mut self.paths, path);
        }
    }

    fn finish_sweep(&mut self, user: &str, sweep: Sweep, complete: bool) {
        let Some(account) = self.accounts.get_mut(user) else {
            return;
        };
        if !complete {
            if sweep.periodic {
                account.reconcile_at = Some(Instant::now() + RECONCILE_SLICE);
            }
            account.sweep = Some(sweep);
            return;
        }
        account.reconcile_at = Some(Instant::now() + RECONCILE);
        let retired: Vec<_> = account
            .watches
            .iter()
            .filter_map(|(wd, watch)| (watch.generation != sweep.generation).then_some(*wd))
            .collect();
        self.watches -= retired.len();
        for wd in retired {
            account.remove_watch(wd);
        }
        if account.watches.is_empty() {
            account.source = None;
        }
    }
}

fn next_account<'a>(
    accounts: &'a BTreeMap<String, AccountWatch>,
    last: &mut String,
    pending: impl Fn(&AccountWatch) -> bool,
) -> Option<(&'a String, &'a AccountWatch)> {
    let entry = accounts
        .range::<String, _>((Excluded(&*last), Unbounded))
        .chain(accounts.range::<String, _>((Unbounded, Included(&*last))))
        .find(|(_, account)| pending(account))?;
    last.clone_from(entry.0);
    Some(entry)
}

impl AccountWatch {
    fn event(
        &mut self,
        user: &str,
        total: &mut usize,
        wd: WatchDescriptor,
        mask: Event,
        name: Option<&OsStr>,
    ) {
        if mask.contains(Event::IN_Q_OVERFLOW) {
            self.reset_source();
            tracing::warn!(%user, "Guard inotify queue overflowed; rescanning account web root");
            return;
        }
        let Some(watch) = self.watches.get(&wd) else {
            return;
        };
        let hint = hint(&watch.path, mask, name);
        match hint {
            Hint::File(name) | Hint::Created(name) => {
                let path = watch.path.join(name);
                if path.as_os_str().len() >= nix::libc::PATH_MAX as usize {
                    return;
                }
                // A new name can be an already-written inode linked into the
                // tree. Give ordinary creates time to coalesce with close-write.
                let now = Instant::now();
                let created = matches!(hint, Hint::Created(_));
                if let Some(queued) = self.paths.iter_mut().find(|item| item.path == path) {
                    if !created {
                        queued.ready = now;
                    }
                } else {
                    let ready = if created {
                        now + Duration::from_secs(1)
                    } else {
                        now
                    };
                    if !self.queue(total, path, ready) {
                        self.dirty = true;
                    }
                }
            }
            Hint::Rescan => self.dirty = true,
            Hint::Ignore => (),
        }
        if mask.contains(Event::IN_IGNORED) {
            self.remove_watch(wd);
        }
    }

    fn collect(&mut self, user: &str, total: &mut usize) {
        for _ in 0..MAX_EVENT_READS {
            let Some(source) = &self.source else {
                break;
            };
            match source.read_events() {
                Ok(events) => {
                    for event in events {
                        self.event(user, total, event.wd, event.mask, event.name.as_deref());
                        if self.source.is_none() {
                            return;
                        }
                    }
                }
                Err(Errno::EAGAIN) => break,
                Err(Errno::EINTR) => continue,
                Err(error) => {
                    self.reset_source();
                    tracing::warn!(%user, %error, "Guard account inotify queue needs repair");
                    break;
                }
            }
        }
    }
}

pub(crate) async fn watch_uploads(ops: Arc<Operations>) {
    let mut tick = interval(POLL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut discover_at = Instant::now();
    loop {
        tick.tick().await;
        let discover = Instant::now() >= discover_at;
        if discover {
            discover_at = Instant::now() + DISCOVER;
        }
        let ops = ops.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<(), String> {
            if !ops
                .guard
                .uploads()
                .map_err(|error| error.message)?
                .enabled()
            {
                return Ok(());
            }
            let names = discover.then(|| account::account_record_names(&ops.fs));
            let mut watcher = ops.guard.uploads().map_err(|error| error.message)?;
            if !watcher.enabled() {
                return Ok(());
            }
            if let Some(names) = names {
                watcher.reconcile(names.map_err(|error| error.message)?);
            }
            watcher.collect();
            Ok(())
        })
        .await;
        match result {
            Ok(Ok(())) => (),
            Ok(Err(error)) => tracing::warn!(%error, "Guard upload watches need repair"),
            Err(error) => tracing::warn!(%error, "Guard upload watcher failed"),
        }
    }
}

impl Scanner {
    pub(super) fn uploads(&self) -> Result<MutexGuard<'_, Watcher>, ResponseError> {
        self.uploads.lock().map_err(|_| {
            ResponseError::new(ErrorCode::Internal, "Guard upload watcher unavailable.")
        })
    }

    fn watcher(&self) -> io::Result<MutexGuard<'_, Watcher>> {
        self.uploads()
            .map_err(|error| io::Error::other(error.message))
    }

    pub(super) fn scan_uploads(
        &self,
        target: &ScanTarget<'_>,
        identity: (NonZeroU64, String),
        quarantine: &[GuardSeverity],
        ack: Option<&str>,
        deadline: Instant,
    ) -> io::Result<Value> {
        let ScanTarget {
            user, home, store, ..
        } = target;
        let mut watcher = self.watcher()?;
        if !watcher.enabled() {
            return Ok(json!({"alert": null}));
        }
        let Some(account) = watcher.accounts.get_mut(*user) else {
            return Ok(json!({"alert": null}));
        };
        if let Some(ack) = ack {
            if account.home.as_ref() == Some(&identity) && account.alerts.as_deref() == Some(ack) {
                account.alerts = None;
            }
            return Ok(json!({"alert": account.alerts}));
        }
        if account.home.as_ref() != Some(&identity) {
            watcher.remove_account(user);
            watcher.accounts.insert(
                (*user).to_owned(),
                AccountWatch {
                    home: Some(identity),
                    dirty: true,
                    alerts: Some(store::new_id()?),
                    ..AccountWatch::default()
                },
            );
        }
        let Some(account) = watcher.accounts.get_mut(*user) else {
            return Err(io::Error::other("missing Guard account watch"));
        };
        let now = Instant::now();
        let mut sweep = if account.sweep_ready(now) {
            let urgent = account.urgent(now);
            account.reconcile_at = None;
            let mut sweep = account.sweep.take().unwrap_or_else(|| {
                account.dirty = false;
                account.retry = None;
                account.generation = account.generation.wrapping_add(1);
                Sweep {
                    generation: account.generation,
                    web: None,
                    cursor: Vec::new(),
                    periodic: !urgent,
                }
            });
            // An overflow or new directory can expedite a paused periodic walk.
            // Keep the dirty flag for a second walk over entries already visited.
            sweep.periodic &= !urgent;
            Some(sweep)
        } else {
            None
        };
        let has_paths = account.ready_path(now).is_some();
        if sweep.is_none() && !has_paths {
            return Ok(json!({"alert": account.alerts}));
        }
        let mut result = ScanResult {
            // When clamd has been present during upload monitoring, a missing
            // socket may be a service restart. Keep waiting for its verdict.
            clamav: if account.clamav_expected {
                ClamStatus::Active
            } else {
                ClamStatus::Unknown
            },
            ..ScanResult::default()
        };
        drop(watcher);

        let mut found = false;
        let mut recovered = false;
        let mut recovery_pending = false;
        let outcome = (|| {
            let mut records = store.records()?;
            let recovery_end = deadline.min(Instant::now() + TURN / 4);
            for finding in &mut records {
                if !matches!(
                    finding.status,
                    Status::Capturing | Status::Restoring | Status::Conflict | Status::Returning
                ) {
                    continue;
                }
                if Instant::now() >= recovery_end {
                    recovery_pending = true;
                    break;
                }
                let status = finding.status;
                let result = if finding.status == Status::Returning {
                    store.recover_displaced(home, target.owner, finding, recovery_end)
                } else {
                    store.recover(home, finding, recovery_end)
                };
                recovered |= finding.status != status;
                if let Err(error) = result {
                    recovery_pending = true;
                    tracing::debug!(finding = %finding.id, %error, "Guard upload recovery is pending");
                }
            }
            let rules = self.rules()?;
            let mut scan = FileScan::new(target, &rules, quarantine, &mut result, records)?;
            // Reserve time for both sources of work when a catch-up and file
            // hints are pending, so a stream of writes cannot stall the walk.
            let hint_end = deadline.min(Instant::now() + TURN / 2);
            for _ in 0..MAX_HINTS {
                if Instant::now() >= hint_end {
                    break;
                }
                let mut watcher = self.watcher()?;
                let Some(path) = watcher.accounts.get_mut(*user).and_then(|account| {
                    let index = account.ready_path(Instant::now())?;
                    account.paths.remove(index).map(|hint| hint.path)
                }) else {
                    break;
                };
                watcher.paths -= 1;
                drop(watcher);
                found |= self.inspect_upload(&mut scan, path, hint_end)?;
            }
            if let Some(sweep) = &mut sweep {
                let end = deadline.min(Instant::now() + TURN / 2);
                return self.sweep_web(sweep, &mut scan, &mut found, end);
            }
            Ok(true)
        })();

        let mut watcher = self.watcher()?;
        if let Some(account) = watcher.accounts.get_mut(*user) {
            account.clamav_expected |=
                matches!(result.clamav, ClamStatus::Active | ClamStatus::Failed);
            if found || recovered || outcome.is_err() {
                account.alerts = Some(store::new_id()?);
            }
            if outcome.is_err() || recovery_pending {
                // Retry interrupted sweeps and unresolved recovery operations.
                account.schedule_sweep(RETRY_SCAN);
            }
        }
        if let (Some(sweep), Ok(complete)) = (sweep, &outcome) {
            watcher.finish_sweep(user, sweep, *complete);
        }
        let alert = watcher
            .accounts
            .get(*user)
            .and_then(|account| account.alerts.as_deref());
        if let Err(error) = outcome {
            tracing::warn!(%user, %error, "Guard upload scan needs a retry");
        }
        Ok(json!({"alert": alert}))
    }

    fn inspect_upload(
        &self,
        scan: &mut FileScan<'_, '_>,
        path: PathBuf,
        deadline: Instant,
    ) -> io::Result<bool> {
        match scan.inspect(&path, deadline) {
            Ok(inspection) => {
                if inspection.retry {
                    self.watcher()?.retry_path(scan.target.user, path);
                }
                Ok(inspection.changed)
            }
            Err(error) => {
                let user = scan.target.user;
                self.watcher()?.retry_path(user, path);
                tracing::warn!(%user, %error, "Guard upload file needs a retry");
                // The scan may have written a finding before hitting the error.
                Ok(true)
            }
        }
    }

    fn sweep_web(
        &self,
        sweep: &mut Sweep,
        scan: &mut FileScan<'_, '_>,
        found: &mut bool,
        end: Instant,
    ) -> io::Result<bool> {
        let ScanTarget { user, home, .. } = scan.target;
        let web_path = Path::new(WEB);
        let mut watcher = self.watcher()?;
        if let Some(account) = watcher.accounts.get_mut(*user) {
            account.open_source();
        }
        watcher.register(user, PathBuf::new(), home, sweep.generation);
        drop(watcher);
        let web = match files::directory(home, web_path) {
            Ok(web) => web,
            Err(error) if is_skip(&error) => return Ok(true),
            Err(error) => return Err(error),
        };
        let identity = DirectoryIdentity::read(&web)?;
        let mut walk = if sweep.web.as_ref() == Some(&identity) {
            files::Walk::resume(&web, &sweep.cursor)?
        } else {
            sweep.web = Some(identity);
            files::Walk::new(&web)?
        };
        self.watcher()?
            .register(user, web_path.to_owned(), &web, sweep.generation);
        for _ in 0..MAX_SWEEP_ENTRIES {
            if Instant::now() >= end {
                break;
            }
            match walk.step(&web) {
                Some(Ok(files::Entry::File(path))) => {
                    *found |= self.inspect_upload(scan, web_path.join(path), end)?;
                }
                Some(Ok(files::Entry::Directory(path, directory))) => {
                    self.watcher()?.register(
                        user,
                        web_path.join(path),
                        &directory,
                        sweep.generation,
                    );
                }
                Some(Err(error)) if is_skip(&error) => (),
                Some(Err(error)) => return Err(error),
                None => return Ok(true),
            }
        }
        sweep.cursor = walk.positions();
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Write,
        os::{fd::AsRawFd, unix::fs::symlink},
    };

    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    use super::*;
    use crate::guard::tests::{FIXTURE, Fixture};

    fn start(watcher: &mut Watcher, users: Vec<String>) {
        watcher.pending(true);
        watcher.reconcile(users);
    }

    async fn scan_params(fixture: &Fixture) -> Value {
        let pending = fixture
            .call("guard.upload_pending", json!({"enabled": true}))
            .await;
        assert_eq!(pending["result"]["user"], "alice", "{pending}");
        let incarnation = pending["result"]["incarnation"].as_str().unwrap();
        json!({"user":"alice", "incarnation":incarnation, "quarantine":["medium"]})
    }

    async fn watch_alice(fixture: &Fixture, root: &Path) -> Value {
        fs::create_dir_all(root).unwrap();
        start(
            &mut fixture.ops.guard.uploads().unwrap(),
            vec!["alice".into()],
        );
        let scan = scan_params(fixture).await;
        let first = fixture.call("guard.upload_scan", scan.clone()).await;
        assert_eq!(first["ok"], true, "{first}");
        assert!(first["result"]["alert"].is_string(), "{first}");
        let mut ack = scan.clone();
        ack["ack"] = first["result"]["alert"].clone();
        let receipt = fixture.call("guard.upload_scan", ack).await;
        assert_eq!(receipt["result"]["alert"], Value::Null);
        scan
    }

    fn make_retry_ready(fixture: &Fixture, path: &str) {
        let mut watcher = fixture.ops.guard.uploads().unwrap();
        let account = watcher.accounts.get_mut("alice").unwrap();
        assert!(!account.dirty);
        assert!(account.sweep.is_none());
        let retry = account
            .paths
            .iter_mut()
            .find(|hint| hint.path == Path::new(path))
            .unwrap();
        assert!(retry.ready > Instant::now());
        retry.ready = Instant::now();
        assert_eq!(watcher.next().as_deref(), Some("alice"));
    }

    #[test]
    fn filters_kernel_event_fixtures() {
        let web = Path::new(WEB);
        let name = Some(OsStr::new("index.php"));
        assert!(matches!(
            hint(web, Event::IN_CLOSE_WRITE, name),
            Hint::File(_)
        ));
        assert!(matches!(hint(web, Event::IN_MOVED_TO, name), Hint::File(_)));
        assert!(matches!(
            hint(web, Event::IN_MOVED_TO | Event::IN_ISDIR, name),
            Hint::Rescan
        ));
        assert!(matches!(hint(web, Event::IN_MOVE_SELF, None), Hint::Rescan));
        assert!(matches!(
            hint(web, Event::IN_MOVED_FROM, name),
            Hint::Ignore
        ));
        assert!(matches!(
            hint(web, Event::IN_CREATE, name),
            Hint::Created(_)
        ));
        assert!(matches!(
            hint(web, Event::IN_CLOSE_WRITE, Some(OsStr::new("../file"))),
            Hint::Ignore
        ));
        assert!(matches!(
            hint(Path::new(""), Event::IN_CLOSE_WRITE, name),
            Hint::Ignore
        ));
        assert!(matches!(
            hint(Path::new(""), Event::IN_MOVED_TO, Some(OsStr::new(WEB))),
            Hint::Rescan
        ));
    }

    #[test]
    fn bounds_and_coalesces_file_hints_and_rotates_accounts_under_pressure() {
        let mut watcher = Watcher::default();
        let root = tempfile::tempdir().unwrap();
        let users: Vec<_> = (0..=MAX_PATHS / MAX_ACCOUNT_PATHS)
            .map(|index| format!("user{index:03}"))
            .collect();
        start(&mut watcher, users.clone());
        let mut watches = Vec::new();
        for user in &users {
            let path = root.path().join(user);
            fs::create_dir(&path).unwrap();
            watcher.accounts.get_mut(user).unwrap().open_source();
            assert!(watcher.register(user, WEB.into(), &File::open(path).unwrap(), 1));
            let account = watcher.accounts.get_mut(user).unwrap();
            account.dirty = false;
            watches.push(*account.watches.keys().next().unwrap());
        }

        for (user, wd) in users.iter().zip(watches) {
            let account = watcher.accounts.get_mut(user).unwrap();
            for file in 0..MAX_ACCOUNT_PATHS {
                let name = format!("file{file}");
                for mask in [Event::IN_CLOSE_WRITE, Event::IN_MOVED_TO] {
                    account.event(user, &mut watcher.paths, wd, mask, Some(OsStr::new(&name)));
                }
            }
            if user == &users[0] {
                account.event(
                    user,
                    &mut watcher.paths,
                    wd,
                    Event::IN_CLOSE_WRITE,
                    Some(OsStr::new("extra")),
                );
                assert_eq!(watcher.paths, MAX_ACCOUNT_PATHS);
                assert!(account.dirty);
                account.retry_path(&mut watcher.paths, PathBuf::from("web/other"));
                assert!(account.retry.is_some());
                assert_eq!(watcher.paths, MAX_ACCOUNT_PATHS);
            }
        }
        assert_eq!(watcher.paths, MAX_PATHS);
        let last = watcher.accounts.last_key_value().unwrap().1;
        assert!(last.paths.is_empty());
        assert!(last.dirty);
        for user in &users {
            assert_eq!(watcher.next().as_ref(), Some(user));
        }
        assert_eq!(watcher.next(), Some(users[0].clone()));

        watcher.reconcile(vec![users.last().unwrap().clone()]);
        assert_eq!(watcher.paths, 0);
        assert_eq!(watcher.accounts.len(), 1);
    }

    #[test]
    fn overflow_only_rebuilds_the_affected_account_watches() {
        let mut watcher = Watcher::default();
        let root = tempfile::tempdir().unwrap();
        start(&mut watcher, vec!["alice".into(), "bobby".into()]);
        for user in ["alice", "bobby"] {
            let web = root.path().join(user);
            fs::create_dir(&web).unwrap();
            watcher.accounts.get_mut(user).unwrap().open_source();
            assert!(watcher.register(user, WEB.into(), &File::open(web).unwrap(), 1));
            watcher.accounts.get_mut(user).unwrap().dirty = false;
        }

        let alice = watcher.accounts.get_mut("alice").unwrap();
        let wd = *alice.watches.keys().next().unwrap();
        alice.event("alice", &mut watcher.paths, wd, Event::IN_Q_OVERFLOW, None);
        watcher.watches -= 1;
        assert!(alice.dirty && alice.source.is_none());
        assert!(alice.watches.is_empty());
        assert!(!watcher.accounts["bobby"].dirty);
        assert_eq!(watcher.accounts["bobby"].watches.len(), 1);
        fs::write(root.path().join("bobby/index.php"), b"inert").unwrap();
        watcher.collect();
        assert_eq!(watcher.next().as_deref(), Some("alice"));
        assert_eq!(watcher.next().as_deref(), Some("bobby"));
        let bobby = &watcher.accounts["bobby"];
        assert_eq!(bobby.paths[0].path, Path::new("web/index.php"));
        assert!(!bobby.dirty);
    }

    #[tokio::test]
    async fn healthy_watches_reconcile_missed_changes_in_bounded_round_robin_slices() {
        let fixture = Fixture::new();
        let alice = fixture.path("home/alice/web");
        let bobby = fixture.path("home/bobby/web");
        for web in [&alice, &bobby] {
            fs::create_dir_all(web).unwrap();
        }
        for index in 0..=MAX_SWEEP_ENTRIES {
            fs::write(alice.join(format!("clean-{index}.php")), b"clean").unwrap();
        }
        let missed = bobby.join("index.php");
        fs::write(&missed, b"clean").unwrap();
        let staging = fixture.path("home/bobby/public/alias.php");
        fs::hard_link(&missed, &staging).unwrap();
        start(
            &mut fixture.ops.guard.uploads().unwrap(),
            vec!["alice".into(), "bobby".into()],
        );

        let alice_params = scan_params(&fixture).await;
        let pending = fixture
            .call("guard.upload_pending", json!({"enabled": true}))
            .await;
        assert_eq!(pending["result"]["user"], "bobby", "{pending}");
        let bobby_params = json!({"user": "bobby", "incarnation": pending["result"]["incarnation"], "quarantine": ["medium"]});
        for params in [&alice_params, &bobby_params, &alice_params] {
            let result = fixture.call("guard.upload_scan", params.clone()).await;
            assert_eq!(result["ok"], true, "{result}");
        }

        // A write through the alias outside web bypasses the directory watch.
        fs::write(&staging, FIXTURE).unwrap();
        fs::remove_file(staging).unwrap();
        {
            let mut watcher = fixture.ops.guard.uploads().unwrap();
            watcher.collect();
            assert_eq!(watcher.next(), None);
            for account in watcher.accounts.values_mut() {
                assert!(account.source.is_some());
                assert!(account.reconcile_at.is_some());
                account.reconcile_at = Some(Instant::now());
            }
            assert_eq!(watcher.next().as_deref(), Some("alice"));
        }
        let result = fixture
            .call("guard.upload_scan", alice_params.clone())
            .await;
        assert_eq!(result["ok"], true, "{result}");
        {
            let mut watcher = fixture.ops.guard.uploads().unwrap();
            let account = &watcher.accounts["alice"];
            assert!(
                account
                    .sweep
                    .as_ref()
                    .is_some_and(|sweep| sweep.periodic && !sweep.cursor.is_empty())
            );
            assert!(!account.pending(Instant::now()));
            assert_eq!(watcher.next().as_deref(), Some("bobby"));
        }
        let result = fixture.call("guard.upload_scan", bobby_params).await;
        assert_eq!(result["ok"], true, "{result}");
        assert!(!missed.exists());
        assert_eq!(fixture.findings("bobby").await[0]["status"], "quarantined");
    }

    #[tokio::test]
    async fn upload_retries_a_busy_snapshot_without_another_event() {
        use nix::libc;

        let fixture = Fixture::new();
        let root = fixture.path("home/alice/web");
        let scan = watch_alice(&fixture, &root).await;
        let path = root.join("busy.php");
        fs::write(&path, FIXTURE).unwrap();
        let leased = File::options().write(true).open(&path).unwrap();
        let fd = leased.as_raw_fd();
        // SAFETY: The descriptor stays open until the first scan returns.
        let result = Errno::result(unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) });
        if matches!(result, Err(Errno::EINVAL | Errno::EOPNOTSUPP)) {
            eprintln!("This filesystem does not support write leases");
            return;
        }
        result.unwrap();
        // SAFETY: Suppress the lease notification's SIGIO for the test runner.
        Errno::result(unsafe { libc::fcntl(fd, libc::F_SETOWN, 0) }).unwrap();
        fixture.ops.guard.uploads().unwrap().collect();
        let first = fixture.call("guard.upload_scan", scan.clone()).await;
        drop(leased);
        assert_eq!(first["result"]["alert"], Value::Null, "{first}");
        assert!(path.exists());

        // Leave kernel events unread, including the close of the lease holder.
        make_retry_ready(&fixture, "web/busy.php");
        assert_eq!(fixture.call("guard.upload_scan", scan).await["ok"], true);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn upload_retries_a_failed_detector_without_another_event() {
        let fixture = Fixture::new();
        let root = fixture.path("home/alice/web");
        let mut scan = watch_alice(&fixture, &root).await;
        scan["quarantine"] = json!(["high"]);
        let socket = fixture.path("run/clamav/clamd.ctl");
        fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        let daemon = tokio::spawn(async move {
            for verdict in [
                "stream: failed ERROR\0",
                "stream: Inert-Test-Signature FOUND\0",
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut command = [0; 10];
                stream.read_exact(&mut command).await.unwrap();
                assert_eq!(&command, b"zINSTREAM\0");
                let mut sample = [0; 5];
                assert_eq!(stream.read_u32().await.unwrap(), sample.len() as u32);
                stream.read_exact(&mut sample).await.unwrap();
                assert_eq!(&sample, b"inert");
                assert_eq!(stream.read_u32().await.unwrap(), 0);
                stream.write_all(verdict.as_bytes()).await.unwrap();
            }
        });
        let path = root.join("detector.txt");
        fs::write(&path, b"inert").unwrap();
        fixture.ops.guard.uploads().unwrap().collect();
        let first = fixture.call("guard.upload_scan", scan.clone()).await;
        assert_eq!(first["result"]["alert"], Value::Null, "{first}");
        assert!(path.exists());

        let paused = socket.with_extension("paused");
        fs::rename(&socket, &paused).unwrap();
        make_retry_ready(&fixture, "web/detector.txt");
        let disconnected = fixture.call("guard.upload_scan", scan.clone()).await;
        assert_eq!(
            disconnected["result"]["alert"],
            Value::Null,
            "{disconnected}"
        );
        assert!(path.exists());
        fs::rename(paused, socket).unwrap();

        make_retry_ready(&fixture, "web/detector.txt");
        assert_eq!(fixture.call("guard.upload_scan", scan).await["ok"], true);
        assert!(!path.exists());
        daemon.await.unwrap();
    }

    #[tokio::test]
    async fn upload_rejects_a_replaced_home_before_opening_the_old_account_store() {
        let fixture = Fixture::new();
        let root = fixture.path("home/alice/web");
        fs::create_dir_all(&root).unwrap();
        start(
            &mut fixture.ops.guard.uploads().unwrap(),
            vec!["alice".into()],
        );
        let stale = scan_params(&fixture).await;
        let old_home = fixture.path("home/alice");
        fs::rename(&old_home, fixture.path("home/previous-alice")).unwrap();
        fs::create_dir_all(&root).unwrap();
        let path = root.join("new.php");
        fs::write(&path, FIXTURE).unwrap();

        let result = fixture.call("guard.upload_scan", stale.clone()).await;
        assert_eq!(result["error"]["code"], "conflict", "{result}");
        assert!(path.exists());
        assert!(!fixture.path("home/.lpanel-guard").exists());

        let mut current = scan_params(&fixture).await;
        assert_ne!(stale["incarnation"], current["incarnation"]);
        current["account_id"] = json!(3);
        assert_eq!(fixture.call("guard.upload_scan", current).await["ok"], true);
        assert!(!path.exists());
        let page = fixture
            .call("guard.list", json!({"user": "alice", "account_id": 3}))
            .await;
        assert_eq!(page["result"]["items"][0]["status"], "quarantined");
    }

    #[tokio::test]
    async fn upload_does_not_quarantine_a_paused_writer() {
        let fixture = Fixture::new();
        let web = fixture.path("home/alice/web");
        let scan = watch_alice(&fixture, &web).await;
        let created = web.join("created.php");
        let moved = web.join("moved.php");
        let staging = fixture.path("home/alice/public/moved.php");
        let mut creating = File::create(&created).unwrap();
        let mut moving = File::create(&staging).unwrap();
        for writer in [&mut creating, &mut moving] {
            writer.write_all(FIXTURE).unwrap();
        }
        fs::rename(&staging, &moved).unwrap();
        fixture.ops.guard.uploads().unwrap().collect();
        make_retry_ready(&fixture, "web/created.php");
        // Also exercise catch-up, which cannot rely on a close event.
        fixture
            .ops
            .guard
            .uploads()
            .unwrap()
            .accounts
            .get_mut("alice")
            .unwrap()
            .dirty = true;
        let result = fixture.call("guard.upload_scan", scan.clone()).await;
        assert_eq!(result["ok"], true, "{result}");
        for path in [&created, &moved] {
            assert_eq!(fs::read(path).unwrap(), FIXTURE);
        }
        let audit = fixture.call("guard.audit", json!({})).await;
        assert_eq!(audit["result"]["event"], Value::Null);

        for mut writer in [creating, moving] {
            writer.write_all(b" completed upload").unwrap();
        }
        fixture.ops.guard.uploads().unwrap().collect();
        let result = fixture.call("guard.upload_scan", scan).await;
        assert_eq!(result["ok"], true, "{result}");
        assert!(!created.exists());
        assert!(!moved.exists());
        let store = fixture.store();
        let records = store.records().unwrap();
        let quarantined: Vec<_> = records
            .iter()
            .filter(|finding| finding.status == Status::Quarantined)
            .collect();
        assert_eq!(quarantined.len(), 2);
        for finding in quarantined {
            assert_eq!(
                store.read_payload(finding).unwrap(),
                [FIXTURE, b" completed upload"].concat()
            );
        }
    }

    #[tokio::test]
    async fn automatic_quarantine_audit_outlives_deleted_and_expired_findings() {
        let fixture = Fixture::new();
        let root = fixture.path("home/alice/web");
        let scan = watch_alice(&fixture, &root).await;
        let path = root.join("existing.php");
        let manual_path = fixture.path("home/alice/public/manual.php");
        for path in [&path, &manual_path] {
            fs::write(path, FIXTURE).unwrap();
        }
        fixture.scan("alice", &[]).await;
        let findings = fixture.findings("alice").await;
        let existing_id = findings
            .as_array()
            .unwrap()
            .iter()
            .find(|item| {
                item["path"] == "/home/alice/web/existing.php" && item["status"] == "detected"
            })
            .unwrap()["id"]
            .as_str()
            .unwrap();
        let manual_id = findings
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"] == "/home/alice/public/manual.php")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        let manual = fixture
            .call(
                "guard.quarantine",
                json!({"user": "alice", "id": manual_id}),
            )
            .await;
        assert_eq!(manual["result"]["status"], "quarantined", "{manual}");

        fixture.ops.guard.uploads().unwrap().collect();
        let result = fixture.call("guard.upload_scan", scan).await;
        assert!(result["result"]["alert"].is_string(), "{result}");
        assert!(!path.exists());
        let deleted = fixture
            .call("guard.delete", json!({"user": "alice", "id": existing_id}))
            .await;
        assert_eq!(deleted["result"]["status"], "deleted", "{deleted}");
        let store = fixture.store();
        let mut finding = store.read(existing_id).unwrap();
        assert!(store.expire(&mut finding, store::now()).unwrap());
        assert_eq!(fixture.findings("alice").await.as_array().unwrap().len(), 1);

        // The audit RPC uses durable state even with no watcher running.
        let disabled = fixture
            .call("guard.upload_pending", json!({"enabled": false}))
            .await;
        assert_eq!(disabled["ok"], true, "{disabled}");
        let event = fixture.call("guard.audit", json!({})).await;
        assert_eq!(event["result"]["event"]["id"], existing_id);
        assert_eq!(event["result"]["event"]["account_id"], 1);
        assert_eq!(
            event["result"]["event"]["path"],
            "/home/alice/web/existing.php"
        );
        let invalid = fixture
            .call("guard.audit", json!({"ack": "../outside"}))
            .await;
        assert_eq!(invalid["error"]["code"], "validation");
        let replay = fixture.call("guard.audit", json!({})).await;
        assert_eq!(event, replay);
        for _ in 0..2 {
            let ack = fixture
                .call("guard.audit", json!({"user": "alice", "ack": existing_id}))
                .await;
            assert_eq!(ack["ok"], true, "{ack}");
        }
        let empty = fixture.call("guard.audit", json!({})).await;
        assert_eq!(empty["result"]["event"], Value::Null);
    }

    #[tokio::test]
    async fn watches_existing_and_moved_web_trees_with_guard_policy_and_alert_receipts() {
        let fixture = Fixture::new();
        let web = fixture.path("home/alice/web");
        let root = web.join("example.test/public_html");
        fs::create_dir_all(&root).unwrap();
        let updated = root.join("index.php");
        fs::write(&updated, b"clean").unwrap();
        let outside = fixture.path("home/bobby/public/other.php");
        fs::write(&outside, FIXTURE).unwrap();

        assert_eq!(
            fixture
                .call("guard.upload_pending", json!({"enabled":false}))
                .await["result"]["user"],
            Value::Null
        );
        assert_eq!(
            fixture
                .call(
                    "guard.upload_pending",
                    json!({"enabled":true,"user":"alice"})
                )
                .await["ok"],
            false
        );
        {
            let mut watcher = fixture.ops.guard.uploads().unwrap();
            start(&mut watcher, vec!["alice".into()]);
        }
        let scan = scan_params(&fixture).await;
        let initial = fixture.call("guard.upload_scan", scan.clone()).await;
        assert_eq!(initial["ok"], true, "{initial}");
        let initial_receipt = initial["result"]["alert"].as_str().unwrap();

        fs::write(&updated, FIXTURE).unwrap();
        let staging = fixture.path("home/alice/public");
        let moved_file = root.join("moved.php");
        fs::write(staging.join("moved.php"), FIXTURE).unwrap();
        fs::rename(staging.join("moved.php"), &moved_file).unwrap();
        let incoming = staging.join("incoming");
        fs::create_dir(&incoming).unwrap();
        fs::write(incoming.join("nested.php"), FIXTURE).unwrap();
        symlink(&outside, incoming.join("outside.php")).unwrap();
        let imported_file = root.join("incoming/nested.php");
        fs::rename(incoming, root.join("incoming")).unwrap();

        {
            let mut watcher = fixture.ops.guard.uploads().unwrap();
            watcher.collect();
            assert!(
                watcher.accounts["alice"]
                    .paths
                    .iter()
                    .any(|hint| hint.path == Path::new("web/example.test/public_html/index.php"))
            );
            assert!(watcher.accounts["alice"].dirty);
        }
        let result = fixture.call("guard.upload_scan", scan.clone()).await;
        assert_eq!(result["ok"], true, "{result}");
        let receipt = result["result"]["alert"].as_str().unwrap();
        assert_ne!(initial_receipt, receipt);
        for path in [updated, moved_file, imported_file] {
            assert!(!path.exists(), "{}", path.display());
        }
        assert_eq!(fs::read(&outside).unwrap(), FIXTURE);
        let findings = fixture.findings("alice").await;
        assert_eq!(findings.as_array().unwrap().len(), 3);
        assert!(
            findings
                .as_array()
                .unwrap()
                .iter()
                .all(|finding| finding["status"] == "quarantined")
        );

        let stale = fixture
            .call("guard.upload_scan", {
                let mut stale_scan = scan.clone();
                stale_scan["ack"] = json!(initial_receipt);
                stale_scan
            })
            .await;
        assert_eq!(stale["result"]["alert"], receipt);
        let ack = fixture
            .call("guard.upload_scan", {
                let mut ack_scan = scan.clone();
                ack_scan["ack"] = json!(receipt);
                ack_scan
            })
            .await;
        assert_eq!(ack["result"]["alert"], Value::Null);

        let after = root.join("incoming/after.php");
        fs::write(&after, FIXTURE).unwrap();
        fixture.ops.guard.uploads().unwrap().collect();
        let result = fixture.call("guard.upload_scan", scan.clone()).await;
        assert_eq!(result["ok"], true, "{result}");
        assert!(!after.exists(), "the imported directory is now watched");

        let linked = root.join("linked.php");
        let source = staging.join("source.php");
        fs::write(&source, FIXTURE).unwrap();
        fs::hard_link(&source, &linked).unwrap();
        fs::remove_file(source).unwrap();
        fixture.ops.guard.uploads().unwrap().collect();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let result = fixture.call("guard.upload_scan", scan).await;
        assert_eq!(result["ok"], true, "{result}");
        assert!(!linked.exists());
        assert_eq!(fixture.findings("alice").await.as_array().unwrap().len(), 5);
    }
}
