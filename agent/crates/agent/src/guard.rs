use std::{
    collections::HashSet,
    fs::{self, File, ReadDir},
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, GuardAction, GuardParams, GuardSeverity},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{
    sync::Mutex as AsyncMutex,
    task::spawn_blocking,
    time::{Instant, timeout_at},
};

use crate::{
    account,
    fs_root::{FsRoot, Owner, directory_path},
    operations::{Operations, timed_out},
};

mod detectors;
mod files;
mod store;
mod watch;

pub(crate) use watch::watch_uploads;

use detectors::ClamStatus;
pub(crate) use store::forget_account;
use store::{AuditQueue, Finding, Status, Store};

const PAGE_ENTRIES: usize = 256;
const BATCH_TIME: Duration = Duration::from_secs(4);
const FILE_SCAN_TIME: Duration = Duration::from_secs(4);

#[derive(Default)]
pub(crate) struct Scanner {
    rules: Mutex<Option<Arc<yara::Rules>>>,
    prune: Arc<AsyncMutex<Option<Prune>>>,
    uploads: Mutex<watch::Watcher>,
    audit_last: Mutex<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    id: String,
    identity: (u64, u64),
    owner: Owner,
    cursor: Vec<files::Position>,
    recovery_before: Option<String>,
    recovery_complete: bool,
    result: ScanResult,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ScanResult {
    complete: bool,
    scanned: u32,
    skipped: u32,
    #[serde(default)]
    busy: u32,
    errors: u32,
    clamav: ClamStatus,
    first_unrecorded_path: Option<String>,
    #[serde(skip)]
    last_path: Option<String>,
}

struct Prune {
    scopes: ReadDir,
    _root: File,
    pending: Option<(PathBuf, Vec<String>)>,
}

struct ScanTarget<'a> {
    fs: &'a FsRoot,
    user: &'a str,
    home: &'a File,
    store: Store<'a>,
    owner: Owner,
}

pub(crate) async fn dispatch(
    ops: &Operations,
    action: GuardAction,
    params: &Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let params = validate::guard_params(action, params, &ops.fs.system_path("/etc/passwd"))?;
    if let GuardParams::UploadPending { enabled } = params {
        return upload_pending(ops, enabled, deadline).await;
    }
    if let GuardParams::UploadAlertPending {} = params {
        return Ok(json!({"alert": ops.guard.uploads()?.pending_alert()}));
    }
    let slots = if matches!(
        params,
        GuardParams::List {
            incarnation: Some(_),
            ..
        } | GuardParams::UploadScan { ack: Some(_), .. }
    ) {
        &ops.guard_alert_slot
    } else {
        &ops.guard_slots
    };
    let slot = slots.clone().try_acquire_owned().map_err(|_| {
        ResponseError::new(ErrorCode::Conflict, "Guard is busy. Try again shortly.")
    })?;
    let prune = if matches!(params, GuardParams::Prune { .. }) {
        Some(
            timeout_at(deadline, ops.guard.prune.clone().lock_owned())
                .await
                .map_err(|_| timed_out())?,
        )
    } else {
        None
    };
    if matches!(params, GuardParams::UploadScan { ack: None, .. })
        && ops.guard_slots.available_permits() == 0
    {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "Guard is busy. Try again shortly.",
        ));
    }
    let target = match &params {
        GuardParams::Scan {
            user, account_id, ..
        }
        | GuardParams::UploadScan {
            user, account_id, ..
        }
        | GuardParams::List {
            user, account_id, ..
        }
        | GuardParams::Quarantine {
            user, account_id, ..
        }
        | GuardParams::Restore {
            user, account_id, ..
        }
        | GuardParams::Recover {
            user, account_id, ..
        }
        | GuardParams::Delete {
            user, account_id, ..
        }
        | GuardParams::Allow {
            user, account_id, ..
        }
        | GuardParams::Unallow {
            user, account_id, ..
        } => Some((user.clone(), *account_id)),
        GuardParams::Prune { .. }
        | GuardParams::UploadPending { .. }
        | GuardParams::UploadAlertPending {}
        | GuardParams::Audit { .. } => None,
    };
    let nonblocking = matches!(
        params,
        GuardParams::UploadScan { .. }
            | GuardParams::List {
                incarnation: Some(_),
                ..
            }
    );
    let lifecycle = match &target {
        Some((user, _)) if nonblocking => Some(
            ops.try_lock_account_database(user)?
                .ok_or_else(upload_busy)?,
        ),
        Some((user, _)) => Some(ops.lock_account_database(user, deadline).await?),
        None => None,
    };
    let ops = ops.clone();
    spawn_blocking(move || {
        let _slot = slot;
        let _lifecycle = lifecycle;
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let fs = &ops.fs;
        if let GuardParams::Prune { retention_days } = params {
            let mut progress = prune.ok_or_else(|| {
                ResponseError::new(ErrorCode::Internal, "Guard retention cursor unavailable.")
            })?;
            return Prune::batch(&mut progress, &ops, retention_days, deadline).map_err(rpc_error);
        }
        if let GuardParams::Audit { ack, user } = params {
            let audit = AuditQueue::open(fs).map_err(rpc_error)?;
            if let Some(id) = ack {
                if let Some((queue, event)) =
                    audit.receipt(&id, user.as_deref()).map_err(rpc_error)?
                {
                    let _account = ops
                        .try_lock_account_database(&event.user)?
                        .ok_or_else(upload_busy)?;
                    audit.acknowledge(&event, &queue).map_err(rpc_error)?;
                }
                return Ok(json!({"event": null}));
            }
            let mut last = ops.guard.audit_last.try_lock().map_err(|_| upload_busy())?;
            return Ok(json!({"event": audit.pending(&mut last).map_err(rpc_error)?}));
        }
        let (user, account_id) = target.ok_or_else(|| {
            ResponseError::new(ErrorCode::Internal, "Guard account target unavailable.")
        })?;
        let owner = account::guard_owner(fs, &user)?;
        let home = files::home(fs, &user, owner).map_err(rpc_error)?;
        let incarnation = match &params {
            GuardParams::UploadScan { incarnation, .. } => Some(incarnation.as_str()),
            GuardParams::List { incarnation, .. } => incarnation.as_deref(),
            _ => None,
        };
        let store = if let Some(incarnation) = incarnation {
            let current = Store::incarnation(fs, &user, &home).map_err(rpc_error)?;
            if current != incarnation {
                return Err(ResponseError::new(
                    ErrorCode::Conflict,
                    "The Guard request no longer matches this account.",
                ));
            }
            Store::for_incarnation(fs, &user, account_id, &current)
        } else {
            Store::account(fs, &user, account_id, &home)
        }
        .map_err(rpc_error)?;
        if let GuardParams::List {
            before,
            quarantined,
            ..
        } = params
        {
            return store
                .list(&user, before.as_deref(), quarantined)
                .map_err(rpc_error);
        }
        ops.guard
            .account(
                &ScanTarget {
                    fs,
                    user: &user,
                    home: &home,
                    store,
                    owner,
                },
                params,
                deadline,
            )
            .map_err(rpc_error)
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "Guard worker failed");
        ResponseError::new(ErrorCode::Internal, "Guard worker failed.")
    })?
}

async fn upload_pending(
    ops: &Operations,
    enabled: bool,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let Some(user) = ops.guard.uploads()?.pending(enabled) else {
        return Ok(json!({"user": null, "incarnation": null}));
    };
    let slot = ops
        .guard_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| upload_busy())?;
    let lifecycle = ops
        .try_lock_account_database(&user)?
        .ok_or_else(upload_busy)?;
    let fs = ops.fs.clone();
    spawn_blocking(move || {
        let _slot = slot;
        let _lifecycle = lifecycle;
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        let owner = account::guard_owner(&fs, &user)?;
        let home = files::home(&fs, &user, owner).map_err(rpc_error)?;
        let incarnation = Store::incarnation(&fs, &user, &home).map_err(rpc_error)?;
        Ok(json!({"user": user, "incarnation": incarnation}))
    })
    .await
    .map_err(|error| {
        tracing::error!(%error, "Guard upload account lookup failed");
        ResponseError::new(ErrorCode::Internal, "Guard worker failed.")
    })?
}

fn upload_busy() -> ResponseError {
    ResponseError::new(
        ErrorCode::Conflict,
        "Guard account is busy. Try again shortly.",
    )
}

fn rpc_error(error: io::Error) -> ResponseError {
    match error.kind() {
        io::ErrorKind::NotFound => ResponseError::new(
            ErrorCode::NotFound,
            "Guard account or finding is unavailable.",
        ),
        io::ErrorKind::AlreadyExists => ResponseError::new(ErrorCode::Conflict, error.to_string()),
        io::ErrorKind::WouldBlock => ResponseError::new(
            ErrorCode::Conflict,
            "Guard file is busy. Try again shortly.",
        ),
        io::ErrorKind::TimedOut => timed_out(),
        _ => {
            tracing::warn!(%error, "Guard operation failed");
            ResponseError::new(
                ErrorCode::Internal,
                "Guard could not complete the operation.",
            )
        }
    }
}

impl Scanner {
    fn rules(&self) -> io::Result<Arc<yara::Rules>> {
        let mut rules = self
            .rules
            .lock()
            .map_err(|_| io::Error::other("Guard YARA rules unavailable"))?;
        if let Some(rules) = rules.as_ref() {
            return Ok(rules.clone());
        }
        let compiled = Arc::new(detectors::compile()?);
        *rules = Some(compiled.clone());
        Ok(compiled)
    }

    fn account(
        &self,
        target: &ScanTarget<'_>,
        params: GuardParams,
        deadline: Instant,
    ) -> io::Result<Value> {
        let ScanTarget {
            fs,
            user,
            home,
            store,
            owner,
        } = target;
        match params {
            GuardParams::Scan {
                scan_id,
                start,
                quarantine,
                ..
            } => {
                let identity = files::identity(home)?;
                let mut scan = match store.scan()?.filter(|scan| {
                    scan.id == scan_id && scan.owner == *owner && scan.identity == identity
                }) {
                    Some(scan) => scan,
                    None if start => {
                        let scan = Scan {
                            id: scan_id,
                            identity,
                            owner: *owner,
                            cursor: files::Walk::new(home)?.positions(),
                            recovery_before: None,
                            recovery_complete: false,
                            result: ScanResult::default(),
                        };
                        store.save_scan(&scan)?;
                        return serde_json::to_value(scan.result).map_err(io::Error::other);
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "The Guard scan no longer matches this account.",
                        ));
                    }
                };
                if !start && !scan.result.complete {
                    let rules = self.rules()?;
                    scan.batch(target, &rules, &quarantine, deadline)?;
                    store.save_scan(&scan)?;
                }
                let mut response = serde_json::to_value(&scan.result).map_err(io::Error::other)?;
                if !scan.result.complete
                    && let Some(path) = scan.result.last_path
                {
                    response["last_path"] = json!(path);
                }
                Ok(response)
            }
            GuardParams::UploadScan {
                account_id,
                incarnation,
                quarantine,
                ack,
                ..
            } => self.scan_uploads(
                target,
                (account_id, incarnation),
                &quarantine,
                ack.as_deref(),
                deadline,
            ),
            GuardParams::Unallow { id, .. } => {
                store.unallow(&id)?;
                Ok(json!({}))
            }
            GuardParams::Allow { id, kind, .. } => {
                store.allow(&store.read(&id)?, kind)?;
                Ok(json!({}))
            }
            GuardParams::Quarantine { id, .. } => {
                let mut finding = store.read(&id)?;
                store.recover(home, &mut finding, deadline)?;
                if finding.status == Status::Quarantined {
                    return Ok(finding.view(user));
                }
                if finding.status != Status::Detected {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "Only live findings can be quarantined.",
                    ));
                }
                let (dir, name) = files::parent(home, finding.relative_path())?;
                let (file, bytes) = files::snapshot(&dir, &name, owner.uid, deadline)?;
                if files::sha256(&bytes) != finding.sha256 {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "The original file changed. Scan again before quarantining it.",
                    ));
                }
                if store::allowed(&store.exceptions()?, &finding.relative, &finding.sha256) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "Remove the matching allow-list entry before quarantining this file.",
                    ));
                }
                if !store.can_capture(&store.records()?, file.size)? {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "Guard quarantine storage is full.",
                    ));
                }
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                finding.file = file;
                store.capture(home, &mut finding, &bytes, false, deadline)?;
                Ok(finding.view(user))
            }
            GuardParams::Restore { id, .. } => {
                let mut finding = store.read(&id)?;
                store.recover(home, &mut finding, deadline)?;
                if finding.status == Status::Restored {
                    return Ok(finding.view(user));
                }
                if finding.status != Status::Quarantined {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "Only quarantined files can be restored.",
                    ));
                }
                store.verify_restorable(&finding)?;
                let bytes = store.read_payload(&finding)?;
                let rules = self.rules()?;
                let mut detections = detectors::yara(&rules, finding.relative_path(), &bytes)?;
                let mut clamav = detectors::Clamav::new(ClamStatus::Unknown);
                detections.extend(clamav.scan(fs, &bytes, deadline).unwrap_or_default());
                if clamav.status == ClamStatus::Failed
                    || (clamav.status == ClamStatus::Unavailable
                        && finding
                            .detections
                            .iter()
                            .any(|item| item.rule.starts_with("clamav:")))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "ClamAV did not return a verdict. Retry when it is available.",
                    ));
                }
                if !detections.is_empty()
                    && !store::allowed(&store.exceptions()?, &finding.relative, &finding.sha256)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "The re-scan still flags this file. Add an allow-list entry to restore it.",
                    ));
                }
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                store.restore(home, &mut finding, &bytes)?;
                Ok(finding.view(user))
            }
            GuardParams::Recover { id, .. } => {
                let mut finding = store.read(&id)?;
                store.recover_displaced(home, *owner, &mut finding, deadline)?;
                Ok(finding.view(user))
            }
            GuardParams::Delete { id, .. } => {
                let mut finding = store.read(&id)?;
                store.recover(home, &mut finding, deadline)?;
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                store.delete(&mut finding)?;
                Ok(finding.view(user))
            }
            GuardParams::Prune { .. }
            | GuardParams::List { .. }
            | GuardParams::Audit { .. }
            | GuardParams::UploadPending { .. }
            | GuardParams::UploadAlertPending {} => {
                Err(io::Error::other("invalid account Guard request"))
            }
        }
    }
}

impl Prune {
    fn batch(
        progress: &mut Option<Self>,
        ops: &Operations,
        retention: u16,
        deadline: Instant,
    ) -> io::Result<Value> {
        let fs = &ops.fs;
        if progress.is_none() {
            let root = fs.durable_private_directory(Path::new(store::ROOT))?;
            *progress = Some(Self {
                scopes: fs::read_dir(directory_path(&root))?,
                _root: root,
                pending: None,
            });
        }
        let cursor = progress
            .as_mut()
            .ok_or_else(|| io::Error::other("Guard retention cursor unavailable"))?;
        let cutoff = store::now().saturating_sub(u64::from(retention) * 86_400);
        let mut removed = 0;
        let end = deadline.min(Instant::now() + BATCH_TIME);
        while Instant::now() < end {
            if let Some((path, ids)) = &mut cursor.pending {
                let user = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.split_once('-'))
                    .map(|(user, _)| user)
                    .ok_or_else(|| io::Error::other("Invalid Guard scope name"))?;
                let Some(_account) = ops
                    .try_lock_account_database(user)
                    .map_err(|error| io::Error::other(error.message))?
                else {
                    // Revisit this scope during the next retention sweep.
                    cursor.pending = None;
                    continue;
                };
                let store = Store::open(fs, path.clone())?;
                while let Some(id) = ids.last() {
                    if Instant::now() >= end {
                        return Ok(json!({"removed": removed, "complete": false}));
                    }
                    // A finding may have changed after a previous retention batch.
                    match store.read(id) {
                        Ok(mut record) => removed += u32::from(store.expire(&mut record, cutoff)?),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                        Err(error) => return Err(error),
                    }
                    ids.pop();
                }
                cursor.pending = None;
            }
            let Some(scope) = cursor.scopes.next() else {
                *progress = None;
                return Ok(json!({"removed": removed, "complete": true}));
            };
            let scope = scope?;
            if scope.file_type()?.is_dir() {
                let path = Path::new(store::ROOT).join(scope.file_name());
                let ids = Store::open(fs, path.clone())?.ids()?;
                cursor.pending = Some((path, ids));
            }
        }
        Ok(json!({"removed": removed, "complete": false}))
    }
}

impl Scan {
    fn batch(
        &mut self,
        target: &ScanTarget<'_>,
        rules: &yara::Rules,
        quarantine: &[GuardSeverity],
        deadline: Instant,
    ) -> io::Result<()> {
        let ScanTarget { home, store, .. } = target;
        let result = &mut self.result;
        let end = deadline.min(Instant::now() + BATCH_TIME);
        let mut records = store.records()?;
        if !self.recovery_complete {
            for finding in &mut records {
                if !matches!(
                    finding.status,
                    Status::Capturing | Status::Restoring | Status::Conflict | Status::Returning
                ) || self
                    .recovery_before
                    .as_ref()
                    .is_some_and(|id| &finding.id >= id)
                {
                    continue;
                }
                if Instant::now() >= end {
                    return Ok(());
                }
                self.recovery_before = Some(finding.id.clone());
                let recovered = if finding.status == Status::Returning {
                    store.recover_displaced(home, self.owner, finding, end)
                } else {
                    store.recover(home, finding, end)
                };
                if let Err(error) = recovered {
                    result.errors = result.errors.saturating_add(1);
                    tracing::warn!(finding = %finding.id, %error, "Guard recovery is pending");
                }
            }
            self.recovery_complete = true;
        }
        let mut walk = files::Walk::resume(home, &self.cursor)?;
        let mut batch = FileScan::new(target, rules, quarantine, result, records)?;
        let mut last_path = None;
        for _ in 0..PAGE_ENTRIES {
            if Instant::now() >= end {
                break;
            }
            let Some(entry) = walk.step(home) else {
                batch.result.complete = true;
                break;
            };
            let path = match entry {
                Ok(files::Entry::File(path)) => path,
                Ok(files::Entry::Directory(..)) => continue,
                Err(error) if is_skip(&error) => {
                    batch.result.skipped = batch.result.skipped.saturating_add(1);
                    continue;
                }
                Err(_) => {
                    batch.result.errors = batch.result.errors.saturating_add(1);
                    continue;
                }
            };
            batch.inspect(&path, deadline)?;
            last_path = Some(path);
        }
        batch.result.last_path = last_path.map(|path| {
            files::display_path(target.user, path.as_os_str().as_bytes())
                .chars()
                .take(2048)
                .collect()
        });
        self.cursor = walk.positions();
        Ok(())
    }
}

struct FileScan<'a, 'b> {
    target: &'a ScanTarget<'a>,
    rules: &'a yara::Rules,
    quarantine: &'a [GuardSeverity],
    result: &'b mut ScanResult,
    records: Vec<Finding>,
    exceptions: Vec<store::Allow>,
    clamav: detectors::Clamav,
    stale: Option<HashSet<String>>,
}

#[derive(Default)]
struct Inspection {
    changed: bool,
    retry: bool,
}

impl<'a, 'b> FileScan<'a, 'b> {
    fn new(
        target: &'a ScanTarget<'a>,
        rules: &'a yara::Rules,
        quarantine: &'a [GuardSeverity],
        result: &'b mut ScanResult,
        records: Vec<Finding>,
    ) -> io::Result<Self> {
        Ok(Self {
            target,
            rules,
            quarantine,
            records,
            clamav: detectors::Clamav::new(result.clamav),
            result,
            exceptions: target.store.exceptions()?,
            stale: None,
        })
    }

    fn inspect(&mut self, path: &Path, deadline: Instant) -> io::Result<Inspection> {
        let Self {
            target,
            rules,
            quarantine,
            result,
            records,
            exceptions,
            clamav,
            stale,
        } = self;
        let ScanTarget {
            fs,
            user,
            home,
            store,
            owner,
        } = target;
        let file_deadline = deadline.min(Instant::now() + FILE_SCAN_TIME);
        let sample = files::parent(home, path)
            .and_then(|(parent, name)| files::snapshot(&parent, &name, owner.uid, file_deadline));
        let mut inspection = Inspection::default();
        let (file, bytes) = match sample {
            Ok(sample) => sample,
            Err(error) if is_skip(&error) => {
                result.skipped = result.skipped.saturating_add(1);
                if error.kind() == io::ErrorKind::WouldBlock {
                    result.busy = result.busy.saturating_add(1);
                    inspection.retry = true;
                }
                return Ok(inspection);
            }
            Err(_) => {
                result.errors = result.errors.saturating_add(1);
                inspection.retry = true;
                return Ok(inspection);
            }
        };
        result.scanned = result.scanned.saturating_add(1);
        let sha256 = files::sha256(&bytes);
        let relative = path.as_os_str().as_bytes();
        if store::allowed(exceptions, relative, &sha256) {
            return Ok(inspection);
        }
        let mut detections = match detectors::yara(rules, path, &bytes) {
            Ok(detections) => detections,
            Err(error) => {
                tracing::warn!(%error, "Guard YARA scan failed");
                result.errors = result.errors.saturating_add(1);
                inspection.retry = true;
                Vec::new()
            }
        };
        match clamav.scan(fs, &bytes, file_deadline) {
            Ok(detection) => detections.extend(detection),
            Err(_) => inspection.retry = true,
        }
        result.clamav = clamav.status;
        let Some(severity) = detections.iter().map(|detection| detection.severity).max() else {
            return Ok(inspection);
        };
        let auto_quarantine = detections
            .iter()
            .any(|detection| !detection.detect_only && quarantine.contains(&detection.severity));
        let matching = records.iter().position(|record| {
            record.relative == relative
                && record.sha256 == sha256
                && record.status == Status::Detected
        });
        let index = if let Some(index) = matching {
            let found = &mut records[index];
            // Quarantine decisions always use the latest scan and inode.
            if found.file != file || found.detections != detections {
                if let Some(stale) = stale {
                    stale.remove(&found.id);
                }
                found.file = file;
                found.detections = detections;
                found.severity = severity;
                store.save(found)?;
            }
            index
        } else {
            if !store.make_room(home, records, stale, auto_quarantine.then_some(file.size))? {
                result.errors = result.errors.saturating_add(1);
                result
                    .first_unrecorded_path
                    .get_or_insert_with(|| files::display_path(user, relative));
                inspection.retry = true;
                return Ok(inspection);
            }
            let now = store::now();
            let found = Finding {
                id: store::new_id()?,
                relative: relative.to_owned(),
                file,
                sha256,
                detections,
                severity,
                detected_at: now,
                changed_at: now,
                status: Status::Detected,
                source_parent: None,
                acl_verified: false,
                recovery_id: None,
            };
            store.save(&found)?;
            let index = records.len();
            records.push(found);
            index
        };
        if auto_quarantine {
            if Instant::now() >= deadline {
                // Keep the previous checkpoint so the next request retries this match.
                return Err(io::ErrorKind::TimedOut.into());
            }
            let can_capture = store.can_capture(records, file.size)?;
            let found = &mut records[index];
            if !can_capture {
                result.errors = result.errors.saturating_add(1);
                inspection.retry = true;
            } else if let Err(error) = store.capture(home, found, &bytes, true, file_deadline) {
                tracing::warn!(finding = %found.id, %error, "Guard could not quarantine file");
                result.errors = result.errors.saturating_add(1);
                inspection.retry = true;
            }
        }
        inspection.changed = matching.is_none() || records[index].status != Status::Detected;
        Ok(inspection)
    }
}

fn is_skip(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::NotFound
            | io::ErrorKind::NotADirectory
            | io::ErrorKind::Unsupported
            | io::ErrorKind::WouldBlock
    ) || matches!(
        error.raw_os_error(),
        Some(nix::libc::EXDEV | nix::libc::ELOOP | nix::libc::ENAMETOOLONG)
    )
}

#[cfg(test)]
mod tests;
