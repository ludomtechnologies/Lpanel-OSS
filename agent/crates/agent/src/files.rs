use std::{
    env,
    ffi::OsStr,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek},
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};

use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};
use lpanel_proto::{
    ErrorCode, Request, Response, ResponseError,
    validate::files::{self, Action, TRANSFER_LIMIT, WORKER_HEADER_LIMIT, WebdavScope},
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2},
    sys::{
        prctl,
        resource::{Resource, setrlimit},
        signal::{SigSet, Signal},
        stat::{Mode, umask},
    },
    unistd::{Gid, Uid, geteuid, setgroups, setresgid, setresuid},
};
use rustix::fs::{AtFlags, MemfdFlags, StatxAttributes, StatxFlags, memfd_create, statx};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

use crate::{
    account,
    command::Command,
    fs_root::{Owner, directory_path},
    operations::{Operations, timed_out},
};

mod archive;
#[cfg(test)]
mod tests;
mod tree;
pub(crate) use tree::{
    copy_site, copy_wordpress, create_file as create_site_config, fingerprint_site_copy,
    fingerprint_wordpress, site_copy_link, snapshot_link, sync_site_copy_tree,
};
pub(crate) mod usage;

static MANAGE_WORKERS: Semaphore = Semaphore::const_new(4);
static UPLOADS: Semaphore = Semaphore::const_new(4);
const OUTPUT_LIMIT: u64 = (TRANSFER_LIMIT as u64 * 4 / 3) + 1024 * 1024;
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
enum Work {
    Request(Action),
    Cleanup(tree::PendingDelete),
    Usage,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerRequest {
    webdav: Option<WebdavScope>,
    work: Work,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkResult {
    value: Value,
    cleanup: Option<tree::PendingDelete>,
}

pub(crate) async fn drain(
    ops: &Operations,
    params: &serde_json::Map<String, Value>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let user = files::drain_params(params)?;
    // A file RPC cannot activate before it takes this lock and sends ready.
    // The API closes admission before calling drain. A previously activated
    // worker must exit, including on timeout, before this lock is released.
    let _account = ops.lock_account_database(user, deadline).await?;
    Ok(json!({"drained": true}))
}

pub(crate) async fn serve(
    request: Request,
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    ops: &Operations,
    deadline: Instant,
) -> io::Result<()> {
    let mut permit = None;
    let mut cleanup = None;
    let result = async {
        let (user, webdav, action) = files::params(&request.params)?;
        let upload = match action {
            Action::Upload { size, .. } | Action::DavPut { size, .. }
                if request.op == "files.upload" =>
            {
                Some(size)
            }
            Action::Upload { .. } | Action::DavPut { .. } => {
                return Err(validation("uploads require a file transfer"));
            }
            _ if request.op == "files.manage" => None,
            _ => return Err(validation("expected an upload action")),
        };
        if upload.is_some() {
            permit = Some(UPLOADS.try_acquire().map_err(|_| busy())?);
        }
        // Account creation, suspension and deletion take this same lock.
        let account = ops.lock_account_database(&user, deadline).await?;
        let (owner, suspended) = account::ready_account(&ops.fs, &user)?;
        if suspended {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "hosting account is suspended",
            ));
        }
        let home = open_home(ops, &user, owner)
            .map_err(io_error)?
            .ok_or_else(|| {
                ResponseError::new(ErrorCode::NotFound, "account home does not exist")
            })?;
        // A manage request waiting for an upload's account lock must not
        // consume capacity for other accounts.
        if upload.is_none() {
            permit = Some(MANAGE_WORKERS.try_acquire().map_err(|_| busy())?);
        }

        // A request queued by a dead API process cannot operate on a later
        // account provisioned with the same name. Activation follows readiness
        // while the API still holds the lock for the original account ID.
        let ready = Response::success(request.id.clone(), json!({"ready": true}));
        timeout_at(deadline, crate::write_frame(writer, &ready))
            .await
            .map_err(|_| timed_out())?
            .map_err(internal)?;
        let mut input = encode_work(&WorkerRequest {
            webdav: webdav.clone(),
            work: Work::Request(action),
        })?;
        let size = upload.unwrap_or(0);
        input.reserve_exact(size);
        timeout_at(deadline, async {
            if reader.read_u8().await.ok() != Some(1) {
                return Err(validation("file operation was not activated"));
            }
            let count = reader
                .take(size as u64)
                .read_to_end(&mut input)
                .await
                .map_err(|_| validation("could not read the file transfer"))?;
            if count != size
                || reader.read_u8().await.ok() != Some(1)
                || reader.read(&mut [0]).await.ok() != Some(0)
            {
                return Err(validation("file transfer does not match its declared size"));
            }
            Ok(())
        })
        .await
        .map_err(|_| timed_out())??;
        let result = run(ops, &home, owner, input, deadline).await?;
        if let Some(pending) = result.cleanup {
            // The cleanup worker must open the same kind of root as the delete worker.
            cleanup = Some((home, owner, account, user, webdav, pending));
        }
        Ok(result.value)
    }
    .await;
    let response = match result {
        Ok(value) => Response::success(request.id, value),
        Err(error) => Response::failure(Some(request.id), error),
    };
    let sent = timeout_at(Instant::now() + Duration::from_secs(5), async {
        let encoded = tokio::task::spawn_blocking(move || {
            let mut encoded = serde_json::to_vec(&response)?;
            encoded.push(b'\n');
            Ok::<_, serde_json::Error>(encoded)
        })
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;
        writer.write_all(&encoded).await
    })
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "file response timed out",
        ))
    });
    // Keep the account lock and worker permit until cleanup exits, even if
    // writing the committed delete response failed. Cleanup has its own deadline.
    if let Some((home, owner, _account, user, webdav, pending)) = cleanup {
        let record = pending.record.clone();
        let result = match encode_work(&WorkerRequest {
            webdav,
            work: Work::Cleanup(pending),
        }) {
            Ok(input) => run(ops, &home, owner, input, Instant::now() + CLEANUP_TIMEOUT).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::warn!(account = %user, %record, code = ?error.code, "file deletion cleanup incomplete");
        }
    }
    drop(permit);
    sent
}

pub(crate) fn open_home(ops: &Operations, user: &str, owner: Owner) -> io::Result<Option<File>> {
    match ops.fs.open_account_home(user, owner, false) {
        Err(error) if error.raw_os_error() == Some(Errno::EXDEV as i32) => (),
        result => return result,
    }
    // Only the derived account root can be a mount point. Selector resolution
    // in the worker still rejects mount crossings beneath this descriptor.
    let parent = ops.fs.trusted_directory(Path::new("/home"))?;
    let home = File::from(openat2(
        &parent,
        user,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
    )?);
    let metadata = home.metadata()?;
    if (metadata.uid(), metadata.gid()) != (owner.uid, owner.gid) || !has_private_filesystem(&home)?
    {
        return Err(Errno::EXDEV.into());
    }
    Ok(Some(home))
}

fn encode_work(work: &WorkerRequest) -> Result<Zeroizing<Vec<u8>>, ResponseError> {
    let mut header = Zeroizing::new(serde_json::to_vec(work).map_err(internal)?);
    header.push(b'\n');
    Ok(header)
}

async fn run(
    ops: &Operations,
    home: &File,
    owner: Owner,
    input: Zeroizing<Vec<u8>>,
    deadline: Instant,
) -> Result<WorkResult, ResponseError> {
    let mut output =
        File::from(memfd_create("lpanel-files", MemfdFlags::CLOEXEC).map_err(internal)?);
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        return Err(timed_out());
    }
    let command = Command::new(env::current_exe().map_err(internal)?, duration)
        .args([
            "files-worker".to_owned(),
            owner.uid.to_string(),
            owner.gid.to_string(),
        ])
        .working_directory(directory_path(home))
        .clear_environment()
        .input(input)
        .with_output_file(output.try_clone().map_err(internal)?)
        .wait_for_exit_on_failure();
    let status = ops.runner.run(&command).await.map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            timed_out()
        } else {
            internal(error)
        }
    })?;
    if !status.status.success() {
        tracing::warn!(stderr = %String::from_utf8_lossy(&status.stderr), "file worker failed");
        return Err(ResponseError::new(
            ErrorCode::Internal,
            "could not start a confined file worker",
        ));
    }
    // Reading and decoding a bounded download must not stall the socket runtime.
    tokio::task::spawn_blocking(move || {
        output.rewind().map_err(internal)?;
        let mut result = Vec::new();
        output
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut result)
            .map_err(internal)?;
        if result.len() as u64 > OUTPUT_LIMIT {
            return Err(internal("file worker response exceeds its limit"));
        }
        serde_json::from_slice::<Result<WorkResult, ResponseError>>(&result).map_err(internal)?
    })
    .await
    .map_err(internal)?
}

pub fn worker(mut args: impl Iterator<Item = String>) -> Result<(), Box<dyn std::error::Error>> {
    let uid = worker_id(args.next()).map(Uid::from_raw)?;
    let gid = worker_id(args.next()).map(Gid::from_raw)?;
    if !geteuid().is_root() || args.next().is_some() {
        return Err(io::Error::other("invalid file worker invocation").into());
    }
    let home = File::from(open(
        Path::new("."),
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = home.metadata()?;
    if metadata.uid() != uid.as_raw() || metadata.gid() != gid.as_raw() {
        return Err(io::Error::other("unexpected account home owner").into());
    }
    setgroups(&[])?;
    setresgid(gid, gid, gid)?;
    setresuid(uid, uid, uid)?;
    prctl::set_dumpable(false)?;
    umask(Mode::from_bits_truncate(0o077));
    let memory_limit = 192 * 1024 * 1024;
    setrlimit(Resource::RLIMIT_AS, memory_limit, memory_limit)?;

    let mut input = BufReader::new(io::stdin().lock());
    let mut header = Vec::new();
    (&mut input)
        .take(WORKER_HEADER_LIMIT as u64)
        .read_until(b'\n', &mut header)?;
    if header.last() != Some(&b'\n') {
        return Err(io::Error::other("invalid worker request").into());
    }
    let WorkerRequest { webdav, work } = serde_json::from_slice(&header)?;
    if matches!(work, Work::Request(Action::WriteText { .. })) {
        let mut signals = SigSet::empty();
        signals.add(Signal::SIGIO);
        signals.thread_block()?;
    }
    let result = worker_request(&home, webdav, work, &mut input);
    serde_json::to_writer(io::stdout().lock(), &result)?;
    Ok(())
}

fn worker_request(
    home: &File,
    webdav: Option<WebdavScope>,
    work: Work,
    input: &mut impl Read,
) -> Result<WorkResult, ResponseError> {
    let Some(scope) = webdav else {
        let access = if matches!(work, Work::Usage) {
            ACCOUNT_FILE_READ
        } else {
            ACCOUNT_FILE_ACCESS
        };
        confine([(home, access)]).map_err(internal)?;
        return execute_work(home, work, input);
    };
    if let Work::Request(action) = &work {
        scope.validate(action)?;
    }
    let name = format!(".lpanel-webdav-{}", scope.name);
    if matches!(work, Work::Request(Action::DavProvision)) {
        let access = if matches!(work, Work::Usage) {
            ACCOUNT_FILE_READ
        } else {
            ACCOUNT_FILE_ACCESS
        };
        confine([(home, access)]).map_err(internal)?;
        tree::provision_webdav(home, OsStr::new(&name)).map_err(io_error)?;
        return Ok(WorkResult {
            value: json!({}),
            cleanup: None,
        });
    }
    let root = tree::webdav_directory(home, OsStr::new(&name)).map_err(io_error)?;
    let access = if scope.read_only {
        ACCOUNT_FILE_READ
    } else if matches!(
        work,
        Work::Request(Action::DavTransfer {
            copy: false,
            overwrite: true,
            ..
        })
    ) {
        // The overwrite transaction uses a fixed symlink as its source marker.
        ACCOUNT_FILE_ACCESS | AccessFs::MakeSym
    } else {
        ACCOUNT_FILE_ACCESS
    };
    confine([(&root, access)]).map_err(internal)?;
    execute_work(&root, work, input)
}

fn execute_work(
    home: &File,
    work: Work,
    input: &mut impl Read,
) -> Result<WorkResult, ResponseError> {
    match work {
        Work::Request(action) => {
            action.validate()?;
            match action {
                Action::Delete { path } => {
                    let cleanup = tree::detach(home, path)?;
                    Ok(WorkResult {
                        value: json!({}),
                        cleanup: Some(cleanup),
                    })
                }
                action => Ok(WorkResult {
                    value: tree::execute(home, action, input)?,
                    cleanup: None,
                }),
            }
        }
        Work::Cleanup(pending) => {
            pending.cleanup(home)?;
            Ok(WorkResult {
                value: json!({}),
                cleanup: None,
            })
        }
        Work::Usage => Ok(WorkResult {
            value: serde_json::to_value(usage::scan(home).map_err(io_error)?).map_err(internal)?,
            cleanup: None,
        }),
    }
}

fn has_private_filesystem(home: &File) -> io::Result<bool> {
    let stat = statx(home, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0
        || !stat
            .stx_attributes_mask
            .contains(StatxAttributes::MOUNT_ROOT)
        || !stat.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)
    {
        return Ok(false);
    }
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    Ok(private_filesystem_mount(
        &mounts,
        stat.stx_mnt_id,
        stat.stx_dev_major,
        stat.stx_dev_minor,
    ))
}

fn private_filesystem_mount(mounts: &str, id: u64, major: u32, minor: u32) -> bool {
    let device = format!("{major}:{minor}");
    let mut matching = mounts.lines().filter_map(|line| {
        let (mount, filesystem) = line.split_once(" - ")?;
        let mut fields = mount.split_ascii_whitespace();
        let mount_id = fields.next()?.parse::<u64>().ok()?;
        let mount_device = fields.nth(1)?;
        let root = fields.next()?;
        let fs_type = filesystem.split_ascii_whitespace().next()?;
        (mount_device == device).then_some((mount_id, root, fs_type))
    });
    // An entire local filesystem, mounted only here, cannot be renamed or
    // hard-linked into another filesystem. Bind mounts of subtrees are unsafe.
    matches!(matching.next(), Some((mount_id, "/", "ext4" | "xfs" | "tmpfs")) if mount_id == id)
        && matching.next().is_none()
}

fn worker_id(value: Option<String>) -> io::Result<u32> {
    value
        .and_then(|value| value.parse().ok())
        .filter(|id| *id >= 1000 && !matches!(*id, 65534 | 65535 | u32::MAX))
        .ok_or_else(|| io::Error::other("invalid hosting account identity"))
}

pub(crate) const ACCOUNT_FILE_READ: landlock::BitFlags<AccessFs> =
    landlock::make_bitflags!(AccessFs::{ReadFile | ReadDir});
pub(crate) const ACCOUNT_FILE_ACCESS: landlock::BitFlags<AccessFs> =
    ACCOUNT_FILE_READ.union_c(landlock::make_bitflags!(
        AccessFs::{WriteFile | RemoveFile | RemoveDir | MakeReg | MakeDir | Refer}
    ));

pub(crate) fn confine<'a>(
    directories: impl IntoIterator<Item = (&'a File, landlock::BitFlags<AccessFs>)>,
) -> io::Result<()> {
    // ABI 2 is available on Debian 12. These workers use atomic replacement
    // instead of opening existing files with O_TRUNC (mediated from ABI 3).
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V2))
        .map_err(io::Error::other)?
        .create()
        .map_err(io::Error::other)?;
    for (directory, allowed) in directories {
        rules = rules
            .add_rule(PathBeneath::new(directory, allowed))
            .map_err(io::Error::other)?;
    }
    let status = rules.restrict_self().map_err(io::Error::other)?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(io::Error::other(
            "Landlock did not enforce account confinement",
        ));
    }
    Ok(())
}

fn busy() -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, "file manager is busy; try again")
}

fn validation(message: impl Into<String>) -> ResponseError {
    ResponseError::new(ErrorCode::Validation, message)
}

fn internal(error: impl std::fmt::Display) -> ResponseError {
    tracing::warn!(%error, "file manager worker error");
    ResponseError::new(
        ErrorCode::Internal,
        "the file manager could not complete the operation",
    )
}

fn io_error(error: io::Error) -> ResponseError {
    let (code, message) = match error.raw_os_error().map(Errno::from_raw) {
        Some(Errno::ENOENT) => (ErrorCode::NotFound, "file or directory does not exist"),
        Some(Errno::EEXIST | Errno::ENOTEMPTY) => (
            ErrorCode::Conflict,
            "destination already exists or directory is not empty",
        ),
        Some(Errno::EACCES | Errno::EPERM) => (
            ErrorCode::Validation,
            "account does not have permission for this operation",
        ),
        Some(Errno::ELOOP | Errno::EXDEV | Errno::ENOTDIR) => (
            ErrorCode::Validation,
            "path crosses a link or mount, or is not a directory",
        ),
        Some(Errno::EDQUOT | Errno::ENOSPC) => (
            ErrorCode::Conflict,
            "disk quota or available space exhausted",
        ),
        Some(Errno::EINVAL | Errno::ENAMETOOLONG) => {
            (ErrorCode::Validation, "invalid path or file operation")
        }
        _ if matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
        ) =>
        {
            return validation(error.to_string());
        }
        _ => return internal(error),
    };
    ResponseError::new(code, message)
}
