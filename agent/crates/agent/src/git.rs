use std::{
    env,
    fs::File,
    io::{self, Read, Seek},
    os::unix::fs::MetadataExt,
    time::Duration,
};

use lpanel_proto::{ErrorCode, Request, Response, ResponseError, validate::git as protocol};
use nix::{
    sys::{
        prctl,
        resource::{Resource, setrlimit},
        stat::{Mode, umask},
    },
    unistd::{Gid, Uid, geteuid, setgroups, setresgid, setresuid},
};
use rustix::fs::{MemfdFlags, memfd_create};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite},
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

mod worker;
pub use worker::exec_git;

const TIMEOUT: Duration = Duration::from_secs(60);
static WORKERS: Semaphore = Semaphore::const_new(4);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerRequest {
    work: protocol::Request,
    docroot: Option<String>,
}

pub(crate) async fn serve(
    request: Request,
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    ops: &Operations,
    deadline: Instant,
) -> io::Result<()> {
    let request_start = deadline - crate::REQUEST_TIMEOUT;
    let permit = WORKERS.try_acquire();
    let result = async {
        let work = protocol::params(&request.params, &ops.fs.system_path("/etc/passwd"))?;
        let duration = if matches!(work.operation, protocol::Operation::DeploymentStatus { .. }) {
            Duration::from_secs(5)
        } else {
            TIMEOUT
        };
        let deadline = request_start + duration;
        if permit.is_err() {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "Git workers are busy",
            ));
        }
        let _account = ops.lock_account_database(&work.user, deadline).await?;
        let (owner, suspended) = account::ready_account(&ops.fs, &work.user)?;
        if suspended {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "hosting account is suspended",
            ));
        }
        let home = crate::files::open_home(ops, &work.user, owner)
            .map_err(internal)?
            .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "account home is missing"))?;
        let target = work.operation.deployment();
        let _config = target
            .map(|_| {
                ops.fs.lock_configuration_for_read().map_err(|_| {
                    ResponseError::new(ErrorCode::Conflict, "site configuration is unavailable")
                })
            })
            .transpose()?;
        let docroot = target
            .map(|target| crate::site::git_docroot(&ops.fs, &work.user, &target.domain, deadline))
            .transpose()?;
        let size = work.size;
        let mut input =
            Zeroizing::new(serde_json::to_vec(&WorkerRequest { work, docroot }).map_err(internal)?);
        input.push(b'\n');

        let ready = Response::success(request.id.clone(), json!({"ready": true}));
        timeout_at(deadline, crate::write_frame(writer, &ready))
            .await
            .map_err(|_| timed_out())?
            .map_err(internal)?;
        timeout_at(deadline, async {
            if reader.read_u8().await.ok() != Some(1) {
                return Err(transfer_error());
            }
            if reader
                .take(size as u64)
                .read_to_end(&mut input)
                .await
                .map_err(internal)?
                != size
                || reader.read_u8().await.ok() != Some(1)
                || reader.read(&mut [0]).await.ok() != Some(0)
            {
                return Err(transfer_error());
            }
            Ok(())
        })
        .await
        .map_err(|_| timed_out())??;
        run(ops, &home, owner, input, deadline).await
    }
    .await;
    let response = match result {
        Ok(value) => Response::success(request.id, value),
        Err(error) => crate::operation_failed(&request.op, request.id, error),
    };
    timeout_at(Instant::now() + Duration::from_secs(5), async {
        use tokio::io::AsyncWriteExt;
        let bytes = tokio::task::spawn_blocking(move || {
            let mut bytes = serde_json::to_vec(&response)?;
            bytes.push(b'\n');
            Ok::<_, serde_json::Error>(bytes)
        })
        .await
        .map_err(io::Error::other)??;
        writer.write_all(&bytes).await
    })
    .await
    .map_err(io::Error::other)?
}

async fn run(
    ops: &Operations,
    home: &File,
    owner: Owner,
    input: Zeroizing<Vec<u8>>,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        return Err(timed_out());
    }
    let mut output = File::from(memfd_create("lpanel-git", MemfdFlags::CLOEXEC).map_err(internal)?);
    let command = Command::new(env::current_exe().map_err(internal)?, duration)
        .args([
            "git-worker".to_owned(),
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
        return Err(internal("Git worker exited unsuccessfully"));
    }
    tokio::task::spawn_blocking(move || {
        output.rewind().map_err(internal)?;
        let limit = (protocol::TRANSFER_LIMIT * 4 / 3 + 4096) as u64;
        let mut bytes = Vec::new();
        output
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(internal)?;
        if bytes.len() as u64 > limit {
            return Err(internal("Git worker response exceeds its limit"));
        }
        serde_json::from_slice::<Result<Value, ResponseError>>(&bytes).map_err(internal)?
    })
    .await
    .map_err(internal)?
}

pub fn run_worker(
    mut args: impl Iterator<Item = String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let uid = args
        .next()
        .ok_or_else(|| io::Error::other("missing user ID"))?
        .parse::<u32>()?;
    let gid = args
        .next()
        .ok_or_else(|| io::Error::other("missing group ID"))?
        .parse::<u32>()?;
    if !geteuid().is_root()
        || args.next().is_some()
        || [uid, gid]
            .into_iter()
            .any(|id| id < 1000 || matches!(id, 65534 | 65535 | u32::MAX))
    {
        return Err(io::Error::other("invalid Git worker identity").into());
    }
    let home = File::open(".")?;
    let metadata = home.metadata()?;
    if (metadata.uid(), metadata.gid()) != (uid, gid) {
        return Err(io::Error::other("unexpected account home owner").into());
    }
    let gid = Gid::from_raw(gid);
    let uid = Uid::from_raw(uid);
    setgroups(&[])?;
    setresgid(gid, gid, gid)?;
    setresuid(uid, uid, uid)?;
    prctl::set_dumpable(false)?;
    prctl::set_no_new_privs()?;
    umask(Mode::from_bits_truncate(0o077));
    setrlimit(Resource::RLIMIT_AS, 384 * 1024 * 1024, 384 * 1024 * 1024)?;
    setrlimit(Resource::RLIMIT_FSIZE, 80 * 1024 * 1024, 80 * 1024 * 1024)?;
    setrlimit(Resource::RLIMIT_CPU, 35, 36)?;
    let result = worker::handle(&home, io::stdin().lock());
    serde_json::to_writer(io::stdout().lock(), &result)?;
    Ok(())
}

fn transfer_error() -> ResponseError {
    ResponseError::new(ErrorCode::Validation, "invalid Git transfer framing")
}

fn internal(error: impl std::fmt::Display) -> ResponseError {
    tracing::warn!(%error, "Git worker error");
    ResponseError::new(ErrorCode::Internal, "Git operation could not complete")
}
