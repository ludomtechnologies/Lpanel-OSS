use std::{
    env,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufRead, Read, Seek},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
};

use data_encoding::BASE64;
use landlock::AccessFs;
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::git::{self, Operation},
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, OpenHow, ResolveFlag, openat2},
    sys::stat::{Mode, mkdirat},
    unistd::geteuid,
};
use rustix::fs::{MemfdFlags, RenameFlags, memfd_create, renameat_with};
use serde_json::{Value, json};

use super::{Publication, WorkerReply, WorkerRequest, internal};
use crate::{
    files::{self, ACCOUNT_FILE_ACCESS, ACCOUNT_FILE_READ},
    fs_root::directory_path,
};

mod publication;
mod publish;
pub(super) use publication::{Identity, identity};
pub(super) use publish::Destination;

const REPOSITORIES: &str = ".lpanel-git";
const BRANCH: &str = "refs/heads/main^{commit}";
#[cfg(target_arch = "x86_64")]
const GIT_INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";
#[cfg(target_arch = "aarch64")]
const GIT_INTERPRETER: &str = "/lib/ld-linux-aarch64.so.1";

pub(super) fn handle(home: &File, mut input: impl BufRead) -> Result<WorkerReply, ResponseError> {
    let mut header = String::new();
    (&mut input)
        .take(2048)
        .read_line(&mut header)
        .map_err(internal)?;
    let WorkerRequest {
        work: request,
        docroot,
        publication,
    } = serde_json::from_str(&header).map_err(internal)?;
    let destination = match (request.operation.deployment(), docroot) {
        (Some(target), Some(docroot)) => {
            publish::Destination::open(home, target, &docroot).map(Some)
        }
        (None, None) => Ok(None),
        _ => return Err(internal("missing or unexpected managed document root")),
    };
    if let Some(publication) = publication {
        let target = request
            .operation
            .deployment()
            .ok_or_else(|| internal("missing deployment target"))?;
        let destination = destination?.ok_or_else(|| internal("missing deployment destination"))?;
        files::confine([(destination.site(), ACCOUNT_FILE_ACCESS)]).map_err(internal)?;
        let cleanup = match publication {
            Publication::Switch(release) => destination.publish(&request.id, target, &release)?,
            Publication::Cleanup(identity) => {
                destination.cleanup(target, identity);
                None
            }
        };
        return Ok(WorkerReply {
            cleanup,
            ..WorkerReply::default()
        });
    }
    if let Operation::DeploymentStatus { target } = &request.operation {
        let destination = match destination {
            Ok(Some(destination)) => destination,
            Ok(None) => return Err(internal("missing deployment destination")),
            Err(error) if matches!(error.code, ErrorCode::NotFound) => return Ok(json!({}).into()),
            Err(error) => return Err(error),
        };
        files::confine([(destination.docroot(), ACCOUNT_FILE_READ)]).map_err(internal)?;
        return destination
            .status(&request.id, target)
            .map(WorkerReply::from);
    }
    let mut body =
        File::from(memfd_create("lpanel-git-input", MemfdFlags::CLOEXEC).map_err(internal)?);
    if io::copy(&mut input.take(request.size as u64), &mut body).map_err(internal)?
        != request.size as u64
    {
        return Err(internal("incomplete Git worker input"));
    }
    body.rewind().map_err(internal)?;
    const PRIVATE: Mode = Mode::S_IRWXU;
    if matches!(request.operation, Operation::Initialize) {
        // Creating the private repository container needs its home parent.
        confine_git([(home, ACCOUNT_FILE_ACCESS)], true).map_err(internal)?;
        mkdir_if_missing(home, REPOSITORIES, PRIVATE).map_err(path_error)?;
    }
    let parent = match directory(home, REPOSITORIES) {
        Err(Errno::ENOENT) if matches!(request.operation, Operation::Retire) => {
            return Ok(json!({}).into());
        }
        result => result.map_err(path_error)?,
    };
    let metadata = parent.metadata().map_err(internal)?;
    if metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(conflict(
            "repository directory must be private and account owned",
        ));
    }
    let name = format!("{}.git", request.id);
    match request.operation {
        Operation::Initialize => initialize(&parent, &name).map(WorkerReply::from),
        Operation::Retire => {
            files::confine([(&parent, ACCOUNT_FILE_ACCESS)]).map_err(internal)?;
            let retired = format!("retired-{name}");
            match renameat_with(
                &parent,
                name.as_str(),
                &parent,
                retired.as_str(),
                RenameFlags::NOREPLACE,
            ) {
                Ok(()) => parent.sync_all().map_err(internal)?,
                Err(rustix::io::Errno::NOENT) => (),
                Err(error) => return Err(path_error(Errno::from_raw(error.raw_os_error()))),
            }
            Ok(json!({}).into())
        }
        operation => {
            let repo = directory(&parent, &name).map_err(path_error)?;
            if repo.metadata().map_err(internal)?.uid() != geteuid().as_raw() {
                return Err(conflict("repository must be account owned"));
            }
            let access = if matches!(operation, Operation::Push { .. }) {
                ACCOUNT_FILE_ACCESS
            } else {
                ACCOUNT_FILE_READ
            };
            confine_git(
                std::iter::once((&repo, access)).chain(
                    destination
                        .as_ref()
                        .ok()
                        .and_then(Option::as_ref)
                        .map(|target| (target.site(), ACCOUNT_FILE_ACCESS)),
                ),
                true,
            )
            .map_err(internal)?;
            operate(destination, &repo, &request.id, operation, body)
        }
    }
}

fn initialize(parent: &File, name: &str) -> Result<Value, ResponseError> {
    match directory(parent, name) {
        Ok(repo) => {
            let answer = small_output(&repo, &["rev-parse", "--is-bare-repository"], 16)?;
            if answer.as_deref() != Some(b"true\n") {
                return Err(conflict("existing directory is not a bare Git repository"));
            }
        }
        Err(Errno::ENOENT) => {
            let (stage_name, repo) = publication::stage(parent, ".init-")?;
            let source = (parent, stage_name.as_os_str());
            let result = (|| {
                let (_, success) = git_command(
                    &repo,
                    &["init", "--bare", "--initial-branch=main", "--template="],
                    None,
                    true,
                )?;
                if !success {
                    return Err(conflict("could not initialize the bare Git repository"));
                }
                publication::publish(source, (parent, OsStr::new(name)), &repo, None)
            })();
            if result.is_err() {
                publication::remove_stage(source, &repo, 128);
            }
            result?;
        }
        Err(error) => return Err(path_error(error)),
    }
    Ok(json!({}))
}

fn operate(
    destination: Result<Option<publish::Destination>, ResponseError>,
    repo: &File,
    id: &str,
    operation: Operation,
    body: File,
) -> Result<WorkerReply, ResponseError> {
    let (args, writable, deploy) = match operation {
        Operation::Deploy { target } => {
            let destination =
                destination?.ok_or_else(|| internal("missing deployment destination"))?;
            let revision = revision(repo)?
                .ok_or_else(|| conflict("push a commit to main before deploying"))?;
            let prepared = destination.prepare(repo, id, &target, &revision)?;
            return Ok(WorkerReply {
                prepared: Some(prepared),
                ..WorkerReply::default()
            });
        }
        Operation::Advertise { receive: true } => (
            vec!["receive-pack", "--stateless-rpc", "--advertise-refs", "."],
            false,
            None,
        ),
        Operation::Advertise { receive: false } => (
            vec![
                "upload-pack",
                "--strict",
                "--stateless-rpc",
                "--advertise-refs",
                ".",
            ],
            false,
            None,
        ),
        Operation::Fetch => (
            vec!["upload-pack", "--strict", "--stateless-rpc", "."],
            false,
            None,
        ),
        Operation::Push { deploy } => (vec!["receive-pack", "--stateless-rpc", "."], true, deploy),
        _ => return Err(internal("unexpected Git operation")),
    };
    let before = if deploy.is_some() {
        revision(repo)?
    } else {
        None
    };
    let (mut output, success) = git_command(repo, &args, Some(body), writable)?;
    if !success {
        return Err(ResponseError::new(
            ErrorCode::CommandFailed,
            "Git could not process the transfer",
        ));
    }
    let mut bytes = Vec::new();
    output
        .by_ref()
        .take((git::TRANSFER_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(internal)?;
    if bytes.len() > git::TRANSFER_LIMIT {
        return Err(conflict("Git response exceeds the transfer limit"));
    }
    let prepared = deploy.and_then(|target| match revision(repo) {
        Ok(Some(after)) if Some(&after) != before.as_ref() => Some(
            destination
                .and_then(|destination| {
                    destination.ok_or_else(|| internal("missing deployment destination"))
                })
                .and_then(|destination| destination.prepare(repo, id, &target, &after)),
        ),
        Err(error) => Some(Err(error)),
        _ => None,
    });
    let (prepared, deployment) = match prepared {
        Some(Ok(release)) => (Some(release), None),
        Some(Err(error)) => (None, Some(json!({"error": error.message}))),
        None => (None, None),
    };
    Ok(WorkerReply {
        result: json!({"data": BASE64.encode(&bytes), "deployment": deployment}),
        prepared,
        cleanup: None,
    })
}

fn revision(repo: &File) -> Result<Option<String>, ResponseError> {
    let result = small_output(repo, &["rev-parse", "--verify", "--quiet", BRANCH], 80)?;
    result
        .map(|bytes| {
            let revision = std::str::from_utf8(&bytes).map_err(internal)?.trim_end();
            if !git::revision(revision) {
                return Err(internal("unexpected Git revision"));
            }
            Ok(revision.to_owned())
        })
        .transpose()
}

fn small_output(
    repo: &File,
    args: &[&str],
    limit: usize,
) -> Result<Option<Vec<u8>>, ResponseError> {
    let (output, success) = git_command(repo, args, None, false)?;
    if !success {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    output
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(internal)?;
    if bytes.len() > limit {
        return Err(conflict("Git output exceeds its allowed size"));
    }
    Ok(Some(bytes))
}

fn git_command(
    repo: &File,
    args: &[&str],
    input: Option<File>,
    writable: bool,
) -> Result<(File, bool), ResponseError> {
    let mut output =
        File::from(memfd_create("lpanel-git-output", MemfdFlags::CLOEXEC).map_err(internal)?);
    let status = Command::new(env::current_exe().map_err(internal)?)
        .args(["git-exec", if writable { "write" } else { "read" }])
        .args(args)
        .env_clear()
        // chdir resolves the pinned directory before exec closes the descriptor.
        .current_dir(directory_path(repo))
        .stdin(input.map_or_else(Stdio::null, Stdio::from))
        .stdout(output.try_clone().map_err(internal)?)
        .stderr(Stdio::null())
        .status()
        .map_err(internal)?;
    output.rewind().map_err(internal)?;
    Ok((output, status.success()))
}

// This process already runs as the hosting account. Landlock allows Git,
// its packaged builtins, and the distribution's ELF interpreter.
pub fn exec_git(mut args: impl Iterator<Item = OsString>) -> io::Error {
    let result = (|| -> io::Result<()> {
        let access = match args.next().as_deref().and_then(|arg| arg.to_str()) {
            Some("read") if !geteuid().is_root() => ACCOUNT_FILE_READ,
            Some("write") if !geteuid().is_root() => ACCOUNT_FILE_ACCESS,
            _ => return Err(io::Error::other("invalid Git execution context")),
        };
        let repo = File::open(".")?;
        confine_git([(&repo, access)], false)?;
        let error = Command::new("/usr/bin/git")
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "receive.fsckObjects=true",
                "-c",
                "receive.maxInputSize=16777216",
                "-c",
                "pack.threads=1",
                "-c",
                "pack.windowMemory=32m",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
            ])
            .args(args)
            .exec();
        Err(error)
    })();
    match result {
        Err(error) => error,
        Ok(()) => io::Error::other("Git executable returned"),
    }
}

fn confine_git<'a>(
    paths: impl IntoIterator<Item = (&'a File, landlock::BitFlags<AccessFs>)>,
    worker: bool,
) -> io::Result<()> {
    let open_path = |path: &Path| {
        nix::fcntl::open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
            .map(File::from)
            .map_err(io::Error::from)
    };
    let git = open_path(Path::new("/usr/bin/git"))?;
    let builtins = open_path(Path::new("/usr/lib/git-core/git"))?;
    let interpreter = open_path(Path::new(GIT_INTERPRETER))?;
    let libraries = open_path(Path::new("/usr/lib"))?;
    let lib = open_path(Path::new("/lib"))?;
    let null = open_path(Path::new("/dev/null"))?;
    let agent = worker
        .then(|| open_path(&env::current_exe()?))
        .transpose()?;
    let executable = AccessFs::ReadFile | AccessFs::Execute;
    let mut rules = vec![
        (&git, executable),
        (&builtins, executable),
        (&interpreter, executable),
        (&libraries, ACCOUNT_FILE_READ),
        (&lib, ACCOUNT_FILE_READ),
        (&null, AccessFs::ReadFile | AccessFs::WriteFile),
    ];
    if let Some(agent) = &agent {
        rules.push((agent, executable));
    }
    for (file, access) in paths {
        rules.push((file, access));
    }
    files::confine(rules)
}

const RESOLVE: ResolveFlag = ResolveFlag::RESOLVE_BENEATH
    .union(ResolveFlag::RESOLVE_NO_SYMLINKS)
    .union(ResolveFlag::RESOLVE_NO_XDEV);

fn directory(parent: &File, path: impl AsRef<Path>) -> nix::Result<File> {
    Ok(openat2(
        parent,
        path.as_ref(),
        OpenHow::new()
            .flags(OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_CLOEXEC)
            .resolve(RESOLVE),
    )?
    .into())
}

fn mkdir_if_missing(parent: &File, name: &str, mode: Mode) -> nix::Result<()> {
    match mkdirat(parent, name, mode) {
        Ok(()) | Err(Errno::EEXIST) => Ok(()),
        Err(error) => Err(error),
    }
}

fn path_error(error: Errno) -> ResponseError {
    if error == Errno::ENOENT {
        ResponseError::new(
            ErrorCode::NotFound,
            "repository or site directory is missing",
        )
    } else {
        conflict("repository or deployment path is unavailable")
    }
}

fn conflict(message: impl Into<String>) -> ResponseError {
    ResponseError::new(ErrorCode::Conflict, message)
}

#[cfg(test)]
mod tests {
    use std::{fs, thread};

    use super::*;

    #[test]
    fn deploy_worker_cannot_read_or_modify_sibling_account_paths() {
        let home = tempfile::tempdir().unwrap();
        let site = home.path().join("site");
        let repo = home.path().join("repo");
        let private = home.path().join("private");
        fs::create_dir(&site).unwrap();
        fs::create_dir(&repo).unwrap();
        fs::create_dir(&private).unwrap();
        fs::write(private.join("keep"), b"private").unwrap();
        thread::spawn(move || {
            let site_dir = File::open(&site).unwrap();
            let repo_dir = File::open(&repo).unwrap();
            let private_dir = File::open(&private).unwrap();
            confine_git(
                [
                    (&site_dir, ACCOUNT_FILE_ACCESS),
                    (&repo_dir, ACCOUNT_FILE_READ),
                ],
                true,
            )
            .unwrap();
            fs::write(site.join("stage"), b"release").unwrap();
            assert_eq!(
                fs::read(private.join("keep")).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                mkdirat(&private_dir, "stage", Mode::S_IRWXU),
                Err(Errno::EACCES)
            );
            assert_eq!(
                fs::remove_file(private.join("keep")).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(
                renameat_with(
                    &site_dir,
                    "stage",
                    &private_dir,
                    "stage",
                    RenameFlags::NOREPLACE
                )
                .is_err()
            );
            assert_eq!(
                fs::write(repo.join("config"), b"forbidden")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        })
        .join()
        .unwrap();
        assert_eq!(
            fs::read(home.path().join("private/keep")).unwrap(),
            b"private"
        );
    }
}
