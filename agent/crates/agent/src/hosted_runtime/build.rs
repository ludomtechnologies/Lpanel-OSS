use std::{os::unix::fs::OpenOptionsExt, process::Command as Process};

use super::*;
use protocol::{BuildAction, StartCommand};

const MAX_LOG_LINES: usize = 80;
const BUILD_OUTPUT_LIMIT: usize = 768;
const MAX_JOBS: usize = 32;
const SYSTEMCTL: &str = "/usr/bin/systemctl";

#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Running,
    Ok,
    Failed,
    Cancelled,
}

#[derive(Clone, Serialize)]
struct Snapshot {
    status: Status,
    phase: BuildAction,
    lines: Vec<String>,
}

struct Job {
    token: String,
    invocation: Option<String>,
    expires: Instant,
    startup_until: Instant,
    snapshot: Snapshot,
}

#[derive(Default)]
pub(crate) struct Jobs(tokio::sync::Mutex<BTreeMap<String, Job>>);

pub(super) fn unit(id: &str) -> String {
    format!("lpanel-hosted-build-{id}.service")
}

pub(crate) fn valid_unit(name: &str) -> bool {
    name.strip_prefix("lpanel-hosted-build-")
        .and_then(|stem| stem.strip_suffix(".service"))
        .is_some_and(protocol::valid_id)
}

pub(super) fn stage_stop(txn: &mut ConfigTxn, app: &App) -> Result<(), ResponseError> {
    txn.stage_hosted_build_stop(unit(&app.id)).map_err(internal)
}

fn build_command(
    app: &App,
    owner: crate::fs_root::Owner,
    operation: BuildAction,
    limits: HostedLimits,
    minutes: u32,
) -> Command {
    let home = format!("/home/{}", app.user);
    Command::new("/usr/bin/systemd-run", Duration::from_secs(10))
        .clear_environment()
        .args([
            "--quiet".into(),
            "--no-ask-password".into(),
            "--no-block".into(),
            format!("--unit={}", unit(&app.id)),
            format!("--uid={}", owner.uid),
            format!("--gid={}", owner.gid),
            format!("--slice={}", crate::appinstall::laravel_slice(owner.uid)),
            "--property=Type=exec".into(),
            "--property=RemainAfterExit=yes".into(),
            "--property=BindsTo=lpanel-agent.service".into(),
            "--property=After=lpanel-agent.service".into(),
            "--property=NoNewPrivileges=yes".into(),
            "--property=ProtectSystem=strict".into(),
            "--property=ProtectHome=tmpfs".into(),
            format!("--property=BindPaths={home}"),
            format!("--property=ReadWritePaths={home}"),
            "--property=PrivateTmp=yes".into(),
            "--property=PrivateDevices=yes".into(),
            "--property=RestrictNamespaces=yes".into(),
            "--property=RestrictSUIDSGID=yes".into(),
            "--property=UMask=0077".into(),
            "--property=KillMode=control-group".into(),
            "--property=ExitType=cgroup".into(),
            "--property=MemorySwapMax=0".into(),
            format!("--property=MemoryMax={}M", limits.memory_mb),
            format!("--property=CPUQuota={}%", limits.cpu_percent),
            format!("--property=TasksMax={}", limits.tasks_max),
            format!("--property=RuntimeMaxSec={}s", minutes * 60),
            "--property=TimeoutStartSec=10s".into(),
            "--property=TimeoutStopSec=5s".into(),
            "--property=StandardOutput=journal".into(),
            "--property=StandardError=journal".into(),
            "--property=LogRateLimitIntervalSec=10s".into(),
            "--property=LogRateLimitBurst=100".into(),
            "--property=LimitCORE=0".into(),
            "--".into(),
            LAUNCHER.into(),
            "hosted-project".into(),
            match operation {
                BuildAction::Dependencies => "dependencies",
                BuildAction::Build => "build",
            }
            .into(),
            app.user.clone(),
            app.spec.root.clone(),
            match app.spec.kind {
                RuntimeKind::Node => "node",
                RuntimeKind::Python => "python",
            }
            .into(),
        ])
        .args([app.executable.as_os_str()])
}

pub(super) async fn start(
    ops: &Operations,
    app: &App,
    owner: crate::fs_root::Owner,
    token: String,
    operation: BuildAction,
    plan: (HostedLimits, u32),
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut jobs = ops.runtime_builds.0.lock().await;
    let now = Instant::now();
    jobs.retain(|_, job| job.expires > now);
    if let Some(job) = jobs.get(&app.id) {
        if job.token == token {
            return Ok(json!(job.snapshot));
        }
        if job.snapshot.status == Status::Running {
            return Err(conflict(
                "This app already has a build or dependency job in progress",
            ));
        }
    }
    if jobs
        .values()
        .filter(|job| job.snapshot.status == Status::Running)
        .count()
        >= MAX_JOBS
    {
        return Err(conflict("The build queue is busy. Try again shortly."));
    }
    if operation == BuildAction::Build && app.spec.kind != RuntimeKind::Node {
        return Err(validation(
            "Python apps do not use the Node.js build command",
        ));
    }
    let (limits, minutes) = plan;
    let command = build_command(app, owner, operation, limits, minutes);
    let name = unit(&app.id);
    crate::config_txn::stop_transient_unit(ops.runner.as_ref(), &name, deadline)
        .await
        .map_err(config_error)?;
    let snapshot = Snapshot {
        status: Status::Running,
        phase: operation,
        lines: Vec::new(),
    };
    // Record before dispatch. A lost reply still leaves an addressable job.
    jobs.insert(
        app.id.clone(),
        Job {
            token,
            invocation: None,
            expires: now + Duration::from_secs(u64::from(minutes) * 60 + 90),
            startup_until: now + Duration::from_secs(30),
            snapshot: snapshot.clone(),
        },
    );
    let launched = timeout_at(deadline, ops.runner.run(&command))
        .await
        .is_ok_and(|result| result.is_ok_and(|output| output.status.success()));
    if !launched {
        crate::config_txn::stop_transient_unit(
            ops.runner.as_ref(),
            &name,
            Instant::now() + Duration::from_secs(15),
        )
        .await
        .map_err(config_error)?;
        jobs.remove(&app.id);
        return Err(conflict("Could not start the app job"));
    }
    Ok(json!(snapshot))
}

pub(super) async fn status(
    ops: &Operations,
    app: &App,
    token: &str,
    cancel: bool,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let mut jobs = ops.runtime_builds.0.lock().await;
    let job = jobs
        .get_mut(&app.id)
        .filter(|job| job.token == token)
        .ok_or_else(|| ResponseError::new(ErrorCode::NotFound, "App job is no longer available"))?;
    if job.snapshot.status != Status::Running {
        return Ok(json!(job.snapshot));
    }
    let name = unit(&app.id);
    let output = ops
        .run(
            SYSTEMCTL,
            [
                "show",
                "--property=ActiveState,SubState,Result,InvocationID",
                "--",
                &name,
            ],
            deadline,
        )
        .await?;
    let text = String::from_utf8_lossy(&output.stdout);
    let property = |key| text.lines().find_map(|line| line.strip_prefix(key));
    if let Some(id) = property("InvocationID=").filter(|id| protocol::valid_id(id)) {
        job.invocation = Some(id.to_owned());
    }
    let state = match (
        property("ActiveState="),
        property("SubState="),
        property("Result="),
    ) {
        (Some("active"), Some("exited"), Some("success")) => Status::Ok,
        (Some("failed" | "inactive"), _, Some(_)) => Status::Failed,
        (Some("inactive"), _, None)
            if job.invocation.is_some() || Instant::now() >= job.startup_until =>
        {
            Status::Failed
        }
        (Some("active" | "activating" | "deactivating" | "inactive" | "reloading"), _, _) => {
            Status::Running
        }
        _ => return Err(conflict("Could not read the app job service state")),
    };
    if let Some(id) = &job.invocation {
        let invocation = format!("_SYSTEMD_INVOCATION_ID={id}");
        let unit = format!("_SYSTEMD_UNIT={name}");
        let output = ops
            .run(
                "/usr/bin/journalctl",
                [
                    "--no-pager",
                    "--quiet",
                    "--output=json",
                    "--output-fields=MESSAGE",
                    "--lines=80",
                    "--",
                    &unit,
                    &invocation,
                    "_TRANSPORT=stdout",
                ],
                deadline,
            )
            .await?;
        if output.status.success() {
            let lines = sanitized_lines(&output.stdout, &app.spec.env);
            if !lines.is_empty() {
                job.snapshot.lines = lines;
            }
        }
    }
    if cancel || state != Status::Running {
        crate::config_txn::stop_transient_unit(ops.runner.as_ref(), &name, deadline)
            .await
            .map_err(config_error)?;
        job.snapshot.status = if cancel && state == Status::Running {
            Status::Cancelled
        } else {
            state
        };
        job.expires = Instant::now() + Duration::from_secs(180);
    }
    Ok(json!(job.snapshot))
}

fn sanitized_lines(input: &[u8], environment: &BTreeMap<String, String>) -> Vec<String> {
    input.split(|byte| *byte == b'\n').take(MAX_LOG_LINES).filter_map(|record| {
        let value: Value = serde_json::from_slice(record).ok()?;
        let text = value.get("MESSAGE")?.as_str()?;
        if environment.values().flat_map(|value| value.lines())
            .any(|secret| !secret.is_empty() && text.contains(secret))
        {
            return Some("[configured environment value redacted]".to_owned());
        }
        let sanitized: String = text.chars().filter(|ch| !ch.is_control()
            && !matches!(*ch, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'))
            .take(BUILD_OUTPUT_LIMIT).collect();
        (!sanitized.is_empty()).then_some(sanitized)
    }).collect()
}

pub(super) async fn project(
    ops: &Operations,
    action: &str,
    user: &str,
    root: &str,
    deadline: Instant,
) -> Result<Value, ResponseError> {
    let command = Command::new("/usr/sbin/runuser", Duration::from_secs(8))
        .clear_environment()
        .args([
            "-u",
            user,
            "--",
            LAUNCHER,
            "hosted-project",
            action,
            user,
            root,
        ]);
    let output = timeout_at(deadline, ops.runner.run(&command))
        .await
        .map_err(|_| timed_out())?
        .map_err(|error| command_error("/usr/sbin/runuser", error))?;
    if !output.status.success() {
        return Err(conflict(if action == "starter" {
            "Could not create the starter. Make sure the app directory does not already exist."
        } else {
            "Could not read this app's package.json"
        }));
    }
    if action == "detect" {
        let framework = std::str::from_utf8(&output.stdout)
            .unwrap_or_default()
            .trim();
        if !matches!(framework, "express" | "next" | "nuxt" | "unknown") {
            return Err(internal("invalid framework detection result"));
        }
        return Ok(json!({"framework": framework}));
    }
    Ok(Value::Null)
}

fn package_manifest() -> io::Result<Value> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open("package.json");
    match file {
        Ok(file) if file.metadata()?.is_file() && file.metadata()?.len() <= 256 * 1024 => {
            serde_json::from_reader(file.take(256 * 1024)).map_err(io::Error::other)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Value::Null),
        Err(error) => Err(error),
        _ => Err(io::Error::other("invalid package.json file")),
    }
}

fn framework(manifest: &Value) -> &'static str {
    ["next", "nuxt", "express"]
        .into_iter()
        .find(|name| {
            ["dependencies", "devDependencies"]
                .iter()
                .any(|key| manifest[key].get(name).is_some())
        })
        .unwrap_or("unknown")
}

fn package_command(executable: &Path, manifest: &Value) -> io::Result<Process> {
    let bin = executable
        .parent()
        .ok_or_else(|| io::Error::other("invalid runtime executable"))?;
    let manager = manifest["packageManager"]
        .as_str()
        .and_then(|field| field.split_once('@'))
        .map(|(manager, _)| manager);
    let mut command = Process::new(if bin.join("npm").exists() {
        bin.join("npm")
    } else {
        PathBuf::from("/usr/bin/npm")
    });
    match manager {
        Some(manager @ ("pnpm" | "yarn")) => {
            if bin.join("corepack").exists() {
                command = Process::new(bin.join("corepack"));
            } else {
                command.args(["exec", "--yes", "--package=corepack", "--", "corepack"]);
            }
            command.arg(manager);
        }
        Some("npm") | None => (),
        Some(_) => return Err(io::Error::other("unsupported package manager")),
    }
    Ok(command)
}

fn install_args(manifest: &Value) -> &[&'static str] {
    match manifest["packageManager"]
        .as_str()
        .and_then(|field| field.split_once('@'))
    {
        Some(("pnpm", _)) if Path::new("pnpm-lock.yaml").is_file() => {
            &["install", "--frozen-lockfile"]
        }
        Some(("pnpm", _) | ("yarn", _)) => &["install"],
        _ if Path::new("package-lock.json").is_file()
            || Path::new("npm-shrinkwrap.json").is_file() =>
        {
            &["ci"]
        }
        _ => &["install"],
    }
}

pub(super) fn runtime_path(executable: &Path) -> String {
    let bin = executable.parent().unwrap_or(Path::new("/usr/bin"));
    format!("{}:/usr/local/bin:/usr/bin:/bin", bin.display())
}

pub(super) fn app_command(app: &App) -> io::Result<Process> {
    let path = runtime_path(&app.executable);
    let mut command = if app.spec.start_command == StartCommand::PackageStart {
        let mut command = package_command(&app.executable, &package_manifest()?)?;
        command
            .args(["run", "start"])
            .env("npm_config_offline", "true")
            .env("COREPACK_ENABLE_NETWORK", "0");
        command
    } else {
        let executable = if app.spec.kind == RuntimeKind::Python && python_venv()? {
            Path::new(".venv/bin/python")
        } else {
            &app.executable
        };
        let mut command = Process::new(executable);
        command.args(&app.spec.args);
        command
    };
    command.envs(&app.spec.env).env("PATH", path);
    Ok(command)
}

fn python_venv() -> io::Result<bool> {
    match fs::symlink_metadata(".venv") {
        Ok(metadata) if metadata.is_dir() => Ok(Path::new(".venv/bin/python").is_file()),
        Ok(_) => Err(io::Error::other(
            "invalid Python virtual environment directory",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn clean_command(executable: &Path, user: &str, command: &mut Process) {
    command
        .env_clear()
        .env("PATH", runtime_path(executable))
        .env("HOME", format!("/home/{user}"))
        .env("USER", user)
        .env("CI", "true")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb");
}

fn run_project(action: &str, user: &str, kind: &str, executable: &Path) -> io::Result<()> {
    if kind == "python" && action == "dependencies" {
        if !python_venv()? {
            let mut venv = Process::new(executable);
            clean_command(executable, user, &mut venv);
            if !venv.args(["-m", "venv", ".venv"]).status()?.success() {
                return Err(io::Error::other(
                    "Could not create a virtual environment. Ask your provider to install python3-venv.",
                ));
            }
        }
        let mut pip = Process::new(".venv/bin/python");
        clean_command(executable, user, &mut pip);
        return Err(pip
            .args(["-m", "pip", "install", "-r", "requirements.txt"])
            .exec());
    }
    if kind != "node" {
        return Err(io::Error::other("unsupported project operation"));
    }
    let manifest = package_manifest()?;
    if !manifest.is_object() {
        return Err(io::Error::other("Upload a valid package.json first"));
    }
    let mut command = package_command(executable, &manifest)?;
    clean_command(executable, user, &mut command);
    match action {
        "dependencies" => command.args(install_args(&manifest)),
        "build" => command.args(["run", "build"]),
        _ => return Err(io::Error::other("unsupported project operation")),
    };
    Err(command.exec())
}

pub fn launch_project(args: &[String]) -> io::Result<()> {
    let [action, user, root, rest @ ..] = args else {
        return Err(io::Error::other("invalid hosted project arguments"));
    };
    let home = launch_home(user)?;
    let name = root
        .strip_prefix("apps/")
        .filter(|name| protocol::app_name(name))
        .ok_or_else(|| io::Error::other("invalid hosted project directory"))?;
    if let "starter" = action.as_str() {
        return starter(&home, name);
    }
    let project = match open_root(&home, root) {
        Err(error) if action == "detect" && error.kind() == io::ErrorKind::NotFound => {
            println!("unknown");
            return Ok(());
        }
        result => result?,
    };
    fchdir(&project)?;
    if action == "detect" {
        println!("{}", framework(&package_manifest()?));
        return Ok(());
    }
    let [kind, executable] = rest else {
        return Err(io::Error::other("expected runtime executable"));
    };
    run_project(action, user, kind, Path::new(executable))
}

fn starter(home: &fs::File, name: &str) -> io::Result<()> {
    use nix::sys::stat::{Mode, mkdirat};
    use std::io::Write;

    // Create under the account UID using directory descriptors. Refuse to
    // overwrite a project uploaded before the wizard was opened.
    match mkdirat(home, "apps", Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(nix::errno::Errno::EEXIST) => (),
        Err(error) => return Err(error.into()),
    }
    let apps = open_root(home, "apps")?;
    mkdirat(&apps, name, Mode::from_bits_truncate(0o700))?;
    let app = open_root(&apps, name)?;
    let write = |name: &str, contents: &[u8]| -> io::Result<()> {
        let mut file = fs::File::from(nix::fcntl::openat(
            &app,
            name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);
        file.write_all(contents)
    };
    write("package.json", br#"{"private":true,"scripts":{"start":"node server.js","build":"node --check server.js"},"dependencies":{"express":"^5"}}"#)?;
    write(
        "server.js",
        br#"const reply = (_req, res) => res.end('Hello from your hosted app!\n')
const listen = server => server.listen(Number(process.env.PORT), process.env.HOST)
try {
  const app = require('express')()
  app.use(reply)
  listen(app)
} catch (error) {
  if (error.code !== 'MODULE_NOT_FOUND') throw error
  listen(require('node:http').createServer(reply))
}
"#,
    )
}
