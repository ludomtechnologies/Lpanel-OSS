use std::{collections::BTreeMap, env, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{DomainValidator, appinstall_path, invalid, short_token, username_at};
use crate::ResponseError;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeKind {
    Node,
    Python,
}

pub const NODE_LTS: [u16; 3] = [22, 24, 26];

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListeningMode {
    #[default]
    Socket,
    Port,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartCommand {
    #[default]
    Runtime,
    PackageStart,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildAction {
    Dependencies,
    Build,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostedLimits {
    pub memory_mb: u32,
    pub cpu_percent: u32,
    pub tasks_max: u32,
}

impl HostedLimits {
    fn validate(self) -> Result<(), ResponseError> {
        if (64..=65536).contains(&self.memory_mb)
            && (1..=6400).contains(&self.cpu_percent)
            && (1..=4096).contains(&self.tasks_max)
        {
            Ok(())
        } else {
            Err(invalid("hosted runtime limits are out of range"))
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostedApp {
    pub kind: RuntimeKind,
    pub version: String,
    pub path: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub limits: HostedLimits,
    #[serde(default)]
    pub listening_mode: ListeningMode,
    #[serde(default)]
    pub start_command: StartCommand,
    #[serde(default)]
    pub starter: bool,
    #[serde(default = "start_immediately")]
    pub start: bool,
}

fn start_immediately() -> bool {
    true
}

impl HostedApp {
    pub fn validate(&self) -> Result<(), ResponseError> {
        appinstall_path(&self.path)?;
        if !runtime_version(&self.version) {
            return Err(invalid("expected an installed runtime version"));
        }
        if !(1..=32).contains(&self.args.len())
            || self.args.first().is_some_and(String::is_empty)
            || self
                .args
                .iter()
                .any(|arg| arg.len() > 1024 || arg.chars().any(char::is_control))
        {
            return Err(invalid("invalid runtime arguments"));
        }
        if self.kind != RuntimeKind::Node
            && (self.starter || self.start_command != StartCommand::Runtime)
            || self.starter
                && (self.listening_mode != ListeningMode::Port
                    || self.start_command != StartCommand::Runtime
                    || self.args != ["server.js"])
        {
            return Err(invalid("invalid hosted app template"));
        }
        if self.env.len() > 32
            || self.env.iter().any(|(name, value)| {
                !env_key(name)
                    || value.len() > 4096
                    || value
                        .chars()
                        .any(|char| char.is_control() && !matches!(char, '\n' | '\r' | '\t'))
            })
        {
            return Err(invalid("invalid app environment"));
        }
        self.limits.validate()
    }
}

fn env_key(name: &str) -> bool {
    short_token(name, 64, b"_")
        && name.as_bytes()[0].is_ascii_alphabetic()
        && !["LISTEN_", "LPANEL_"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
        && !matches!(
            name,
            "CREDENTIALS_DIRECTORY" | "NOTIFY_SOCKET" | "HOME" | "USER" | "LOGNAME" | "PATH"
        )
}

pub fn runtime_version(version: &str) -> bool {
    version.len() <= 24
        && version.split('.').count() == 3
        && version.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        })
}

pub fn app_name(name: &str) -> bool {
    short_token(name, 64, b"_-")
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && !name.bytes().any(|byte| byte.is_ascii_uppercase())
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppAction {
    Start,
    Stop,
    Restart,
    Delete,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeAction {
    Inventory,
    InstallProgress,
    NodeInstall {
        major: u16,
    },
    NodeRemove {
        version: String,
    },
    RedisInstall,
    NetworkInstall,
    ImageInstall,
    Detect {
        name: String,
    },
    BuildStart {
        id: String,
        job: String,
        operation: BuildAction,
        limits: HostedLimits,
        minutes: u32,
    },
    BuildStatus {
        id: String,
        job: String,
    },
    BuildCancel {
        id: String,
        job: String,
    },
    List,
    Create {
        name: String,
        app: HostedApp,
    },
    Control {
        id: String,
        operation: AppAction,
    },
    Details {
        id: String,
    },
    Logs {
        id: String,
    },
    CacheStatus,
    CacheEnable {
        limits: HostedLimits,
    },
    CacheDisable,
}

pub struct HostedTarget {
    pub user: String,
    pub domain: String,
    pub cutoff: Option<u64>,
}

pub fn params(
    values: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<(RuntimeAction, Option<HostedTarget>), ResponseError> {
    let mut values = values.clone();
    let user = values.remove("user");
    let domain = values.remove("domain");
    let cutoff = values
        .remove("dispatch_deadline_ns")
        .map(|value| {
            value
                .as_u64()
                .filter(|deadline| *deadline > 0)
                .ok_or_else(|| invalid("invalid dispatch deadline"))
        })
        .transpose()?;
    let action = serde_json::from_value(Value::Object(values))
        .map_err(|_| invalid("invalid hosted runtime parameters"))?;
    match &action {
        RuntimeAction::Inventory
        | RuntimeAction::InstallProgress
        | RuntimeAction::NodeInstall { .. }
        | RuntimeAction::NodeRemove { .. }
        | RuntimeAction::RedisInstall
        | RuntimeAction::NetworkInstall
        | RuntimeAction::ImageInstall => {
            if user.is_some() || domain.is_some() || cutoff.is_some() {
                return Err(invalid("runtime administration takes no site parameters"));
            }
            match &action {
                RuntimeAction::NodeInstall { major } if !NODE_LTS.contains(major) => {
                    return Err(invalid("unsupported Node.js LTS line"));
                }
                RuntimeAction::NodeRemove { version } if !runtime_version(version) => {
                    return Err(invalid("invalid Node.js version"));
                }
                _ => return Ok((action, None)),
            }
        }
        RuntimeAction::Detect { name } if !app_name(name) => {
            return Err(invalid("invalid hosted app name"));
        }
        RuntimeAction::BuildStart { id, job, .. }
        | RuntimeAction::BuildStatus { id, job }
        | RuntimeAction::BuildCancel { id, job }
            if !valid_id(id) || !valid_id(job) =>
        {
            return Err(invalid("invalid hosted app or job ID"));
        }
        RuntimeAction::BuildStart {
            limits, minutes, ..
        } => {
            limits.validate()?;
            if !(1..=30).contains(minutes) {
                return Err(invalid("invalid build time limit"));
            }
        }
        RuntimeAction::Create { name, app } => {
            if !app_name(name) {
                return Err(invalid("invalid hosted app name"));
            }
            app.validate()?;
        }
        RuntimeAction::Control { id, .. }
        | RuntimeAction::Logs { id }
        | RuntimeAction::Details { id }
            if !valid_id(id) =>
        {
            return Err(invalid("invalid hosted app ID"));
        }
        RuntimeAction::CacheEnable { limits } => limits.validate()?,
        _ => (),
    }
    let (Some(Value::String(user)), Some(Value::String(domain))) = (user, domain) else {
        return Err(invalid("expected a hosted site account and domain"));
    };
    username_at(&user, passwd)?;
    let domain = DomainValidator::new(read_env).validate(&domain)?;
    Ok((
        action,
        Some(HostedTarget {
            user,
            domain,
            cutoff,
        }),
    ))
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
