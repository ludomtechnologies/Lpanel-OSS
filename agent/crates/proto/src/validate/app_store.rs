use std::env::VarError;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::ResponseError;

use super::{domain_with_env, invalid, normalize_domain};

pub const DEFAULT_VOLUME_MIB: u32 = 1024;

pub fn volume_limit(mib: u32) -> Result<(), ResponseError> {
    if (128..=16_384).contains(&mib) {
        Ok(())
    } else {
        Err(invalid("app volume size must be between 128 and 16384 MiB"))
    }
}

fn default_volume_mib() -> u32 {
    DEFAULT_VOLUME_MIB
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum App {
    N8n,
    Ghost,
    UptimeKuma,
}

impl App {
    pub const ALL: [Self; 3] = [Self::N8n, Self::Ghost, Self::UptimeKuma];

    pub fn name(self) -> &'static str {
        match self {
            Self::N8n => "n8n",
            Self::Ghost => "ghost",
            Self::UptimeKuma => "uptime-kuma",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    Deployment {
        app: App,
    },
    Enable,
    Install {
        app: App,
        domain: String,
        #[serde(default = "default_volume_mib")]
        volume_mib: u32,
    },
    Update {
        app: App,
    },
    Remove {
        app: App,
    },
    Start {
        app: App,
    },
    Stop {
        app: App,
    },
    Backup {
        app: App,
    },
    Logs {
        app: App,
    },
    Setup {
        app: App,
    },
    Publish {
        app: App,
    },
}

pub fn params(
    params: &Map<String, Value>,
    read_env: impl Fn(&str) -> Result<String, VarError>,
) -> Result<Request, ResponseError> {
    let mut request: Request = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid app store request"))?;
    if let Request::Install {
        domain, volume_mib, ..
    } = &mut request
    {
        *domain = domain_with_env(domain, read_env)?;
        volume_limit(*volume_mib)?;
    }
    Ok(request)
}

pub fn image(reference: &str, repository: &str) -> Result<(), ResponseError> {
    let valid = reference
        .split_once("@sha256:")
        .is_some_and(|(name, digest)| {
            name == repository
                && name.starts_with("docker.io/")
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    if !valid {
        return Err(invalid(
            "app image must specify a SHA-256 digest from its catalog repository",
        ));
    }
    Ok(())
}

pub fn instance(app: &str, domain: &str, slot: &str) -> Result<(App, String, bool), ResponseError> {
    let app = App::ALL
        .into_iter()
        .find(|entry| entry.name() == app)
        .ok_or_else(|| invalid("unknown catalog app"))?;
    let domain = normalize_domain(domain)?;
    let blue = match slot {
        "a" => true,
        "b" => false,
        _ => return Err(invalid("invalid app volume slot")),
    };
    Ok((app, domain, blue))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_only_a_pinned_digest_for_the_exact_catalog_repository() {
        let repository = "docker.io/n8nio/n8n";
        let digest = "b".repeat(64);
        assert!(image(&format!("{repository}@sha256:{digest}"), repository).is_ok());
        for reference in [
            format!("{repository}:stable"),
            format!("{repository}@sha256:{}", "f".repeat(63)),
            format!("{repository}@sha256:{}", "A".repeat(64)),
            format!("other.example/n8nio/n8n@sha256:{digest}"),
            format!("docker.io/unknown/n8n@sha256:{digest}"),
            format!("{repository}:stable@sha256:{digest}"),
            format!("{repository}@sha512:{digest}"),
        ] {
            assert!(image(&reference, repository).is_err(), "{reference}");
        }
    }

    #[test]
    fn rejects_unknown_actions_apps_and_extra_fields() {
        for request in [
            serde_json::json!({"action": "remove", "app": "../ghost"}),
            serde_json::json!({"action": "shell", "app": "ghost"}),
            serde_json::json!({"action": "update", "app": "ghost", "image": "elsewhere"}),
            serde_json::json!({"action": "install", "app": "ghost", "domain": "store.test;"}),
        ] {
            assert!(
                params(request.as_object().unwrap(), |_| Err(VarError::NotPresent)).is_err(),
                "{request}"
            );
        }
    }
}
