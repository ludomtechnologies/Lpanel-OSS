use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{domain, invalid, username_at};
use crate::ResponseError;

pub const TRANSFER_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub user: String,
    pub id: String,
    pub operation: Operation,
    pub size: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Initialize,
    Retire,
    Advertise { receive: bool },
    Fetch,
    Push { deploy: Option<Deployment> },
    Deploy { target: Deployment },
    DeploymentStatus { target: Deployment },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub domain: String,
    pub name: String,
    pub attempt: String,
}

pub fn id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(lower_hex)
}

pub fn revision(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(lower_hex)
}

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

impl Operation {
    pub fn deployment(&self) -> Option<&Deployment> {
        match self {
            Self::Push { deploy } => deploy.as_ref(),
            Self::Deploy { target } | Self::DeploymentStatus { target } => Some(target),
            _ => None,
        }
    }
}

pub fn params(params: &Map<String, Value>, passwd: &Path) -> Result<Request, ResponseError> {
    let request: Request = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid Git operation"))?;
    username_at(&request.user, passwd)?;
    if !id(&request.id) {
        return Err(invalid("invalid repository ID"));
    }
    let transfer = matches!(request.operation, Operation::Fetch | Operation::Push { .. });
    if request.size > TRANSFER_LIMIT || transfer != (request.size > 0) {
        return Err(invalid("invalid Git transfer size"));
    }
    if let Some(target) = request.operation.deployment()
        && (!id(&target.attempt)
            || domain(&target.domain)? != target.domain
            || target.name.is_empty()
            || target.name.len() > 48
            || !target.name.as_bytes()[0].is_ascii_lowercase()
            || !target
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    {
        return Err(invalid("invalid Git deployment target"));
    }
    Ok(request)
}

/// Select a tree from the commit. The selector never resolves on the host filesystem.
pub fn publish_tree(path: &str) -> Result<(), ResponseError> {
    if path.len() > 200
        || !path.split('/').all(|part| {
            !part.is_empty()
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(invalid(
            "the deployment script must select a relative repository tree",
        ));
    }
    Ok(())
}
