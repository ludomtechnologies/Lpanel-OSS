use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{account_name, invalid};
use crate::ResponseError;

pub const TRANSFER_LIMIT: usize = 16 * 1024 * 1024;
pub const TEXT_LIMIT: usize = 64 * 1024;
pub const PATH_LIMIT: usize = 2048;
pub const PATH_DEPTH: usize = 32;
pub const STAGING_PREFIX: &str = ".lpanel-files-";
pub const DELETE_PREFIX: &str = "lpanel-file-recovery-";
pub const PERMISSION_BITS: u32 = 0o755;
pub const WORKER_HEADER_LIMIT: usize = TEXT_LIMIT * 6 + 8192;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    TarGz,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebdavScope {
    pub name: String,
    pub read_only: bool,
}

impl WebdavScope {
    pub fn validate(&self, action: &Action) -> Result<(), ResponseError> {
        let mut bytes = self.name.bytes();
        if self.name.len() > 24
            || !bytes.next().is_some_and(|first| first.is_ascii_lowercase())
            || !bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(invalid("invalid WebDAV account name"));
        }
        match action {
            Action::DavBrowse { path, after } => {
                webdav_path(path)?;
                after.as_deref().map(webdav_component).transpose()?;
                Ok(())
            }
            Action::Stat { path } | Action::Download { path } => webdav_path(path),
            Action::DavPut { path, .. }
            | Action::Create {
                directory: true,
                path,
            }
            | Action::Delete { path }
                if !self.read_only =>
            {
                webdav_path(path)
            }
            Action::DavTransfer {
                path, destination, ..
            } if !self.read_only => {
                webdav_path(path)?;
                webdav_path(destination)?;
                Ok(())
            }
            Action::DavProvision if !self.read_only => Ok(()),
            _ => Err(invalid(
                "operation is not permitted for this WebDAV account",
            )),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    DavProvision,
    Stat {
        path: String,
    },
    Browse {
        path: String,
        after: Option<String>,
    },
    DavBrowse {
        path: String,
        after: Option<String>,
    },
    Download {
        path: String,
    },
    ReadText {
        path: String,
    },
    WriteText {
        path: String,
        text: String,
        revision: String,
    },
    Upload {
        path: String,
        size: usize,
    },
    DavPut {
        path: String,
        size: usize,
        create_only: bool,
    },
    DavTransfer {
        path: String,
        destination: String,
        copy: bool,
        shallow: bool,
        overwrite: bool,
    },
    Create {
        path: String,
        directory: bool,
    },
    Move {
        path: String,
        destination: String,
    },
    Copy {
        path: String,
        destination: String,
    },
    Delete {
        path: String,
    },
    Chmod {
        path: String,
        mode: u32,
    },
    Extract {
        path: String,
        destination: String,
        format: ArchiveFormat,
    },
    Compress {
        path: String,
        destination: String,
        format: ArchiveFormat,
    },
}

fn user_param(params: &Map<String, Value>) -> Result<&str, ResponseError> {
    let user = match params.get("user") {
        Some(Value::String(user)) => user,
        _ => return Err(invalid("expected a hosting account name")),
    };
    account_name(user)?;
    Ok(user)
}

pub fn drain_params(params: &Map<String, Value>) -> Result<&str, ResponseError> {
    if params.len() != 1 {
        return Err(invalid("expected only the user parameter"));
    }
    user_param(params)
}

pub fn params(
    params: &Map<String, Value>,
) -> Result<(String, Option<WebdavScope>, Action), ResponseError> {
    let user = user_param(params)?.to_owned();
    let mut params = params.clone();
    params.remove("user");
    let webdav: Option<WebdavScope> = params
        .remove("webdav")
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| invalid("invalid WebDAV account scope"))?;
    let action: Action = serde_json::from_value(Value::Object(params))
        .map_err(|_| invalid("invalid file operation parameters"))?;
    action.validate()?;
    if let Some(scope) = &webdav {
        scope.validate(&action)?;
    } else if matches!(
        action,
        Action::DavProvision
            | Action::Stat { .. }
            | Action::DavBrowse { .. }
            | Action::DavPut { .. }
            | Action::DavTransfer { .. }
    ) {
        return Err(invalid("missing WebDAV account scope"));
    }
    Ok((user, webdav, action))
}

impl Action {
    pub fn validate(&self) -> Result<(), ResponseError> {
        match self {
            Self::DavProvision => (),
            Self::Stat { path } => {
                if !path.is_empty() {
                    relative_path(path)?;
                }
            }
            Self::Browse { path, after } | Self::DavBrowse { path, after } => {
                if !path.is_empty() {
                    relative_path(path)?;
                }
                if let Some(after) = after {
                    component(after)?;
                }
            }
            Self::Download { path }
            | Self::ReadText { path }
            | Self::Delete { path }
            | Self::Create { path, .. } => relative_path(path)?,
            Self::Upload { path, size } | Self::DavPut { path, size, .. } => {
                relative_path(path)?;
                if *size > TRANSFER_LIMIT {
                    return Err(invalid("upload exceeds 16 MiB"));
                }
            }
            Self::WriteText {
                path,
                text,
                revision,
            } => {
                relative_path(path)?;
                text_content(text)?;
                if revision.len() != 64
                    || !revision
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
                {
                    return Err(invalid("expected a lowercase SHA-256 file revision"));
                }
            }
            Self::Chmod { path, mode } => {
                relative_path(path)?;
                if *mode & !PERMISSION_BITS != 0 {
                    return Err(invalid(
                        "special permissions and group or other write are not allowed",
                    ));
                }
            }
            Self::Move { path, destination }
            | Self::Copy { path, destination }
            | Self::DavTransfer {
                path, destination, ..
            }
            | Self::Extract {
                path, destination, ..
            }
            | Self::Compress {
                path, destination, ..
            } => {
                relative_path(path)?;
                relative_path(destination)?;
                if path == destination
                    || destination
                        .strip_prefix(path)
                        .is_some_and(|suffix| suffix.starts_with('/'))
                {
                    return Err(invalid("destination must be outside the source"));
                }
            }
        }
        if let Self::DavTransfer {
            path,
            destination,
            copy,
            shallow,
            ..
        } = self
            && (*shallow && !copy
                || path
                    .strip_prefix(destination)
                    .is_some_and(|suffix| suffix.starts_with('/')))
        {
            return Err(invalid("invalid WebDAV transfer"));
        }
        Ok(())
    }
}

pub fn text_content(text: &str) -> Result<(), ResponseError> {
    if text.len() > TEXT_LIMIT || text.contains('\0') {
        return Err(invalid(
            "text must be UTF-8 without NUL bytes and at most 64 KiB",
        ));
    }
    Ok(())
}

pub fn relative_path(path: &str) -> Result<(), ResponseError> {
    if path.len() > PATH_LIMIT || path.split('/').count() > PATH_DEPTH {
        return Err(invalid(
            "relative file name is too long or too deeply nested",
        ));
    }
    for part in path.split('/') {
        component(part)?;
    }
    Ok(())
}

pub fn component(part: &str) -> Result<(), ResponseError> {
    if part.is_empty()
        || matches!(part, "." | "..")
        || part.len() > 255
        || part.starts_with(STAGING_PREFIX)
        || part.contains(['/', '\\', ':'])
        || part.chars().any(char::is_control)
    {
        return Err(invalid("invalid relative file name"));
    }
    Ok(())
}

pub fn webdav_component(part: &str) -> Result<(), ResponseError> {
    component(part)?;
    if part.starts_with(DELETE_PREFIX) || part.contains(['\u{fffe}', '\u{ffff}']) {
        return Err(invalid("invalid WebDAV file name"));
    }
    Ok(())
}

fn webdav_path(path: &str) -> Result<(), ResponseError> {
    if !path.is_empty() {
        for part in path.split('/') {
            webdav_component(part)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_bounded_relative_components() {
        for path in [
            "",
            "/",
            "web//x",
            "web/",
            "../x",
            "web/../x",
            "web/./x",
            "/etc/passwd",
            "C:/x",
            "web\\x",
            "web/hi\n",
            "web/hi\0",
            ".lpanel-files-stage/x",
        ] {
            assert!(relative_path(path).is_err(), "{path:?}");
        }
        assert!(relative_path(&["a"; PATH_DEPTH + 1].join("/")).is_err());
        assert!(relative_path(&"a".repeat(256)).is_err());
        assert!(relative_path("web/.config/日本語.txt").is_ok());
    }

    #[test]
    fn actions_reject_unknown_fields_and_unsafe_options() {
        for value in [
            serde_json::json!({"action": "chmod", "path": "x", "mode": 0o4755}),
            serde_json::json!({"action": "chmod", "path": "x", "mode": 0o2755}),
            serde_json::json!({"action": "chmod", "path": "x", "mode": 0o0666}),
            serde_json::json!({"action": "chmod", "path": "x", "mode": 0o0777}),
            serde_json::json!({"action": "chmod", "path": "x", "mode": 0o755, "owner": "root"}),
            serde_json::json!({"action": "upload", "path": "x", "size": TRANSFER_LIMIT + 1}),
            serde_json::json!({"action": "copy", "path": "x", "destination": "x/child"}),
            serde_json::json!({"action": "copy", "path": "x", "destination": "/etc/passwd"}),
            serde_json::json!({"action": "copy", "path": "x", "destination": "web/../x"}),
            serde_json::json!({"action": "browse", "path": "", "home": "/tmp"}),
            serde_json::json!({"action": "write_text", "path": "x", "text": "missing revision"}),
            serde_json::json!({"action": "write_text", "path": "x", "text": "bad revision", "revision": "G".repeat(64)}),
            serde_json::json!({"action": "write_text", "path": "x", "text": "a\0b", "revision": "a".repeat(64)}),
            serde_json::json!({"action": "write_text", "path": "x", "text": "á".repeat(TEXT_LIMIT / 2 + 1), "revision": "a".repeat(64)}),
        ] {
            let mut data = value.as_object().unwrap().clone();
            data.insert("user".into(), "alice".into());
            assert!(params(&data).is_err());
        }
    }
}
