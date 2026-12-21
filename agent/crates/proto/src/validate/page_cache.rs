use serde::Deserialize;

use super::{hosting_tools::SiteSelector, invalid};
use crate::ResponseError;

pub const MAX_PATH: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configure {
    pub user: String,
    pub domain: String,
    pub size_mb: u32,
    #[serde(default)]
    pub wordpress: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Purge {
    pub user: String,
    pub domain: String,
    pub path: Option<String>,
}

impl Configure {
    pub fn selector(&self) -> SiteSelector {
        SiteSelector {
            user: self.user.clone(),
            domain: self.domain.clone(),
        }
    }
}

impl Purge {
    pub fn selector(&self) -> SiteSelector {
        SiteSelector {
            user: self.user.clone(),
            domain: self.domain.clone(),
        }
    }
}

pub fn size(size_mb: u32) -> Result<(), ResponseError> {
    if size_mb <= 256 {
        Ok(())
    } else {
        Err(invalid("page cache size must be at most 256 MiB"))
    }
}

pub fn path(path: &str) -> Result<(), ResponseError> {
    let mut bytes = path.bytes();
    if bytes.next() != Some(b'/') || path.starts_with("//") || path.len() > MAX_PATH {
        return Err(invalid("expected a site URL path of at most 1024 bytes"));
    }
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
            {
                return Err(invalid("URL path contains invalid percent encoding"));
            }
        } else if !byte.is_ascii_alphanumeric() && !b"/-._~!&()*+,;=:@".contains(&byte) {
            return Err(invalid("URL path contains unsupported characters"));
        }
    }
    Ok(())
}
