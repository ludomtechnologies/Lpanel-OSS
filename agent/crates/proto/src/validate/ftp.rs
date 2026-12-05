use serde::Deserialize;
use serde_json::{Map, Value};

use super::{account_name, domain, invalid};
use crate::ResponseError;

pub const FTP_PORT: u16 = 21;
pub const FTP_PASSIVE_FIRST: u16 = 50000;
pub const FTP_PASSIVE_LAST: u16 = 50127;
pub const FTP_ACCOUNT_LIMIT: usize = 10;
pub const FTP_MAX_QUOTA_MB: u32 = 1_048_576;
pub const FTP_MAX_FILES: u32 = 100_000;
pub const FTP_MAX_SESSIONS: u32 = 4;
pub const FTP_USERNAME_MAX: usize = 32;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum FtpRequest {
    Status {},
    Configure {
        enabled: bool,
    },
    List {
        user: String,
    },
    Save {
        user: String,
        name: String,
        site: String,
        hash: String,
        quota_mb: u32,
        quota_files: u32,
        sessions: u32,
        create: bool,
    },
    Delete {
        user: String,
        name: String,
    },
}

pub fn ftp_name(name: &str) -> Result<(), ResponseError> {
    if (1..=24).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        Ok(())
    } else {
        Err(invalid(
            "name: use 1–24 lowercase letters, digits or hyphens and start with a letter",
        ))
    }
}

fn ftp_creation_length(user: &str, name: &str) -> Result<(), ResponseError> {
    if user.len() + 1 + name.len() > FTP_USERNAME_MAX {
        return Err(invalid(
            "name: combined FTP username must be at most 32 characters",
        ));
    }
    Ok(())
}

pub fn ftp_limits(quota_mb: u32, quota_files: u32, sessions: u32) -> Result<(), ResponseError> {
    if (1..=FTP_MAX_QUOTA_MB).contains(&quota_mb)
        && (1..=FTP_MAX_FILES).contains(&quota_files)
        && (1..=FTP_MAX_SESSIONS).contains(&sessions)
    {
        Ok(())
    } else {
        Err(invalid(
            "limits: FTP quotas or connection limits are out of range",
        ))
    }
}

pub fn ftp_hash(hash: &str) -> Result<(), ResponseError> {
    let valid = hash
        .strip_prefix("$argon2id$v=19$m=7168,t=5,p=1$")
        .and_then(|encoded| encoded.split_once('$'))
        .is_some_and(|(salt, digest)| {
            salt.len() == 22
                && digest.len() == 43
                && salt
                    .bytes()
                    .chain(digest.bytes())
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        });
    if valid {
        Ok(())
    } else {
        Err(invalid("credential: invalid FTP password hash"))
    }
}

pub fn ftp_request(params: &Map<String, Value>) -> Result<FtpRequest, ResponseError> {
    let request = FtpRequest::deserialize(Value::Object(params.clone()))
        .map_err(|_| invalid("params: invalid FTP request"))?;
    match &request {
        FtpRequest::Status {} | FtpRequest::Configure { .. } => {}
        FtpRequest::List { user } => account_name(user)?,
        FtpRequest::Delete { user, name } => {
            account_name(user)?;
            ftp_name(name)?;
        }
        FtpRequest::Save {
            user,
            name,
            site,
            hash,
            quota_mb,
            quota_files,
            sessions,
            create,
        } => {
            account_name(user)?;
            ftp_name(name)?;
            if *create {
                ftp_creation_length(user, name)?;
            }
            if domain(site)? != *site {
                return Err(invalid("site: use the canonical hosted domain"));
            }
            ftp_limits(*quota_mb, *quota_files, *sessions)?;
            ftp_hash(hash)?;
        }
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_injected_login_fields_invalid_limits_and_unknown_parameters() {
        for name in ["bad:name", "bad\nname", "../other", "Foo"] {
            assert!(ftp_name(name).is_err());
        }
        assert!(ftp_name("site-publisher").is_ok());
        assert!(ftp_limits(1, 1, 1).is_ok());
        assert!(ftp_limits(1, 0, 1).is_err());
        assert!(ftp_limits(0, 1, 1).is_err());
        assert!(ftp_limits(1, 1, 5).is_err());
        assert!(ftp_hash("$argon2id$v=19$m=9,t=3,p=1$fixture$fixture").is_err());
        let input = json!({"action": "delete", "user": "alice", "name": "publish", "path": "/etc"});
        assert!(ftp_request(input.as_object().unwrap()).is_err());
    }

    #[test]
    fn accepts_only_the_ftp_hash_profile_and_limits_new_combined_usernames() {
        let hash = |params| {
            format!(
                "$argon2id$v=19${params}${}${}",
                "a".repeat(22),
                "a".repeat(43)
            )
        };
        let valid_hash = hash("m=7168,t=5,p=1");
        assert!(ftp_hash(&valid_hash).is_ok());
        for params in [
            "m=19456,t=2,p=1",
            "m=65536,t=3,p=1",
            "m=7169,t=5,p=1",
            "m=7168,t=4,p=1",
            "m=7168,t=5,p=2",
        ] {
            assert!(ftp_hash(&hash(params)).is_err(), "accepted {params}");
        }
        assert!(ftp_creation_length(&"a".repeat(24), "publish").is_ok());
        let input = json!({"action": "save", "user": "a".repeat(25), "name": "publish", "site": "example.org", "hash": valid_hash, "quota_mb": 1, "quota_files": 1, "sessions": 1, "create": true});
        let error = ftp_request(input.as_object().unwrap()).err().unwrap();
        assert!(error.message.contains("combined FTP username"));
    }
}
