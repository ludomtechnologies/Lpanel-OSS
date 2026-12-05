use std::{env, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{domain_with_env, empty_params, hosting_tools, invalid, username_at};
use crate::ResponseError;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Off,
    DetectionOnly,
    On,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    pub paranoia_level: u8,
    pub exclusions: Vec<u32>,
    pub log_id: String,
}

impl Policy {
    pub fn validate(&self) -> Result<(), ResponseError> {
        if !(1..=4).contains(&self.paranoia_level) {
            return Err(invalid("paranoia level must be between 1 and 4"));
        }
        if self.exclusions.len() > 50
            || !self
                .exclusions
                .iter()
                .all(|id| (900_000..=999_999).contains(id))
            || !self.exclusions.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(invalid(
                "supply at most 50 distinct CRS rule IDs in ascending order",
            ));
        }
        if !super::is_hex_id(&self.log_id) {
            return Err(invalid("invalid site audit log identifier"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub user: String,
    pub domain: String,
    pub policy: Policy,
    pub dispatch_deadline_ns: Option<std::num::NonZeroU64>,
}

pub fn component_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(
        params,
        "WAF component operations require an empty params object",
    )
}

pub fn update_params(
    params: &Map<String, Value>,
    passwd: &Path,
    read_env: impl Fn(&str) -> Result<String, env::VarError>,
) -> Result<Update, ResponseError> {
    let mut request: Update = hosting_tools::params(params)?;
    username_at(&request.user, passwd)?;
    request.domain = domain_with_env(&request.domain, read_env)?;
    request.policy.validate()?;
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unbounded_or_noncanonical_settings() {
        let valid = Policy {
            mode: Mode::DetectionOnly,
            paranoia_level: 4,
            exclusions: vec![920350, 941320],
            log_id: "b".repeat(32),
        };
        assert!(valid.validate().is_ok());
        for policy in [
            Policy {
                paranoia_level: 5,
                ..valid.clone()
            },
            Policy {
                exclusions: vec![920350, 920350],
                ..valid.clone()
            },
            Policy {
                exclusions: (900000..900051).collect(),
                ..valid.clone()
            },
            Policy {
                exclusions: vec![1],
                ..valid.clone()
            },
            Policy {
                log_id: "../other".into(),
                ..valid
            },
        ] {
            assert!(policy.validate().is_err());
        }
    }
}
