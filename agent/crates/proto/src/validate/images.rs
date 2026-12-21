use serde::Deserialize;

use super::hosting_tools::SiteSelector;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Optimize {
    pub user: String,
    pub domain: String,
    pub account_uid: u32,
    pub dry_run: bool,
    pub webp: bool,
    #[serde(default)]
    pub offset: u32,
}

impl Optimize {
    pub fn selector(&self) -> SiteSelector {
        SiteSelector {
            user: self.user.clone(),
            domain: self.domain.clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webp {
    pub user: String,
    pub domain: String,
    pub account_uid: u32,
    pub enabled: bool,
}

impl Webp {
    pub fn selector(&self) -> SiteSelector {
        SiteSelector {
            user: self.user.clone(),
            domain: self.domain.clone(),
        }
    }
}

pub fn validate_owner(uid: u32) -> Result<(), crate::ResponseError> {
    if uid < 1000 {
        return Err(super::invalid("Invalid image job account identity."));
    }
    Ok(())
}
