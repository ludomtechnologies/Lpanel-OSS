use serde::Deserialize;
use serde_json::{Map, Value};

use crate::ResponseError;

use super::{empty_params, invalid};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Branding {
    pub name: String,
    pub logo: Option<String>,
    pub color: String,
}

#[derive(Deserialize)]
#[serde(tag = "action", deny_unknown_fields, rename_all = "snake_case")]
pub enum Change {
    Enable { branding: Branding },
    Disable {},
    Refresh { branding: Branding },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub generation: String,
    pub change: Change,
}

pub fn status(params: &Map<String, Value>) -> Result<(), ResponseError> {
    empty_params(params, "webmail.status takes no parameters")
}

pub fn configure(params: &Map<String, Value>) -> Result<Request, ResponseError> {
    let request: Request = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|_| invalid("invalid webmail settings"))?;
    if request.generation.len() != 32
        || !request
            .generation
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("invalid webmail generation"));
    }
    if let Change::Enable { branding } | Change::Refresh { branding } = &request.change {
        let valid_name = (1..=100).contains(&branding.name.chars().count())
            && !branding.name.chars().any(char::is_control);
        let valid_color = branding
            .color
            .strip_prefix('#')
            .is_some_and(|hex| hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let valid_logo = branding.logo.as_ref().is_none_or(|value| {
            !value.is_empty()
                && value.len() <= 128 * 1024
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
        });
        if !valid_name || !valid_color || !valid_logo {
            return Err(invalid("invalid webmail branding"));
        }
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_safe_branding_reaches_the_webmail_renderers() {
        let request = |logo: &str, color: &str| {
            configure(
                json!({"generation": "0123456789abcdef0123456789abcdef", "change": {"action": "enable", "branding": {"name": "Example's Mail", "logo": logo, "color": color}}})
                    .as_object()
                    .unwrap(),
            )
        };
        assert!(request("aGVsbG8=", "#123abc").is_ok());
        assert!(request("https://example.test/logo.png", "#123abc").is_err());
        assert!(request("aGVsbG8=", "#123456; color: red").is_err());
        for params in [
            json!({"generation": "", "change": {"action": "disable"}}),
            json!({"generation": "0123456789abcdef0123456789abcdef", "change": {"action": "disable", "unexpected": true}}),
        ] {
            assert!(configure(params.as_object().unwrap()).is_err(), "{params}");
        }
    }
}
