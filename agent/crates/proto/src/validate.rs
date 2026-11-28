use serde_json::{Map, Value};

use crate::{ErrorCode, ResponseError};

pub fn ping_params(params: &Map<String, Value>) -> Result<(), ResponseError> {
    if params.is_empty() {
        return Ok(());
    }
    Err(ResponseError::new(
        ErrorCode::Validation,
        "system.ping requires an empty params object",
    ))
}
