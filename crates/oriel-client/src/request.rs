//! Requests to the server and its answers, without sending them.

use base64ct::{Base64, Encoding};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// A request that the platform sends. `path` begins with `/api/v1/`.
///
/// The platform MUST refuse redirects, which would hand the message to another
/// address.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiRequest {
    pub method: &'static str,
    pub path: String,
    /// JSON
    pub body: Option<String>,
}

impl ApiRequest {
    pub(crate) fn post(path: &str, body: &Value) -> Self {
        Self {
            method: "POST",
            path: format!("/api/v1/{path}"),
            body: Some(body.to_string()),
        }
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorDetails,
}
#[derive(Deserialize)]
struct ErrorDetails {
    details: Option<Value>,
}

/// What the server says about an error.
pub(crate) fn details(body: &str) -> Value {
    serde_json::from_str::<ErrorBody>(body)
        .ok()
        .and_then(|it| it.error.details)
        .unwrap_or_default()
}

/// Reads an answer that has to be one. Anything else, for example the page of
/// a proxy in front of the server, is `None`.
pub(crate) fn parse<T: DeserializeOwned>(status: u16, body: &str) -> Option<T> {
    if !(200..300).contains(&status) {
        return None;
    }
    serde_json::from_str(body).ok()
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

/// For serde, which then refuses the answer.
pub(crate) mod base64 {
    use super::{Base64, Encoding};
    use serde::{Deserialize, Deserializer, de::Error};

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(from)?;
        Base64::decode_vec(&text).map_err(|_| D::Error::custom("invalid base64"))
    }
}
