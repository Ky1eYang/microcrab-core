//! Custom header validation and credential placement primitives.
use crate::error::TransportCommonError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MAX_CUSTOM_HEADERS: usize = 64;
pub const MAX_CUSTOM_HEADER_VALUE_BYTES: usize = 8192;

fn is_reserved_header(name: &reqwest::header::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "content-type"
            | "accept"
            | "authorization"
            | "x-api-key"
            | "x-goog-api-key"
            | "anthropic-version"
    )
}

pub fn parse_custom_headers(
    headers: &BTreeMap<String, String>,
) -> Result<Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>, TransportCommonError>
{
    if headers.len() > MAX_CUSTOM_HEADERS {
        return Err(TransportCommonError::config(
            "provider custom header count exceeds 64",
        ));
    }
    let mut parsed = Vec::with_capacity(headers.len());
    let mut seen = HashSet::with_capacity(headers.len());
    for (raw_name, raw_value) in headers {
        if raw_name.is_empty() || raw_name != raw_name.trim() {
            return Err(TransportCommonError::config(
                "invalid custom provider header name",
            ));
        }
        let name = reqwest::header::HeaderName::from_bytes(raw_name.as_bytes())
            .map_err(|_| TransportCommonError::config("invalid custom provider header name"))?;
        if is_reserved_header(&name) {
            return Err(TransportCommonError::config(
                "custom provider headers cannot override reserved protocol or auth headers",
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(TransportCommonError::config(
                "duplicate custom provider header name (header names are case-insensitive)",
            ));
        }
        if raw_value.is_empty() || raw_value.len() > MAX_CUSTOM_HEADER_VALUE_BYTES {
            return Err(TransportCommonError::config(
                "invalid custom provider header value",
            ));
        }
        let value = reqwest::header::HeaderValue::from_str(raw_value)
            .map_err(|_| TransportCommonError::config("invalid custom provider header value"))?;
        parsed.push((name, value));
    }
    Ok(parsed)
}

pub fn apply_custom_headers(
    mut builder: reqwest::RequestBuilder,
    headers: &[(reqwest::header::HeaderName, reqwest::header::HeaderValue)],
) -> reqwest::RequestBuilder {
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder
}

/// Credential placement is independent of the gateway's wire protocol.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    #[default]
    Native,
    Bearer,
}

impl AuthMode {
    /// Apply credential placement using `native_header` when `AuthMode::Native` is selected
    /// and a protocol-specific header is supplied; otherwise apply `Authorization: Bearer`.
    pub fn apply_with_header(
        self,
        builder: reqwest::RequestBuilder,
        native_header: Option<&'static str>,
        api_key: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let Some(key) = api_key else { return builder };
        match (self, native_header) {
            (Self::Native, Some(header)) => builder.header(header, key),
            _ => builder.bearer_auth(key),
        }
    }
}

pub fn validate_api_key_header(key: &str, bearer: bool) -> Result<(), TransportCommonError> {
    let header = if bearer {
        format!("Bearer {key}")
    } else {
        key.to_owned()
    };
    reqwest::header::HeaderValue::from_str(&header)
        .map_err(|_| TransportCommonError::config("invalid API credential header"))?;
    Ok(())
}
