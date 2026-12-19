//! Configuration and endpoint validation for System 1 decision transport.
use crate::error::DecisionError;
use crate::protocol::DecisionProtocol;
use microcrab_transport_common::{
    AuthMode, parse_custom_headers, resolve_resource_endpoint, validate_api_key_header,
    validate_max_request_bytes, validate_provider_endpoint,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize)]
pub struct DecisionConfig {
    #[serde(default)]
    pub auth: AuthMode,
    #[serde(default = "default_protocol")]
    pub protocol: DecisionProtocol,
    pub endpoint: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub max_request_bytes: Option<u64>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

fn default_protocol() -> DecisionProtocol {
    DecisionProtocol::Openai
}

fn default_timeout_ms() -> u64 {
    30_000
}

impl std::fmt::Debug for DecisionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionConfig")
            .field("protocol", &self.protocol)
            .field("auth", &self.auth)
            .field("endpoint", &"<configured>")
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("timeout_ms", &self.timeout_ms)
            .field("max_request_bytes", &self.max_request_bytes)
            .field(
                "headers",
                &self.headers.keys().map(String::as_str).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl DecisionConfig {
    pub fn request_endpoint(&self) -> Result<reqwest::Url, DecisionError> {
        let suffix = match self.protocol {
            DecisionProtocol::Openai | DecisionProtocol::Google => "/decisions",
            DecisionProtocol::SystemOne => "/systemone",
        };
        let endpoint = resolve_resource_endpoint(&self.endpoint, suffix)?;
        reqwest::Url::parse(&endpoint)
            .map_err(|_| DecisionError::config("invalid provider endpoint"))
    }

    pub fn validate(&self) -> Result<(), DecisionError> {
        if let Some(key) = &self.api_key {
            if key.trim().is_empty() {
                return Err(DecisionError::config(
                    "provider API credential must be nonempty when set",
                ));
            }
            let bearer = self.auth == AuthMode::Bearer || self.protocol != DecisionProtocol::Google;
            validate_api_key_header(key, bearer)?;
        }
        let url = reqwest::Url::parse(&self.endpoint)
            .map_err(|_| DecisionError::config("invalid provider endpoint"))?;
        let _local = validate_provider_endpoint(&url, true)?;
        if self.model.trim().is_empty() {
            return Err(DecisionError::config("provider model must be nonempty"));
        }
        if self.timeout_ms == 0 {
            return Err(DecisionError::config(
                "decision request timeout must be positive",
            ));
        }
        validate_max_request_bytes(self.max_request_bytes)?;
        parse_custom_headers(&self.headers)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_endpoint_for_decisions_is_idempotent() {
        for (protocol, base, expected) in [
            (
                DecisionProtocol::Openai,
                "https://api.example.com/v1",
                "https://api.example.com/v1/decisions",
            ),
            (
                DecisionProtocol::Openai,
                "https://api.example.com/v1/decisions",
                "https://api.example.com/v1/decisions",
            ),
            (
                DecisionProtocol::Google,
                "https://generativelanguage.googleapis.com/v1beta/decisions",
                "https://generativelanguage.googleapis.com/v1beta/decisions",
            ),
        ] {
            let cfg = DecisionConfig {
                auth: AuthMode::Bearer,
                protocol,
                endpoint: base.into(),
                model: "m".into(),
                api_key: None,
                timeout_ms: 1000,
                max_request_bytes: None,
                headers: Default::default(),
            };
            assert_eq!(cfg.request_endpoint().unwrap().as_str(), expected);
        }
    }
}
