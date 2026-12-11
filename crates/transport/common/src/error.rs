//! Sanitized transport configuration and HTTP client construction errors.
use microcrab_protocol::ErrorReason;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid configuration: {0}")]
pub enum TransportCommonError {
    Config(ErrorReason),
}

impl TransportCommonError {
    pub fn config(reason: &'static str) -> Self {
        Self::Config(ErrorReason::known(reason))
    }

    pub fn config_with_private(reason: &'static str, private: impl Into<String>) -> Self {
        Self::Config(ErrorReason::with_private(reason, private))
    }

    pub fn diagnostic_reason(&self) -> String {
        match self {
            Self::Config(cause) => cause
                .public_reason()
                .unwrap_or("failure description omitted")
                .to_owned(),
        }
    }
}
