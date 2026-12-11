//! Sanitized errors for System 1 decision transport.
use microcrab_protocol::ErrorReason;
use microcrab_transport_common::TransportCommonError;

#[derive(Debug, thiserror::Error)]
pub enum DecisionError {
    #[error("invalid decision transport configuration: {0}")]
    Config(ErrorReason),
    #[error("decision evaluation cancelled")]
    Cancelled,
    #[error(
        "request_too_large: decision request body requires {required} bytes, budget is {budget} bytes"
    )]
    RequestTooLarge { required: u64, budget: u64 },
    #[error("decision provider HTTP status {status}: {detail}")]
    HttpStatus { status: u16, detail: ErrorReason },
    #[error("decision transport failed: {0}")]
    Transport(ErrorReason),
    #[error("decision request timed out")]
    Timeout,
    #[error("invalid decision response: {0}")]
    Protocol(ErrorReason),
    #[error("decision evaluation refused: {0}")]
    Refusal(ErrorReason),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl DecisionError {
    pub fn config(reason: &'static str) -> Self {
        Self::Config(ErrorReason::known(reason))
    }

    pub fn config_with_private(reason: &'static str, private: impl Into<String>) -> Self {
        Self::Config(ErrorReason::with_private(reason, private))
    }

    pub fn protocol(reason: &'static str) -> Self {
        Self::Protocol(ErrorReason::known(reason))
    }

    pub fn protocol_with_private(reason: &'static str, private: impl Into<String>) -> Self {
        Self::Protocol(ErrorReason::with_private(reason, private))
    }

    pub fn refusal_with_private(reason: &'static str, private: impl Into<String>) -> Self {
        Self::Refusal(ErrorReason::with_private(reason, private))
    }

    pub fn diagnostic_reason(&self) -> String {
        use microcrab_protocol::diagnostic::{describe, json_reason};
        match self {
            Self::Config(cause)
            | Self::Transport(cause)
            | Self::Protocol(cause)
            | Self::Refusal(cause)
            | Self::HttpStatus { detail: cause, .. } => cause
                .public_reason()
                .unwrap_or("failure description omitted")
                .to_owned(),
            Self::Json(source) => json_reason(source),
            _ => describe(self, 2048),
        }
    }
}

impl From<TransportCommonError> for DecisionError {
    fn from(error: TransportCommonError) -> Self {
        match error {
            TransportCommonError::Config(reason) => Self::Config(reason),
        }
    }
}
