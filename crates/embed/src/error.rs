//! Owned, serializable errors for FFI-friendly embedders.

use microcrab_auditor::AuditorError;
use microcrab_decision_transport::DecisionError;
use microcrab_generate_transport::Error as TransportError;
use microcrab_host_api::ToolError;
use microcrab_session::Error as SessionError;
use serde::{Deserialize, Serialize};

/// Owned error boundary returned by `microcrab-embed` APIs and bridge traits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum EmbedError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("session error: {0}")]
    Session(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("wasm agent error: {0}")]
    Wasm(String),
    #[error("audit error: {0}")]
    Audit(String),
    #[error("permission error: {0}")]
    Permission(String),
    #[error("tool error: {0}")]
    Tool(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("session closed")]
    Closed,
    #[error("io error: {0}")]
    Io(String),
}

impl EmbedError {
    /// Human-readable error message without enumerant framing where applicable.
    pub fn message(&self) -> String {
        self.to_string()
    }
}

impl From<SessionError> for EmbedError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Cancelled => Self::Cancelled,
            SessionError::Closed => Self::Closed,
            SessionError::Config(_) => Self::Config(error.diagnostic_reason()),
            SessionError::Denied(_) | SessionError::Diagnostic(_) => {
                Self::Permission(error.diagnostic_reason())
            }
            SessionError::Wasm(_) => Self::Wasm(error.diagnostic_reason()),
            SessionError::Audit(_) => Self::Audit(error.diagnostic_reason()),
            SessionError::Transport
            | SessionError::TransportFailure(_)
            | SessionError::ProviderStatus { .. }
            | SessionError::ProviderTimeout
            | SessionError::ProviderIdleTimeout(_)
            | SessionError::Provider(_)
            | SessionError::Protocol(_) => Self::Transport(error.diagnostic_reason()),
            SessionError::Tool(_) | SessionError::ToolFailure(_) => {
                Self::Tool(error.diagnostic_reason())
            }
            SessionError::Io(_) => Self::Io(error.diagnostic_reason()),
            other => Self::Session(other.diagnostic_reason()),
        }
    }
}

impl From<TransportError> for EmbedError {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Cancelled => Self::Cancelled,
            TransportError::Config(_) => Self::Config(error.to_string()),
            TransportError::Audit(_) => Self::Audit(error.to_string()),
            other => Self::Transport(other.to_string()),
        }
    }
}

impl From<DecisionError> for EmbedError {
    fn from(error: DecisionError) -> Self {
        match error {
            DecisionError::Cancelled => Self::Cancelled,
            DecisionError::Config(_) => Self::Config(error.diagnostic_reason()),
            other => Self::Transport(other.diagnostic_reason()),
        }
    }
}

impl From<AuditorError> for EmbedError {
    fn from(error: AuditorError) -> Self {
        Self::Audit(error.0)
    }
}

impl From<ToolError> for EmbedError {
    fn from(error: ToolError) -> Self {
        match error {
            ToolError::Cancelled => Self::Cancelled,
            other => Self::Tool(other.to_string()),
        }
    }
}

impl From<std::io::Error> for EmbedError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<serde_json::Error> for EmbedError {
    fn from(error: serde_json::Error) -> Self {
        Self::Config(error.to_string())
    }
}
