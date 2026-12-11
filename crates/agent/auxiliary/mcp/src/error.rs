//! Structured error types for the MCP agent auxiliary.
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorCode {
    InvalidRequest,
    Unsupported,
    Denied,
    AuthFailed,
    DiscoveryFailed,
    HttpStatus,
    ProtocolError,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    Timeout,
    Cancelled,
    Limit,
    Closed,
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct McpError {
    pub(crate) code: ErrorCode,
    pub(crate) status: Option<u16>,
    pub(crate) message: String,
    pub(crate) retryable: bool,
}

impl McpError {
    pub(crate) fn new(
        code: ErrorCode,
        status: Option<u16>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            code,
            status,
            message: message.into(),
            retryable,
        }
    }

    pub(crate) fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRequest, None, message, false)
    }

    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unsupported, None, message, false)
    }

    pub(crate) fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Denied, None, message, false)
    }

    pub(crate) fn auth_failed(status: Option<u16>, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthFailed, status, message, false)
    }

    pub(crate) fn discovery_failed(
        status: Option<u16>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self::new(ErrorCode::DiscoveryFailed, status, message, retryable)
    }

    pub(crate) fn http_status(status: u16, message: impl Into<String>) -> Self {
        let retryable = matches!(status, 408 | 429 | 500..=599);
        Self::new(ErrorCode::HttpStatus, Some(status), message, retryable)
    }

    pub(crate) fn protocol(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ProtocolError, None, message, false)
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Timeout, None, message, true)
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Cancelled, None, message, false)
    }

    pub(crate) fn limit(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Limit, None, message, false)
    }

    pub(crate) fn closed(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Closed, None, message, false)
    }

    pub(crate) fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Io, None, message, true)
    }
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(status) = self.status {
            write!(f, "{:?} (HTTP {}): {}", self.code, status, self.message)
        } else {
            write!(f, "{:?}: {}", self.code, self.message)
        }
    }
}

impl std::error::Error for McpError {}
