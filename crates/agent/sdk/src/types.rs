//! Ergonomic types and context helpers for WASM Agent guests.

pub use microcrab_agent_types::{
    AgentInfo, AgentMode, AgentPromptOverrides, AgentRole, Hint, HostFeatures, HostInfo,
    HostResources, LifecycleEventKind, OsFamily, PythonInfo, Rule, Variable, VirtualShellInfo,
};
pub use microcrab_permission::{Action, ArgumentPredicate, Matcher, Permission};
pub use microcrab_protocol::{AttachmentType, ToolDefinition};
use serde::de::DeserializeOwned;
pub use serde_json::{Value, json};

/// Initialization failure surfaced to the MicroCrab Session runtime.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{code}] {message}")]
pub struct AgentInitError {
    pub code: String,
    pub message: String,
}

impl AgentInitError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Structured tool invocation failure surfaced to the MicroCrab Session runtime.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{code}] {message}")]
pub struct AgentToolError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub cancelled: bool,
}

impl AgentToolError {
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self {
            code: "invalid_argument".into(),
            message: message.into(),
            retryable: false,
            cancelled: false,
        }
    }

    pub fn failed(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: false,
            cancelled: false,
        }
    }

    pub fn retryable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: true,
            cancelled: false,
        }
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            code: "cancelled".into(),
            message: message.into(),
            retryable: false,
            cancelled: true,
        }
    }
}

/// Successful or reported-failure tool invocation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentToolOutput {
    pub content: String,
    pub failure: Option<AgentToolError>,
}

impl AgentToolOutput {
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            failure: None,
        }
    }

    pub fn with_failure(content: impl Into<String>, failure: AgentToolError) -> Self {
        Self {
            content: content.into(),
            failure: Some(failure),
        }
    }
}

/// Decoded invocation envelope passed to [`crate::MicroCrabAgent::invoke`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallContext {
    name: String,
    arguments_json: String,
}

impl ToolCallContext {
    pub fn new(name: impl Into<String>, arguments_json: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            arguments_json: arguments_json.into(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn arguments_json(&self) -> &str {
        &self.arguments_json
    }

    pub fn parse_json(&self) -> Result<Value, AgentToolError> {
        serde_json::from_str(&self.arguments_json)
            .map_err(|error| AgentToolError::invalid_argument(error.to_string()))
    }

    pub fn parse_args<T: DeserializeOwned>(&self) -> Result<T, AgentToolError> {
        serde_json::from_str(&self.arguments_json)
            .map_err(|error| AgentToolError::invalid_argument(error.to_string()))
    }
}
