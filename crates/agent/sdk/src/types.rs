//! Ergonomic types and context helpers for WASM Agent guests.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
pub use microcrab_agent_types::{
    AgentInfo, AgentMode, AgentPromptOverrides, AgentRole, CollaborationEventKind, Hint,
    HostFeatures, HostInfo, HostResources, LifecycleEventKind, OsFamily, PythonInfo, RoundEdge,
    Rule, Variable, VirtualShellInfo,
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

/// Bounded Round hook identity delivered to [`crate::AgentRoundHooks::on_round`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundEvent {
    pub session_id: String,
    pub epoch_id: u64,
    pub turn_id: u64,
    pub round_id: u64,
    pub edge: RoundEdge,
    pub revision: u64,
}

/// Structured Round hook failure surfaced to the MicroCrab Session runtime.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{code}] {message}")]
pub struct AgentRoundError {
    pub code: String,
    pub message: String,
}

impl AgentRoundError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Terminal outcome reported for a settled delegated child turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildTurnOutcome {
    Completed,
    Cancelled,
    Failed,
}

/// Committed collaboration fact delivered to [`crate::AgentCollaborationHooks::on_collaboration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollaborationEvent {
    ChildCreated {
        operation_id: String,
        child_session_id: String,
        child_agent_id: Option<String>,
        target_agent: String,
        mode: Option<String>,
        interaction: String,
    },
    ChildTurnSettled {
        operation_id: String,
        child_session_id: String,
        child_agent_id: Option<String>,
        target_agent: String,
        execution_id: u64,
        turn_id: Option<u64>,
        outcome: ChildTurnOutcome,
    },
    ChildClosed {
        operation_id: String,
        child_session_id: String,
        child_agent_id: Option<String>,
        target_agent: String,
        cleanup_ok: bool,
    },
    PeerEdgeChanged {
        operation_id: String,
        source_agent_id: String,
        peer_agent_id: String,
        connected: bool,
        bidirectional: bool,
    },
    MessageReceived {
        operation_id: String,
        sender_agent_id: Option<String>,
        relation: Option<String>,
        ordinal: u64,
    },
}

/// Structured collaboration hook failure surfaced to Session diagnostics without reverting commits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{code}] {message}")]
pub struct AgentCollaborationError {
    pub code: String,
    pub message: String,
}

impl AgentCollaborationError {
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

/// Decoded invocation envelope passed to [`crate::AgentTools::invoke`].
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

/// Control-plane Context visibility for direct slash settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashVisibility {
    Ephemeral,
    Recorded,
}

/// Argument specification advertised by an agent slash command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashArgSpec {
    pub name: String,
    pub description: String,
    pub required: bool,
}

/// Slash command metadata exported via `microcrab:agent/slash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashCommandSpec {
    pub name: String,
    pub description: String,
    pub usage: String,
    pub args: Vec<SlashArgSpec>,
    pub allow_while_busy: bool,
}

/// Invocation context passed to [`crate::AgentSlashCommands::execute_slash`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashRequest {
    pub name: String,
    pub raw_args: String,
    pub epoch_id: u64,
    pub turn_id: u64,
    pub session_busy: bool,
    pub has_user_input: bool,
    pub batch_index: u32,
    pub batch_len: u32,
}

/// Execution directive returned by an agent slash handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashExecution {
    DirectOutput {
        content: String,
        visibility: SlashVisibility,
    },
    ContinueWithLlm {
        prompt: String,
        preamble: Option<String>,
    },
    Rejected(String),
}
