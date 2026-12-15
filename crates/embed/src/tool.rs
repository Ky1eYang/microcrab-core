//! Dynamic external tool bridge with owned call context and structured failures.

use crate::error::EmbedError;
use crate::types::{BoxFuture, CancellationToken, Permission, ToolDefinition};
use async_trait::async_trait;
use microcrab_session::runtime::tool::{FinalOutput, Tool, ToolContext, ToolFailure, ToolOutput};
use microcrab_session::{Error as SessionError, runtime::execution::ToolFailureKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

/// Owned tool invocation payload delivered to [`EmbedExternalTool::execute`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedToolCall {
    pub call_id: String,
    pub tool: String,
    pub session_id: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_id: Option<u64>,
    pub arguments: Value,
}

/// Structured tool failure payload returned inside [`EmbedToolOutput`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbedToolFailure {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub cancelled: bool,
}

/// Owned result returned from [`EmbedExternalTool::execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbedToolOutput {
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<EmbedToolFailure>,
}

impl EmbedToolOutput {
    /// Successful plain-text or JSON-encoded tool output.
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            failure: None,
        }
    }

    /// Completed invocation carrying a structured tool failure for the model.
    pub fn failed(
        content: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self {
            content: content.into(),
            failure: Some(EmbedToolFailure {
                code: code.into(),
                message: message.into(),
                retryable,
                cancelled: false,
            }),
        }
    }
}

/// Object-safe, `'static` external tool trait for Python/TypeScript/Rust tool extensions.
pub trait EmbedExternalTool: Send + Sync + 'static {
    fn definition(&self) -> ToolDefinition;

    fn permission_defaults(&self) -> Vec<Permission> {
        Vec::new()
    }

    fn execute(
        &self,
        call: EmbedToolCall,
        cancel: CancellationToken,
    ) -> BoxFuture<Result<EmbedToolOutput, EmbedError>>;
}

pub(crate) struct EmbedToolAdapter {
    inner: Arc<dyn EmbedExternalTool>,
}

impl EmbedToolAdapter {
    pub(crate) fn into_tool(inner: Arc<dyn EmbedExternalTool>) -> Arc<dyn Tool> {
        Arc::new(Self { inner })
    }
}

#[async_trait]
impl Tool for EmbedToolAdapter {
    fn definition(&self) -> ToolDefinition {
        self.inner.definition()
    }

    fn permission_defaults(&self) -> Vec<Permission> {
        self.inner.permission_defaults()
    }

    async fn execute(
        &self,
        arguments: Value,
        context: ToolContext,
    ) -> Result<ToolOutput, SessionError> {
        let call = EmbedToolCall {
            call_id: context.call_id,
            tool: context.tool,
            session_id: context.session_id,
            agent: context.agent,
            mode: context.mode,
            turn_id: context.turn_id,
            round_id: context.round_id,
            arguments,
        };
        match self.inner.execute(call, context.cancellation).await {
            Ok(output) => Ok(ToolOutput::Final(FinalOutput {
                content: output.content,
                failure: output.failure.map(|f| ToolFailure {
                    kind: if f.cancelled {
                        ToolFailureKind::Cancelled
                    } else {
                        ToolFailureKind::Failed
                    },
                    code: f.code,
                    message: f.message,
                    retryable: f.retryable,
                }),
                attachments: Vec::new(),
            })),
            Err(EmbedError::Cancelled) => Err(SessionError::Cancelled),
            Err(error) => {
                let message = error.to_string();
                Ok(ToolOutput::failed(
                    message.clone(),
                    ToolFailure::failed("external_tool_error", message),
                ))
            }
        }
    }
}
