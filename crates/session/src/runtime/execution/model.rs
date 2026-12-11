//! Typed tool outcomes and execution observations, never recovery authority.
use microcrab_protocol::{AttachmentType, ImageSource, InputPart};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExecutionId(pub u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolFailureKind {
    Failed,
    Timeout,
    Cancelled,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolFailure {
    pub kind: ToolFailureKind,
    pub code: String,
    pub message: String,
    pub retryable: bool,
}
impl std::fmt::Display for ToolFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ToolFailure {}
impl ToolFailure {
    const MAX_CODE_BYTES: usize = 128;
    const MAX_MESSAGE_BYTES: usize = 4096;

    pub fn failed(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            kind: ToolFailureKind::Failed,
            code: code.into(),
            message: message.into(),
            retryable: false,
        }
    }
    pub(crate) fn redacted(
        mut self,
        redaction: &super::InvocationRedaction,
    ) -> Result<Self, crate::Error> {
        self.validate()?;
        self.code = redaction.redact_text(&self.code);
        self.message = redaction.redact_text(&self.message);
        for (text, max) in [
            (&mut self.code, Self::MAX_CODE_BYTES),
            (&mut self.message, Self::MAX_MESSAGE_BYTES),
        ] {
            if text.len() > max {
                let mut boundary = max;
                while !text.is_char_boundary(boundary) {
                    boundary -= 1;
                }
                text.truncate(boundary);
            }
        }
        Ok(self)
    }
    pub(crate) fn validate(&self) -> Result<(), crate::Error> {
        if self.code.is_empty()
            || self.code.len() > Self::MAX_CODE_BYTES
            || self.message.len() > Self::MAX_MESSAGE_BYTES
        {
            return Err(crate::Error::tool("invalid tool-reported failure bounds"));
        }
        Ok(())
    }
}
/// Validated at the runtime boundary before admission; never a display DTO.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaAttachment {
    pub attachment_type: AttachmentType,
    pub media_type: String,
    pub data: Vec<u8>,
}
impl MediaAttachment {
    pub(crate) fn inspect(&self) -> Result<Option<crate::admission::image::ImageMetadata>, crate::Error> {
        use crate::admission::image::{inspect_tool_image, validate_attachment_mime};
        validate_attachment_mime(self.attachment_type, &self.media_type)?;
        match self.attachment_type {
            AttachmentType::Image => inspect_tool_image(&self.media_type, &self.data).map(Some),
            _ => Ok(None),
        }
    }

    pub(crate) fn into_part(self) -> InputPart {
        let Self { attachment_type, media_type, data } = self;
        match attachment_type {
            AttachmentType::Image => InputPart::Image {
                source: ImageSource::Data { media_type, data },
            },
            _ => InputPart::Attachment { attachment_type, media_type, data },
        }
    }
}
impl std::fmt::Debug for MediaAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaAttachment")
            .field("attachment_type", &self.attachment_type)
            .field("media_type", &self.media_type)
            .field("byte_len", &self.data.len())
            .finish()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalOutput {
    pub content: String,
    pub failure: Option<ToolFailure>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<MediaAttachment>,
}
/// Typed completion travels to Session admission; it is not an execution snapshot.
#[derive(Debug)]
pub(crate) struct ResolvedOutput {
    pub content: String,
    pub attachments: Vec<MediaAttachment>,
}
impl ResolvedOutput {
    pub(crate) fn text(content: String) -> Self {
        Self {
            content,
            attachments: Vec::new(),
        }
    }
    /// Display and audit projection carries attachment metadata without payloads.
    pub(crate) fn observation_text(
        content: &str,
        attachments: &[MediaAttachment],
    ) -> Result<String, crate::Error> {
        if attachments.is_empty() {
            return Ok(content.to_owned());
        }
        let mut images = Vec::new();
        let mut other = Vec::new();
        for attachment in attachments {
            if let Some(metadata) = attachment.inspect()? {
                images.push(serde_json::json!({
                    "media_type": attachment.media_type,
                    "width": metadata.width,
                    "height": metadata.height,
                    "byte_len": attachment.data.len(),
                }));
            } else {
                other.push(serde_json::json!({
                    "attachment_type": attachment.attachment_type,
                    "media_type": attachment.media_type,
                    "byte_len": attachment.data.len(),
                }));
            }
        }
        let mut observation = serde_json::json!({"content": content, "images": images});
        if !other.is_empty() {
            observation["attachments"] = other.into();
        }
        Ok(observation.to_string())
    }

    pub(crate) fn into_text(self) -> Result<String, crate::Error> {
        if !self.attachments.is_empty() {
            return Err(crate::Error::tool(
                "attachment output requires typed Session admission",
            ));
        }
        Ok(self.content)
    }
}
#[derive(Debug)]
pub enum ToolOutput {
    Final(FinalOutput),
    Buffered(super::BufferedOutput),
}
impl ToolOutput {
    pub fn text(content: impl Into<String>) -> Self {
        Self::Final(FinalOutput {
            content: content.into(),
            failure: None,
            attachments: Vec::new(),
        })
    }
    pub fn failed(content: impl Into<String>, failure: ToolFailure) -> Self {
        Self::Final(FinalOutput {
            content: content.into(),
            failure: Some(failure),
            attachments: Vec::new(),
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    Running,
    Waiting,
    Cancelling,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}
impl ExecutionStatus {
    pub fn is_pending(self) -> bool {
        matches!(self, Self::Running | Self::Waiting | Self::Cancelling)
    }
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputOptions {
    pub channels: Vec<String>,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionCapabilities {
    pub input: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputMetadata {
    pub channels: Vec<String>,
    pub bytes: u64,
    pub start_cursor: u64,
    pub end_cursor: u64,
    pub closed: bool,
    /// Present only for private byte capture. Cursors in this record address
    /// private stdout; the enclosing cursors continue to address public text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_stdout: Option<PrivateOutputMetadata>,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateOutputKind {
    #[default]
    Bytes,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateOutputMetadata {
    #[serde(default)]
    pub kind: PrivateOutputKind,
    pub channel: String,
    pub media_type: String,
    pub start_cursor: u64,
    pub end_cursor: u64,
    pub closed: bool,
    pub truncated: bool,
    pub available: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputChunk {
    pub channel: Option<String>,
    pub content: String,
    pub cursor: u64,
    pub next_cursor: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputPage {
    pub execution_id: ExecutionId,
    pub chunks: Vec<OutputChunk>,
    pub cursor: u64,
    pub next_cursor: u64,
    pub end_cursor: u64,
    pub start_cursor: u64,
    pub closed: bool,
    pub revision: u64,
    /// Metadata only: `chunks` always contains public UTF-8 text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_stdout: Option<PrivateOutputMetadata>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionDelivery {
    pub exposed: bool,
    pub released: bool,
}
/// Whether the Session still owns a buffered output source. Final inline text is
/// inspected separately and does not imply a retained buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputAvailability {
    None,
    Retained,
    Released,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionContentField {
    Arguments,
    Result,
}
/// A nonconsuming UTF-8 page. This is display content; reading never consumes or releases output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionContentPage {
    pub session_id: String,
    pub execution_id: ExecutionId,
    pub call_id: String,
    pub field: ExecutionContentField,
    pub content: String,
    pub cursor: u64,
    pub next_cursor: u64,
    pub end_cursor: u64,
    pub revision: u64,
    pub available: bool,
    pub source_hash: Option<String>,
}
/// Creator-confirmed child identity. Reply text never establishes this binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateChild {
    pub session_id: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSnapshot {
    #[serde(
        default,
        skip_serializing_if = "crate::policy::InvocationSubject::is_tool"
    )]
    pub subject: crate::policy::InvocationSubject,
    pub execution_id: ExecutionId,
    pub session_id: String,
    pub call_id: String,
    pub tool: String,
    pub agent: String,
    pub mode: Option<String>,
    pub status: ExecutionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate_child: Option<DelegateChild>,
    #[serde(default)]
    pub capabilities: ExecutionCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ToolFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<crate::observation::diagnostics::ToolDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<OutputMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<ExecutionDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_availability: Option<OutputAvailability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_available: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_available: Option<bool>,
}
/// Current model metadata, not an owner snapshot or an admission subject.
/// Keep actionable metadata and opaque tool-call IDs; lifecycle attribution
/// carries no internal component, generation, attempt or composite call ID.
#[derive(Serialize)]
pub(crate) struct ModelExecutionMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<ModelExecutionSubject>,
    execution_id: ExecutionId,
    session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_id: Option<String>,
    tool: String,
    agent: String,
    mode: Option<String>,
    status: ExecutionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    delegate_child: Option<DelegateChild>,
    capabilities: ExecutionCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<ToolFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic: Option<crate::observation::diagnostics::ToolDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<OutputMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_availability: Option<OutputAvailability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments_available: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_available: Option<bool>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ModelExecutionSubject {
    AgentInit,
    AgentLifecycle,
}

impl From<ExecutionSnapshot> for ModelExecutionMetadata {
    fn from(row: ExecutionSnapshot) -> Self {
        let (subject, call_id) = match row.subject {
            crate::policy::InvocationSubject::Tool => (None, Some(row.call_id)),
            crate::policy::InvocationSubject::AgentInit { .. } => {
                (Some(ModelExecutionSubject::AgentInit), None)
            }
            crate::policy::InvocationSubject::AgentLifecycle { .. } => {
                (Some(ModelExecutionSubject::AgentLifecycle), None)
            }
        };
        Self {
            subject,
            execution_id: row.execution_id,
            session_id: row.session_id,
            call_id,
            tool: row.tool,
            agent: row.agent,
            mode: row.mode,
            status: row.status,
            delegate_child: row.delegate_child,
            capabilities: row.capabilities,
            failure: row.failure,
            diagnostic: row.diagnostic,
            output: row.output,
            started_at_unix_ms: row.started_at_unix_ms,
            elapsed_ms: row.elapsed_ms,
            output_availability: row.output_availability,
            arguments_available: row.arguments_available,
            result_available: row.result_available,
        }
    }
}

/// Bounded semantic observations. The Session sink must not reenter State or
/// the registry: delivery runs under the registry observation fence.
#[derive(Debug, Clone)]
pub struct ExecutionNotice {
    pub row: ExecutionSnapshot,
    pub previous: Option<ExecutionSnapshot>,
    pub result_delivered: bool,
}

pub trait ExecutionNoticeSink: Send + Sync {
    fn changed(&self, notice: ExecutionNotice);
}

impl ExecutionSnapshot {
    pub fn metadata(&self) -> Self {
        let mut row = self.clone();
        row.arguments_available = Some(self.arguments.is_some());
        row.result_available = Some(
            self.invocation_result.is_some() || (self.output.is_none() && self.result.is_some()),
        );
        row.result = None;
        row.arguments = None;
        row.invocation_result = None;
        row.delivery = None;
        row
    }
    pub fn new(
        session_id: String,
        call_id: String,
        tool: String,
        agent: String,
        mode: Option<String>,
    ) -> Self {
        Self {
            subject: crate::policy::InvocationSubject::Tool,
            execution_id: ExecutionId(0),
            session_id,
            call_id,
            tool,
            agent,
            mode,
            status: ExecutionStatus::Running,
            delegate_child: None,
            capabilities: ExecutionCapabilities::default(),
            failure: None,
            diagnostic: None,
            output: None,
            started_at_unix_ms: None,
            elapsed_ms: None,
            delivery: None,
            result: None,
            arguments: None,
            invocation_result: None,
            output_availability: None,
            arguments_available: None,
            result_available: None,
        }
    }
}
