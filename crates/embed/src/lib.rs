#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod auditor;
mod client;
mod engine;
mod error;
mod log;
mod permission;
mod session;
mod tool;
mod types;

pub use auditor::{EmbedAuditor, EmbedAuditorBridge, EmbedAuditorConfig, EmbedHookContext};
pub use client::{EmbedDecisionClient, EmbedModelClient, EmbedModelRequest};
pub use engine::{EmbedEngine, EngineConfig};
pub use error::EmbedError;
pub use log::{
    EmbedLogBridge, EmbedLogFilter, EmbedLogLayer, EmbedLogLevel, EmbedLogRecord, EmbedLogSink,
};
pub use permission::{EmbedPermissionReviewer, PermissionDecision, PermissionReviewRequest};
pub use session::{EmbedModelSource, EmbedSession, EmbedSessionConfig, EmbedTurn};
pub use tool::{EmbedExternalTool, EmbedToolCall, EmbedToolFailure, EmbedToolOutput};
pub use types::{
    Action, AgentInfo, AgentMode, AgentRole, ArgumentPredicate, AttachmentType, AuditBody,
    AuditOutcome, AuditRecord, AuditorError, AuthMode, BoxFuture, BoxStream, CancellationToken,
    ContentItem, DecisionAnswer, DecisionConfig, DecisionInput, DecisionProtocol, DecisionQuestion,
    DecisionRequest, DecisionResponse, EmbedEvent, EmbedStorageConfig, HookPayload, HostInfo,
    Injection, InputPart, Limits, Matcher, ModelEvent, Moment, OsFamily, Permission,
    PermissionConfig, PermissionRequest, PolicySnapshot, Protocol, ResourceLimits, Response,
    SessionEvent, SessionInput, ToolCall, ToolDefinition, TransportConfig, Travel, TurnOutcome,
    Usage, VariablesChange, WasmAgentConfig, WasmLimits, WasmProbeReport,
};
