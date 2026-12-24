//! Owned DTO types and stable async aliases for FFI consumers.

use serde::{Deserialize, Serialize};
use std::future::Future;
#[cfg(any(feature = "native-host", feature = "fs"))]
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

pub use futures_util::Stream;
pub use microcrab_agent_types::{AgentInfo, AgentMode, AgentRole, HostInfo, OsFamily};
pub use microcrab_auditor::{
    AuditBody, AuditOutcome, AuditRecord, AuditorError, HookPayload, Injection, Moment,
};
pub use microcrab_decision_transport::{
    ChoiceOption, DecisionAnswer, DecisionBackendKind, DecisionClient, DecisionConfig,
    DecisionError, DecisionInput, DecisionProtocol, DecisionQuestion, DecisionRequest,
    DecisionResponse, DecisionUsage, ScoreLevel, create_decision_client,
};
pub use microcrab_generate_transport::{
    AuthMode, ContentItem, ModelEvent, Protocol, TransportConfig,
};
#[cfg(feature = "native-host")]
pub use microcrab_host_native::ResourceLimits;
pub use microcrab_permission::{
    Action, ArgumentPredicate, Matcher, Permission, PermissionConfig, PermissionRequest,
    PolicySnapshot,
};
pub use microcrab_protocol::{
    AttachmentType, InputPart, Response, SessionInput, ToolCall, ToolDefinition, Usage,
    VariablesChange,
};
pub use microcrab_session::runtime::TurnOutcome;
pub use microcrab_session::runtime::wasm::{WasmLimits, WasmProbeReport};
pub use microcrab_session::{
    ControlGenerateRequest, ControlGenerateResponse, Limits, ResolvedSlashDirective, SessionEvent,
    SlashArgSpec, SlashCommandSpec, SlashControlOutput, SlashInvocation, SlashTurnDirective,
    SlashTurnSettlement, TurnContextVisibility,
};
pub use microcrab_storage::Travel;
pub use tokio_util::sync::CancellationToken;

/// `'static`, object-safe boxed future used across all `microcrab-embed` async bridge traits.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// `'static`, object-safe boxed stream used for event and model token streaming.
pub type BoxStream<T> = Pin<Box<dyn Stream<Item = T> + Send + 'static>>;

/// Owned event emitted during an embedded session turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EmbedEvent {
    Model { event: ModelEvent },
    Finished { outcome: TurnOutcome },
}

impl From<SessionEvent> for EmbedEvent {
    fn from(event: SessionEvent) -> Self {
        match event {
            SessionEvent::Model { event } => Self::Model { event },
            SessionEvent::Finished { outcome } => Self::Finished { outcome },
        }
    }
}

/// Storage backend selection for an embedded session.
/// Durable backends belong to Apps/embedders via `CreatorJournal::open`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
pub enum EmbedStorageConfig {
    /// Ephemeral in-memory journal (zero filesystem persistence).
    #[default]
    Memory,
}

/// Host backend configuration for an embedded session.
#[derive(Clone)]
pub enum EmbedHostConfig {
    /// Caller-injected diskless or remote [`microcrab_host_api::Host`].
    Injected(Arc<dyn microcrab_host_api::Host>),
    /// Local OS carrier backed by `microcrab-host-native`.
    #[cfg(feature = "native-host")]
    Native {
        workspace_root: PathBuf,
        limits: ResourceLimits,
    },
}

/// Source bytes or path for loading a Component Model WASM agent.
#[derive(Debug, Clone)]
pub enum WasmAgentSource {
    /// Pre-loaded component bytes (zero filesystem access).
    Bytes(Arc<[u8]>),
    /// Filesystem path read once into a bounded byte snapshot.
    #[cfg(feature = "fs")]
    Path(PathBuf),
}

/// Configuration for loading a Component Model WASM agent with optional SHA-256 verification.
#[derive(Debug, Clone)]
pub struct WasmAgentConfig {
    pub source: WasmAgentSource,
    pub expected_sha256: Option<String>,
    pub limits: WasmLimits,
}
