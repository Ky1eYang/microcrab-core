#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

#[cfg(feature = "wasm")]
mod wasm_loader;

pub use microcrab_agent_types as agent;
pub use microcrab_auditor as auditor;
#[cfg(feature = "creator")]
pub use microcrab_creator as creator;
pub use microcrab_decision_transport as decision;
#[cfg(feature = "embed")]
pub use microcrab_embed as embed;
pub use microcrab_permission as permission;
pub use microcrab_protocol as protocol;
pub use microcrab_session as session;
pub use microcrab_storage as storage;

/// Host capability contracts and optional [`NativeHost`] OS carrier.
pub mod host {
    pub use microcrab_host_api::*;
    #[cfg(feature = "native-host")]
    pub use microcrab_host_native::{NativeHost, ResourceLimits};
}

/// Model transport contracts (`common` security primitives and `generate` streaming adapters).
pub mod transport {
    pub use microcrab_generate_transport::*;
    pub use microcrab_transport_common as common;
}

// --- Session Lifecycle ---
#[cfg(feature = "creator")]
pub use microcrab_creator::assemble;
pub use microcrab_session::runtime::journal::Recover;
pub use microcrab_session::runtime::tool::delegate::{DelegateContextMode, DelegateStartOptions};
pub use microcrab_session::runtime::{Runtime, ToolRegistration, builtin_tools};
pub use microcrab_session::{
    Error, InputPart, Limits, Session, SessionBuilder, SessionEvent, SessionInput, SessionKind,
    SessionState, SessionStream,
};

// --- WASM Agent Guest ---
pub use microcrab_agent_types::{AgentInfo, AgentMode, AgentRole};
#[cfg(feature = "wasm")]
pub use microcrab_session::runtime::wasm::{WasmAgent, WasmLimits, WasmProbeReport};
#[cfg(feature = "wasm")]
pub use wasm_loader::{load_wasm_agent, load_wasm_agent_with_limits};

// --- Permissions ---
#[cfg(feature = "creator")]
pub use microcrab_creator::DeclarativePermission;
pub use microcrab_permission::{Action, Matcher, Permission, PermissionConfig, PolicySnapshot};

// --- Audit & Observation ---
pub use microcrab_auditor::{
    AuditBody, AuditOutcome, AuditRecord, Auditor, ChannelAuditor, CollectorMetrics,
    EndpointStatus, HookContext, HookPayload, Injection, KindSummary, LifecycleCollector,
    LifecycleEventPhase, LifecycleReceiver, LifecycleSpan, LifecycleSpanKind, LifecycleSpanOutcome,
    Moment, NoopAuditor, ObservingAuditor, ReconstructedSpan, SpanCause, SpanCauseKind,
    TimelineSummary, VariableView,
};
#[cfg(feature = "creator")]
pub use microcrab_creator::audit::{NativeAuditor, RecorderOptions};

// --- Host ---
pub use microcrab_host_api::{
    FsApi, Host, HostAPI, HostInfo, NetApi, ProcessApi, ShellApi, ToolError,
};
#[cfg(feature = "native-host")]
pub use microcrab_host_native::{NativeHost, ResourceLimits};

// --- Transport (Generate & Decision) ---
#[cfg(feature = "creator")]
pub use microcrab_creator::{RetryPolicy, RetryingClient};
pub use microcrab_decision_transport::{
    DecisionAnswer, DecisionBackendKind, DecisionClient, DecisionConfig, DecisionError,
    DecisionInput, DecisionProtocol, DecisionQuestion, DecisionRequest, DecisionResponse,
    DecisionTransportClient, create_decision_client,
};
pub use microcrab_generate_transport::{
    AuthMode, Client, Protocol, TransportClient, TransportConfig, create_client,
};
pub use microcrab_session::{
    DecisionModel, Model, ModelIdentity, ModelProtocol, ModelRoles, SessionModels,
};

// --- Storage & Accounting ---
#[cfg(feature = "creator")]
pub use microcrab_creator::{UsageLedger, display::DisplayRecorder};
pub use microcrab_session::runtime::journal::Journal;
pub use microcrab_storage::history::CreatorJournal;
#[cfg(feature = "storage-file")]
pub use microcrab_storage::history::FileJournal;
#[cfg(any(feature = "storage-sqlite-bundled", feature = "storage-sqlite-system"))]
pub use microcrab_storage::history::SqliteJournal;
