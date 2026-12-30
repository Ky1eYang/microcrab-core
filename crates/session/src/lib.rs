//! A small, embeddable, session-owned agent runtime.
//! Context is materialized into a provider-neutral AST before transport.
#![deny(unsafe_code)]
pub mod admission;
mod boundary;
pub mod budget;
pub mod context;
mod error;
mod inner;
pub mod observation;
pub mod policy;
pub mod runtime;
mod session;
pub mod state;
pub mod utils;

pub use admission::embedding::{
    InputAdmissionBoundary, InputAdmissionResolver, PreparedInputAdmission,
};
pub use admission::inbox::{
    InboxSnapshot, NoticeFact, NoticeKey, NoticeKind, PendingInput, PendingInputError,
    PendingInputMode, StateDelivery, StateNotice,
};
pub use admission::model::{ModelAdmission, PreparedModelAdmission};
pub use boundary::{ApplyPoint, ChangeOrigin, ConfigurationEffect, TransportImpact};
pub use budget::{LimitError, LimitKind, Limits};
pub use error::{Error, ErrorReason, ProviderTimeoutDetails};
pub use microcrab_auditor::{
    AuditBody, AuditOutcome, AuditRecord, Auditor, AuditorError, CONTROL_PLANE_SUBAGENT,
    ChannelAuditor, HookContext, HookPayload, Injection, Moment, NoopAuditor, VariableView,
};
pub use microcrab_decision_transport as decision_transport;
pub use microcrab_decision_transport::{
    DecisionConfig, DecisionError, DecisionProtocol, create_decision_client,
};
pub use microcrab_generate_transport::{Client, ImportantInput, ModelEvent, UserSource};
pub use microcrab_protocol as protocol;
pub use microcrab_protocol::{ImageSource, InputPart, SessionInput, VariablesChange};
pub use observation::activity::{
    CompletedTurn, InboxFailure, InboxFailureKind, RoundLimitStop, SessionActivity,
};
pub use runtime::control_model::{
    ChoiceOption, ControlGenerateRequest, ControlGenerateResponse, DecisionAnswer,
    DecisionBackendKind, DecisionClient, DecisionInput, DecisionModel, DecisionQuestion,
    DecisionRequest, DecisionResponse, DecisionUsage, Model, ModelIdentity, ModelProtocol,
    ModelRoles, PreparedControlDecision, PreparedControlGenerate, ScoreLevel, SessionModels,
};
pub use runtime::lifecycle::{
    AdmittedSlashInvocationFact, DirectUserInputFact, InputWatermarkFact, TurnCompletionFacts,
    TurnWakeEvaluated, TurnWakeParentFact, WakeVetoReason,
};
pub use runtime::slash::{
    ComposedSlashBatch, PendingSlashBodyFact, PendingSlashCommandFact, ResolvedSlashDirective,
    SlashArgSpec, SlashBatchFacts, SlashCommandSpec, SlashControlOutput, SlashInvocation,
    SlashRequest, SlashTurnDirective, SlashTurnSettlement, TurnContextVisibility,
    compose_slash_batch,
};
pub use session::{
    DelegateRequest, DelegationRelationship, HostDetachCode, InterruptReason, PreparedFork,
    RecoveredChildReservation, Session, SessionBuilder, SessionEvent, SessionKind, SessionStream,
    SettlementGuard, TurnRouting,
};
pub use state::{
    AgentWakeReceipt, CompositeReference, DynReference, ListedReference, MAX_VAULT_BOX_B64_BYTES,
    PublicVaultSurrogate, Reference, ReferenceCapabilities, ReferenceContent, ReferenceEntry,
    ReferenceError, ReferenceErrorKind, ReferenceInfo, ReferenceNodeKind, ReferencePatch,
    ReferencePayload, ReferenceProjection, ReferenceQuota, ReferenceWrite, SessionState, State,
    VariableCommit, VariableDescriptor, VariableInspection, VariableWitness, VaultKekSource,
    VaultUnlockStatus,
};

pub use context::system::{PromptProvenance, PromptTemplateSource};
pub use microcrab_agent_types::{
    AgentInfo, AgentMode, AgentPromptOverrides, AgentRole, CompactTrigger, EpochReason, HostInfo,
    LifecycleEventKind, OsFamily,
};
pub use runtime::execution;
pub use runtime::journal::{Journal, NavigationBoundary, Recover, RoundContinuation};
pub use runtime::tool::delegate::DelegateExecutor;

pub use inner::delegation::{
    ChildFactory, ChildSession, Children, Completion, DelegateUsage, OwnedDelegateExecutor,
};
pub use inner::{TravelOutcome, TravelPlan, prepare_historical_fork_recover};

/// Exact sentinel emitted by audit storage adapters when a write targets an already-retired Session.
pub const SESSION_RETIRED_AUDIT_SENTINEL: &str = "microcrab.session.retired";
