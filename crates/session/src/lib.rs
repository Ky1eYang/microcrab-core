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
    AuditBody, AuditOutcome, AuditRecord, Auditor, AuditorError, ChannelAuditor, HookContext,
    HookPayload, Injection, Moment, NoopAuditor, VariableView,
};
pub use microcrab_protocol as protocol;
pub use microcrab_protocol::{ImageSource, InputPart, SessionInput, VariablesChange};
pub use microcrab_generate_transport::{Client, ImportantInput, ModelEvent, UserSource};
pub use observation::activity::{
    CompletedTurn, InboxFailure, InboxFailureKind, RoundLimitStop, SessionActivity,
};
pub use session::{
    DelegateRequest, DelegationRelationship, HostDetachCode, InterruptReason,
    PreparedFork, RecoveredChildReservation, Session, SessionBuilder, SessionEvent, SessionKind, SessionStream,
    SettlementGuard, TurnRouting,
};
pub use state::{
    AgentWakeReceipt, CompositeReference, DynReference, ListedReference, Reference,
    ReferenceCapabilities, ReferenceContent, ReferenceEntry, ReferenceError, ReferenceErrorKind,
    ReferenceInfo, ReferenceNodeKind, ReferencePatch, ReferencePayload, ReferenceProjection,
    ReferenceQuota, ReferenceWrite, SessionState, State, VariableCommit, VariableDescriptor,
    VariableInspection, VariableWitness,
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
pub use inner::{TravelOutcome, TravelPlan};
