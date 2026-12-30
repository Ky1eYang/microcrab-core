//! Session-owned resources. Command execution and transitions live in child modules.
mod activity;
mod builder;
mod commands;
pub(crate) mod delegation;
mod execution;
pub(crate) use execution::{OperationReservation, ReservationLocks};
mod slash;
#[cfg(test)]
pub(crate) use slash::DirectSlashSettlement;
pub(crate) use slash::{PreparedAgentSlash, StagedSlashControl};
mod communication;
mod configuration;
mod fork;
pub use fork::prepare_historical_fork_recover;
pub(crate) mod functional;
mod insertion;
pub(crate) mod lifecycle;
mod model_admission;
mod permissions;
mod recovery;
mod turn_facts;
use crate::boundary::Boundary;
use crate::context::Context;
use crate::runtime::{Runtime, TurnOutcome};
use crate::utils::cancel::CancelOnDrop;
use crate::utils::lock::lock_unpoisoned;
use crate::{Client, Error, Limits, SessionState, State};
use futures_util::FutureExt;
use microcrab_agent_types::AgentInfo;
use microcrab_auditor::Auditor;
pub use recovery::{TravelOutcome, TravelPlan};
use serde_json::Value;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

fn switch_mode_available(
    kind: crate::SessionKind,
    frozen_tools: &[microcrab_protocol::ToolDefinition],
) -> bool {
    use crate::runtime::BuiltinTool;
    // The registry reserves this name for the native builtin; recovery validates
    // the frozen definition against its installed implementation.
    matches!(
        kind,
        crate::SessionKind::Interactive | crate::SessionKind::Delegated
    ) && frozen_tools
        .iter()
        .any(|definition| BuiltinTool::from_name(&definition.name) == Some(BuiltinTool::SwitchMode))
}

// Close callers share one owned worker. Only execution/process cleanup may be
// reconciled explicitly; terminal hooks, persistence and journal errors stay sticky.
#[derive(Clone)]
struct SessionCloseOutcome {
    cleanup_pending: bool,
    terminal_failed: bool,
    persistence_failed: bool,
}
struct SessionClose {
    sender: tokio::sync::watch::Sender<Option<SessionCloseOutcome>>,
}

pub(crate) struct CommunicationChannels {
    pub(crate) directory: std::sync::RwLock<Arc<crate::runtime::messaging::LineageDirectory>>,
    pub(crate) transaction: Arc<tokio::sync::Mutex<()>>,
    pub(crate) loaded: AtomicBool,
    // Also the reply mutation fence: terminal settlement joins a started write.
    pub(crate) dialogue_reply_store:
        tokio::sync::Mutex<Option<Arc<dyn crate::state::communication::reply::DialogueReplyStore>>>,
    pub(crate) durable_carrier_consumption:
        Mutex<crate::state::communication::inbox::DurableConsumption>,
    pub(crate) recovered_child_reservations:
        Mutex<std::collections::BTreeMap<String, crate::state::communication::AgentId>>,
    /// Rebuilt on restore and extended under the communication transaction.
    pub(crate) receipt_index: Mutex<crate::state::communication::inbox::ReceiptIndex>,
}

pub(crate) struct DelegationState {
    #[expect(
        clippy::type_complexity,
        reason = "The optional watched cleanup receipt distinguishes absent, pending and acknowledged outcomes"
    )]
    pub(crate) completion: Mutex<
        Option<
            tokio::sync::watch::Receiver<
                Option<Result<(), crate::observation::diagnostics::ToolDiagnostic>>,
            >,
        >,
    >,
    pub(crate) children: Mutex<std::collections::BTreeMap<String, delegation::ChildRecord>>,
    #[expect(
        clippy::type_complexity,
        reason = "Closed child history retains exact child identity, target and acknowledged cleanup result"
    )]
    pub(crate) closed_children: Mutex<
        std::collections::VecDeque<(
            String,
            String,
            Result<(), crate::observation::diagnostics::ToolDiagnostic>,
        )>,
    >,
    pub(crate) parent_relationship: Mutex<Option<crate::DelegationRelationship>>,
}

pub(crate) struct ModeConfig {
    pub(crate) limits: Mutex<Limits>,
    // Explicit acknowledged mode intent overrides later historical selection.
    // None preserves core recovery's historical-mode behavior; not a policy copy.
    pub(crate) configured_mode: Mutex<(u64, Option<String>)>,
    pending_mode: Mutex<Option<PendingMode>>,
    pub(crate) pending_mode_event: Mutex<Option<(Option<String>, String)>>,
    #[expect(
        clippy::type_complexity,
        reason = "Pending tool publication retains its exact generation beside its owned tool definitions"
    )]
    pub(crate) pending_tools: Mutex<Option<(u64, Vec<Arc<dyn crate::runtime::tool::Tool>>)>>,
    pub(crate) applied_tools: std::sync::atomic::AtomicU64,
    #[cfg(feature = "wasm")]
    refreshing_agent: AtomicBool,
}

pub(crate) struct PendingSelfCompact {
    pub(crate) instructions: Option<String>,
    pub(crate) hint_json: Option<String>,
}

pub(crate) struct NavigationTracking {
    // Derived witness of the last explicitly selected immutable Journal bytes.
    // Live task observations remain authoritative in the registry.
    pub(crate) selected_checkpoint: Mutex<Option<(u64, crate::runtime::journal::Recover)>>,
    // Foreground/restore owns transitions. A refreshed recovery defers its entry
    // baseline until the first new input, preserving any original continuation.
    pub(crate) epoch: Mutex<Option<u64>>,
    pub(crate) continuation: Mutex<Option<crate::runtime::journal::RoundContinuation>>,
    pub(crate) cache_report: Mutex<Option<crate::runtime::journal::RoundCacheReport>>,
    pub(crate) restored: AtomicBool,
    pub(crate) task_persisted_generation: std::sync::atomic::AtomicU64,
    pub(crate) task_persistence_started: AtomicBool,
    pub(crate) task_persistence_cancel: CancellationToken,
}

pub(crate) struct SessionInner {
    pub(crate) prompt_config: crate::context::system::PromptConfig,
    pub(crate) prompt_provenance: crate::context::system::PromptProvenance,
    pub(crate) kind: crate::SessionKind,
    pub(crate) communication: CommunicationChannels,
    pub(crate) one_shot_claimed: AtomicBool,
    pub(crate) delegation: DelegationState,
    inbox: Arc<crate::admission::inbox::Inbox>,
    _notice_sink: Arc<dyn crate::runtime::execution::ExecutionNoticeSink>,
    observation: crate::observation::activity::ActivityPublisher,
    inbox_worker_started: AtomicBool,
    explicit_activation: AtomicBool,
    model_retry_ready: AtomicBool,
    replacing: AtomicBool,
    replacement: Arc<tokio::sync::Mutex<()>>,
    pub(crate) mode_config: ModeConfig,
    route: Option<Arc<dyn crate::session::TurnRouting>>,
    model_admission: Option<Arc<dyn crate::ModelAdmission>>,
    inbox_validation_failed: AtomicBool,
    client: Arc<dyn Client>,
    main_identity: Option<crate::ModelIdentity>,
    main_max_output_tokens: Option<u32>,
    roles: std::sync::RwLock<crate::ModelRoles>,
    auto_compaction: Mutex<
        Option<(
            crate::context::AutoCompactionPolicy,
            Arc<dyn crate::context::TokenEstimator>,
        )>,
    >,
    auto_compaction_interrupted: AtomicBool,
    round_limit_callback: Option<Arc<dyn crate::budget::RoundLimitCallback>>,
    pub(crate) attachment_resolver: Option<Arc<dyn crate::admission::image::AttachmentResolver>>,
    pub(crate) processes: Arc<crate::runtime::execution::process::ProcessRegistry>,
    pub(crate) is_main: bool,
    process_parent_session_id: Option<String>,
    state: State,
    context: Mutex<Context>,
    live_context_measurement: Mutex<Option<crate::context::ContextMeasurement>>,
    context_measurement_changes: tokio::sync::watch::Sender<()>,
    runtime: Runtime,
    auditor: Arc<crate::observation::hooks::BoundAuditor>,
    collaboration_queue: Mutex<lifecycle::CollaborationQueue>,
    rename: Mutex<Option<functional::RenameTask>>,
    one_shots: Arc<functional::one_shot::SessionOneShot>,
    active: Mutex<Option<commands::ActiveOperation>>,
    #[cfg(test)]
    command_registration_gate: Mutex<Option<Arc<commands::tests::RegistrationGate>>>,
    operation: Arc<tokio::sync::Mutex<()>>,
    // Public work excludes public work; internal checkpoints only share storage
    // serialization and must never surface as a competing foreground operation.
    foreground: Arc<tokio::sync::Mutex<()>>,
    started: AtomicBool,
    closing: AtomicBool,
    closed: Arc<AtomicBool>,
    faulted: Arc<AtomicBool>,
    host: Option<Arc<dyn microcrab_host_api::Host>>,
    endpoint: Arc<crate::state::endpoint::VariableEndpoint>,
    journal: Arc<dyn crate::runtime::journal::Journal>,
    agent: Option<AgentInfo>,
    catalog: Vec<AgentInfo>,
    pub(crate) navigation: NavigationTracking,
    pub(crate) self_weak: std::sync::Weak<SessionInner>,
    close_result: Mutex<Option<SessionClose>>,
    pub(crate) pending_self_compact: Mutex<Option<PendingSelfCompact>>,
    pub(crate) self_compacted_this_turn: AtomicBool,
    pub(crate) compact_boundary_aborted: AtomicBool,
    pub(crate) pending_rename_requested: AtomicBool,
    pub(crate) rename_requested_this_turn: AtomicBool,
    pub(crate) active_pending_slash: Mutex<Option<crate::runtime::slash::PendingSlashSettlement>>,
    pub(crate) turn_tool_calls_executed: std::sync::atomic::AtomicU32,
    pub(crate) turn_context_cursor: Mutex<(u64, usize)>,
    pub(crate) wake_stuck_tracker: Mutex<crate::runtime::lifecycle::WakeStuckTracker>,
    pub(crate) last_wake_evaluation:
        tokio::sync::watch::Sender<Option<crate::runtime::lifecycle::TurnWakeEvaluated>>,
    pub(crate) admitted_inputs: Mutex<crate::runtime::lifecycle::AdmittedTurnInputTracker>,
}

pub(crate) struct SessionParts {
    pub kind: crate::SessionKind,
    pub communication: Option<crate::state::communication::CommunicationState>,
    pub dialogue_reply_store:
        Option<Arc<dyn crate::state::communication::reply::DialogueReplyStore>>,
    pub client: Arc<dyn Client>,
    pub main_identity: Option<crate::ModelIdentity>,
    pub main_max_output_tokens: Option<u32>,
    pub roles: crate::ModelRoles,
    pub route: Option<Arc<dyn crate::session::TurnRouting>>,
    pub model_admission: Option<Arc<dyn crate::ModelAdmission>>,
    pub auto_compaction: Option<(
        crate::context::AutoCompactionPolicy,
        Arc<dyn crate::context::TokenEstimator>,
    )>,
    pub round_limit_callback: Option<Arc<dyn crate::budget::RoundLimitCallback>>,
    pub attachment_resolver: Option<Arc<dyn crate::admission::image::AttachmentResolver>>,
    pub runtime: Runtime,
    pub prompt_config: crate::context::system::PromptConfig,
    pub prompt_provenance: Option<crate::context::system::PromptProvenance>,
    pub materialized_system: Option<String>,
    pub limits: Limits,
    pub agent: Option<AgentInfo>,
    pub auditor: Arc<dyn Auditor>,
    pub journal: Arc<dyn crate::runtime::journal::Journal>,
    pub host: Option<Arc<dyn microcrab_host_api::Host>>,
    pub references: Vec<crate::DynReference>,
    pub default_writable_reference: Option<String>,
    pub session_id: String,
    pub owner_digest: Vec<u8>,
    pub vault_kek: Option<crate::VaultKekSource>,
    pub processes_parent: Option<Arc<dyn crate::runtime::execution::process::ProcessControl>>,
    pub catalog: Vec<AgentInfo>,
    pub is_main: bool,
    pub permissions: Option<crate::policy::PermissionConfig>,
    pub permission_parent: Option<Arc<crate::policy::PermissionController>>,
}

impl SessionInner {
    pub(super) fn lifecycle_subagent_id(&self) -> Option<String> {
        (!self.is_main).then(|| self.state.processes().session_id().to_owned())
    }
    pub(crate) fn is_faulted(&self) -> bool {
        self.faulted.load(Ordering::Acquire)
    }
    async fn boundary(
        &self,
        event: Boundary,
        cancellation: &CancellationToken,
    ) -> Result<(), Error> {
        let epoch_release =
            (event == Boundary::EpochEnded).then(|| EndWasmEpoch(self.state.clone()));
        let result = crate::observation::hooks::boundary(
            self.auditor.as_ref(),
            &self.state,
            event,
            cancellation,
        )
        .await;
        drop(epoch_release);
        result
    }

    pub(crate) fn validate_mode(&self, mode: &str) -> Result<(), Error> {
        self.ensure_open()?;
        let selected = self
            .agent
            .as_ref()
            .and_then(|agent| agent.modes.iter().find(|entry| entry.name == mode))
            .ok_or_else(|| Error::config("unknown agent mode"))?;
        if !crate::session::mode_role_eligible(self.is_main, selected.role) {
            return Err(Error::config(
                "agent mode is not eligible for this session role",
            ));
        }
        Ok(())
    }
    pub(crate) async fn select_mode(self: &Arc<Self>, mode: String) -> Result<(), Error> {
        self.select_mode_now(mode, None)?;
        self.dispatch_pending_mode_changed(&CancellationToken::new())
            .await
    }
    pub(crate) async fn dispatch_pending_mode_changed(
        &self,
        cancel: &CancellationToken,
    ) -> Result<(), Error> {
        let transition = lock_unpoisoned(&self.mode_config.pending_mode_event).take();
        if let Some((from_mode, to_mode)) = transition
            && self.started.load(Ordering::SeqCst)
        {
            self.notify_lifecycle_event(
                crate::inner::lifecycle::LifecycleEvent::OnModeChanged(
                    crate::inner::lifecycle::ModeChangedEvent { from_mode, to_mode },
                ),
                cancel,
            )
            .await;
        }
        Ok(())
    }
    fn select_mode_now(&self, mode: String, expected: Option<&PendingMode>) -> Result<(), Error> {
        self.validate_mode(&mode)?;
        self.ensure_open()?;
        let mut configured = lock_unpoisoned(&self.mode_config.configured_mode);
        #[cfg(feature = "wasm")]
        if self.mode_config.refreshing_agent.load(Ordering::Acquire) {
            return Err(Error::StateObservationConflict);
        }
        if let Some(expected) = expected
            && (expected.generation != configured.0 || expected.epoch != self.state().epoch_id)
        {
            return Err(Error::tool(
                "pending mode transition rejected because its epoch or mode generation changed",
            ));
        }
        let generation = configured
            .0
            .checked_add(1)
            .ok_or_else(|| Error::config("mode admission generation overflow"))?;
        if let Some(expected) = expected {
            let agent = self
                .state
                .agent_metadata()
                .ok_or_else(|| Error::config("Session has no Agent modes"))?;
            let selected = agent
                .modes
                .iter()
                .find(|entry| entry.name == mode)
                .ok_or_else(|| Error::config("unknown Agent mode"))?;
            self.permission_controller()
                .configure_mode_at(
                    expected.revision,
                    &agent.name,
                    &selected.name,
                    &selected.permissions,
                )
                .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        } else {
            self.install_policy_mode(Some(&mode))?;
        }

        let mut from_mode = None;
        self.state
            .update(|state| from_mode = state.selected_mode.replace(mode.clone()));
        if let Err(error) = self.state.refresh_preview(Boundary::SessionRestored) {
            self.faulted.store(true, Ordering::Release);
            return Err(error);
        }
        *configured = (generation, Some(mode.clone()));
        if from_mode.as_deref() != Some(mode.as_str()) {
            *lock_unpoisoned(&self.mode_config.pending_mode_event) = Some((from_mode, mode));
        }
        Ok(())
    }
    fn install_policy_mode(&self, mode: Option<&str>) -> Result<(), Error> {
        let Some(agent) = self.state.agent_metadata() else {
            if mode.is_some() {
                return Err(Error::config("session has no agent modes"));
            }
            return Ok(());
        };
        let selected = match mode {
            Some(name) => agent.modes.iter().find(|m| m.name == name),
            None => agent.modes.first(),
        };
        let Some(selected) = selected else {
            if mode.is_none() {
                return Ok(());
            }
            return Err(Error::config("unknown agent mode"));
        };
        self.runtime
            .permission_controller()
            .configure_mode(&agent.name, &selected.name, &selected.permissions)
            .map_err(|error| Error::config_with_private(error.public_reason(), error.to_string()))
    }
    pub(crate) fn permission_controller(&self) -> Arc<crate::policy::PermissionController> {
        self.runtime.permission_controller()
    }
    fn bind_frozen_tools(&self, definitions: &[microcrab_protocol::ToolDefinition]) {
        self.state.set_model_permission_names(definitions);
        self.state
            .set_short_model_refs(crate::runtime::tool::short_model_refs(definitions));
        self.state.install_delegate_availability(
            self.runtime.delegate_available()
                && definitions
                    .iter()
                    .any(|definition| definition.name == "delegate"),
        );
        self.state
            .install_switch_mode_availability(switch_mode_available(self.kind, definitions));
    }
    pub(crate) fn state(&self) -> SessionState {
        self.state.snapshot()
    }
    pub(crate) fn state_handle(&self) -> State {
        self.state.clone()
    }
    pub(crate) fn sync_context_usage(&self, context: &Context) -> Result<(), Error> {
        let configured = self
            .auto_compaction
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let projection = match configured {
            Some((policy, estimator)) if policy.enabled => {
                let max_output_tokens = self.state().limits.max_output_tokens;
                context.usage_projection(estimator.as_ref(), max_output_tokens)?
            }
            _ => None,
        };
        self.state.set_context_usage(projection);
        Ok(())
    }
    pub(crate) fn auto_compaction_retry_available(&self) -> bool {
        self.auto_compaction
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|(policy, _)| policy.enabled)
            && !self.retry_ready()
            && self
                .context
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .auto_compaction_retry_available()
    }

    pub(crate) fn compaction(&self) -> Option<crate::context::CompactionMarker> {
        self.context
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .compaction()
            .cloned()
    }

    pub(crate) fn context_snapshot(&self) -> Result<crate::context::ContextSnapshot, Error> {
        self.context
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot()
    }
    pub(crate) fn context_measurement_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.context_measurement_changes.subscribe()
    }
    pub(crate) fn with_context_measurement<R>(
        &self,
        project: impl FnOnce(&crate::context::ContextMeasurement) -> R,
    ) -> Result<R, Error> {
        let live = self
            .live_context_measurement
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let context = self
            .context
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(measurement) = live.as_ref() {
            return Ok(project(measurement));
        }
        Ok(project(&context.measure()?))
    }
    pub(crate) fn context_measurement(&self) -> Result<crate::context::ContextMeasurement, Error> {
        if let Some(measurement) = self
            .live_context_measurement
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            return Ok(measurement);
        }
        self.context
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .measure()
    }
    pub(crate) fn messages(&self) -> Vec<crate::context::ContentItem> {
        self.context
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .items()
            .to_vec()
    }

    fn ensure_open(&self) -> Result<(), Error> {
        if self.closed.load(Ordering::SeqCst) || self.closing.load(Ordering::SeqCst) {
            return Err(Error::Closed);
        }
        if self.faulted.load(Ordering::SeqCst) {
            return Err(Error::config("session faulted; create a new session"));
        }
        Ok(())
    }

    fn finish_turn(&self) {
        *lock_unpoisoned(&self.pending_self_compact) = None;
        self.compact_boundary_aborted
            .store(false, Ordering::Release);
        if !self.has_continuation() {
            self.self_compacted_this_turn
                .store(false, Ordering::Release);
            self.state.update(|state| {
                state.turn_id = None;
                state.round_id = None;
                state.dialogue_turn_live = false;
            });
        }
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl Drop for SessionInner {
    fn drop(&mut self) {
        if self.is_main {
            self.processes.abort();
        } else {
            self.processes
                .seal_session(self.state.processes().session_id());
        }
        self.navigation.task_persistence_cancel.cancel();
        if let Some(rename) = self
            .rename
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            rename.abort();
        }
        self.state.executions().abort();
        self.state.close_wasm();
        self.endpoint.shutdown();
    }
}

/// Epoch resources must be released even when lifecycle delivery is interrupted.
struct EndWasmEpoch(State);
impl Drop for EndWasmEpoch {
    fn drop(&mut self) {
        self.0.end_wasm_epoch();
    }
}

/// A delivered boundary may outlive a dropped future. Fault until a complete
/// transition has committed both State and Context.
struct FaultOnDrop<'a> {
    faulted: &'a AtomicBool,
    armed: bool,
}
impl Drop for FaultOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.faulted.store(true, Ordering::SeqCst);
        }
    }
}

struct TurnGuard {
    inner: Arc<SessionInner>,
    clear: bool,
}
impl Drop for TurnGuard {
    fn drop(&mut self) {
        if self.clear {
            self.inner.finish_turn();
        } else {
            *self.inner.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
}

struct CreationCommit<'a> {
    original: &'a crate::State,
    candidate: &'a crate::State,
    mode: Option<&'a PendingMode>,
}

struct PendingMode {
    target: String,
    epoch: u64,
    revision: u64,
    generation: u64,
}

#[cfg(feature = "wasm")]
struct CreationModeGuard<'a>(&'a Mutex<Option<PendingMode>>);

#[cfg(feature = "wasm")]
impl Drop for CreationModeGuard<'_> {
    fn drop(&mut self) {
        lock_unpoisoned(self.0).take();
    }
}

impl SessionInner {
    fn validate_creation_mode(&self, pending: &PendingMode) -> Result<(), Error> {
        self.validate_mode(&pending.target)?;
        let configured = lock_unpoisoned(&self.mode_config.configured_mode);
        let policy = self
            .permission_controller()
            .snapshot()
            .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        if pending.generation != configured.0
            || pending.epoch != self.state().epoch_id
            || pending.revision != policy.revision
        {
            return Err(Error::StateObservationConflict);
        }
        Ok(())
    }
}

impl SessionInner {
    pub(crate) fn latest_user_text_for_rename(&self) -> Option<String> {
        let context = self.context.lock().unwrap_or_else(|e| e.into_inner());
        let (_, items) = context.admitted_items();
        let extract = |parts: &[microcrab_protocol::InputPart]| {
            let joined = parts
                .iter()
                .filter_map(|part| match part {
                    microcrab_protocol::InputPart::Text { text } if !text.trim().is_empty() => {
                        Some(text.trim())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            (!joined.is_empty()).then_some(joined)
        };
        crate::context::latest_direct_user(items)
            .and_then(|item| match item {
                crate::context::ContentItem::User { parts, .. } => extract(parts),
                _ => None,
            })
            .or_else(|| {
                items.iter().rev().find_map(|item| match item {
                    crate::context::ContentItem::User { parts, .. } => extract(parts),
                    _ => None,
                })
            })
    }
}

#[async_trait::async_trait]
impl crate::runtime::tool::switch_mode::SessionControl for SessionInner {
    fn request_mode(
        &self,
        mode: &str,
        invocation: &crate::runtime::tool::ToolContext,
    ) -> Result<Value, Error> {
        self.validate_mode(mode)?;
        if self.kind == crate::SessionKind::OneShot {
            return Err(Error::denied("one-shot Sessions cannot switch modes"));
        }
        let configured = lock_unpoisoned(&self.mode_config.configured_mode);
        let snapshot = self.state();
        if invocation.session_id != self.state.processes().session_id()
            || invocation.mode != snapshot.selected_mode
        {
            return Err(Error::tool("mode request has a stale Session/mode witness"));
        }
        let revision = self
            .permission_controller()
            .snapshot()
            .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?
            .revision;
        let mut pending = lock_unpoisoned(&self.mode_config.pending_mode);
        if pending.is_some() {
            return Err(Error::tool(
                "a mode transition is already pending for this batch",
            ));
        }
        *pending = Some(PendingMode {
            target: mode.into(),
            epoch: snapshot.epoch_id,
            revision,
            generation: configured.0,
        });
        Ok(
            serde_json::json!({"requested":mode,"pending":true,"applied":false,"apply_point":"after_tool_batch"}),
        )
    }
    fn apply_pending_mode(&self) -> Result<(), Error> {
        let Some(pending) = lock_unpoisoned(&self.mode_config.pending_mode).take() else {
            return Ok(());
        };
        self.select_mode_now(pending.target.clone(), Some(&pending))
    }
    fn discard_pending_mode(&self) {
        lock_unpoisoned(&self.mode_config.pending_mode).take();
    }
    async fn dispatch_pending_mode_changed(&self, cancel: &CancellationToken) -> Result<(), Error> {
        SessionInner::dispatch_pending_mode_changed(self, cancel).await
    }
    fn request_self_compact(
        &self,
        instructions: Option<String>,
        hint_json: Option<String>,
        invocation: &crate::runtime::tool::ToolContext,
    ) -> Result<Value, Error> {
        self.ensure_open()?;
        if matches!(self.kind, crate::SessionKind::OneShot) {
            return Err(Error::denied(
                "one-shot Sessions cannot request self-compaction",
            ));
        }
        if !invocation.subject.is_tool() {
            return Err(Error::denied(
                "self-compaction requires an active tool invocation",
            ));
        }
        if invocation.session_id != self.state.processes().session_id() {
            return Err(Error::tool(
                "self-compact request has a stale Session witness",
            ));
        }
        if let Some(ref text) = instructions
            && (text.contains('\0') || text.len() > 8192)
        {
            return Err(Error::config(
                "self-compact instructions must not contain NUL bytes and must fit within 8192 bytes",
            ));
        }
        if let Some(ref hint) = hint_json
            && (hint.contains('\0') || hint.len() > 16384)
        {
            return Err(Error::config(
                "self-compact hint must not contain NUL bytes and must fit within 16384 bytes",
            ));
        }
        {
            let ctx = self.context.lock().unwrap_or_else(|e| e.into_inner());
            if ctx.pending_epoch() || ctx.items().is_empty() {
                return Err(Error::config(
                    "self-compaction requires settled non-empty Context history without a pending epoch",
                ));
            }
        }
        if self.self_compacted_this_turn.load(Ordering::Acquire) {
            return Err(crate::budget::reject(
                crate::LimitKind::Rounds,
                "self-compaction already completed in this Turn",
            ));
        }
        let mut slot = lock_unpoisoned(&self.pending_self_compact);
        if slot.is_some() {
            return Err(crate::budget::reject(
                crate::LimitKind::Rounds,
                "self-compaction already requested in this Round",
            ));
        }
        *slot = Some(PendingSelfCompact {
            instructions,
            hint_json,
        });
        Ok(serde_json::json!({
            "scheduled": true,
        }))
    }
    fn request_session_rename(
        &self,
        invocation: &crate::runtime::tool::ToolContext,
    ) -> Result<Value, Error> {
        self.ensure_open()?;
        if matches!(self.kind, crate::SessionKind::OneShot) {
            return Err(Error::denied("one-shot Sessions cannot request rename"));
        }
        if !invocation.subject.is_tool() {
            return Err(Error::denied(
                "session::rename requires an active tool invocation",
            ));
        }
        if invocation.session_id != self.state.processes().session_id() {
            return Err(Error::denied("session::rename belongs to another Session"));
        }
        if self.rename_requested_this_turn.swap(true, Ordering::AcqRel) {
            return Err(crate::budget::reject(
                crate::LimitKind::Rounds,
                "session::rename already requested in this Turn",
            ));
        }
        self.pending_rename_requested.store(true, Ordering::Release);
        Ok(serde_json::json!({
            "requested": true,
        }))
    }
    async fn control_decision(
        &self,
        request: &microcrab_decision_transport::DecisionRequest,
        cancel: &CancellationToken,
    ) -> Result<microcrab_decision_transport::DecisionResponse, Error> {
        self.control_decision(request, cancel.clone()).await
    }
    async fn control_generate(
        &self,
        request: crate::runtime::control_model::ControlGenerateRequest,
        cancel: &CancellationToken,
    ) -> Result<crate::runtime::control_model::ControlGenerateResponse, Error> {
        self.control_generate(request, cancel.clone()).await
    }
}

impl SessionInner {
    pub(crate) fn model_roles(&self) -> crate::ModelRoles {
        self.roles.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn replace_model_roles(&self, roles: crate::ModelRoles) -> Result<(), Error> {
        self.ensure_open()?;
        *self.roles.write().unwrap_or_else(|e| e.into_inner()) = roles;
        Ok(())
    }

    fn main_at(&self, epoch: u64) -> Arc<dyn Client> {
        self.route
            .as_ref()
            .map(|route| route.client(epoch))
            .unwrap_or_else(|| self.client.clone())
    }

    fn main_identity_at(&self, epoch: u64) -> Option<crate::ModelIdentity> {
        self.route
            .as_ref()
            .and_then(|route| route.model_identity(epoch))
            .or_else(|| self.main_identity.clone())
    }

    fn main_max_output_tokens_at(&self, epoch: u64) -> Option<u32> {
        self.route
            .as_ref()
            .and_then(|route| route.max_output_tokens(epoch))
            .or(self.main_max_output_tokens)
    }

    pub(crate) fn prepare_control_decision(
        &self,
    ) -> Result<crate::runtime::control_model::PreparedControlDecision, Error> {
        self.ensure_open()?;
        let session_id = self.state.processes().session_id().to_owned();
        let roles = self.model_roles();
        let epoch = self
            .context
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .epoch();
        if let Some(crate::DecisionModel::Native(model)) = roles.functional_decision {
            return Ok(
                crate::runtime::control_model::PreparedControlDecision::Native {
                    client: model.client(),
                    model_hint: model.identity().map(|id| id.model.clone()),
                    session_id,
                    epoch,
                },
            );
        }
        let max_bytes = {
            let context = self.context.lock().unwrap_or_else(|e| e.into_inner());
            context.measure()?.limit_bytes
        };
        let state = self.state.preview();
        let limits = state.snapshot().limits;
        let variables_visible = state.model_variables()?;
        let variables_all = state.view_all()?;
        let (client, model_hint, model_max_output_tokens) = match roles.functional_decision {
            Some(crate::DecisionModel::Generate(model)) => (
                model.client(),
                model.identity().map(|id| id.model.clone()),
                model.max_output_tokens(),
            ),
            Some(crate::DecisionModel::Native(_)) => unreachable!("handled above"),
            None => match roles.functional_generate {
                Some(model) => (
                    model.client(),
                    model.identity().map(|id| id.model.clone()),
                    model.max_output_tokens(),
                ),
                None => (
                    self.main_at(epoch),
                    self.main_identity_at(epoch).map(|id| id.model),
                    self.main_max_output_tokens_at(epoch),
                ),
            },
        };
        Ok(
            crate::runtime::control_model::PreparedControlDecision::Generated {
                client,
                model_hint,
                model_max_output_tokens,
                variables_visible,
                variables_all,
                session_id,
                epoch,
                max_bytes,
                default_max_output_tokens: limits.max_output_tokens,
            },
        )
    }

    pub(crate) async fn execute_prepared_decision(
        &self,
        prepared: crate::runtime::control_model::PreparedControlDecision,
        request: &microcrab_decision_transport::DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<microcrab_decision_transport::DecisionResponse, Error> {
        match prepared {
            crate::runtime::control_model::PreparedControlDecision::Native {
                client,
                model_hint,
                session_id,
                epoch,
            } => {
                crate::runtime::control_model::execute_decision(
                    client.as_ref(),
                    model_hint.as_deref(),
                    self.auditor.inner.as_ref(),
                    &session_id,
                    epoch,
                    request,
                    cancellation,
                )
                .await
            }
            crate::runtime::control_model::PreparedControlDecision::Generated {
                client,
                model_hint,
                model_max_output_tokens,
                variables_visible,
                variables_all,
                session_id,
                epoch,
                max_bytes,
                default_max_output_tokens,
            } => {
                let variables = crate::runtime::control_model::ControlVariables {
                    visible: variables_visible,
                    all: variables_all,
                };
                crate::runtime::control_model::execute_generated_decision(
                    client.as_ref(),
                    model_hint.as_deref(),
                    model_max_output_tokens,
                    self.auditor.inner.as_ref(),
                    &variables,
                    &session_id,
                    epoch,
                    max_bytes,
                    default_max_output_tokens,
                    request,
                    cancellation,
                )
                .await
            }
        }
    }

    pub(crate) async fn control_decision(
        &self,
        request: &microcrab_decision_transport::DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<microcrab_decision_transport::DecisionResponse, Error> {
        let prepared = self.prepare_control_decision()?;
        self.execute_prepared_decision(prepared, request, cancellation)
            .await
    }

    pub(crate) fn prepare_control_generate(
        &self,
        request: crate::runtime::control_model::ControlGenerateRequest,
    ) -> Result<crate::runtime::control_model::PreparedControlGenerate, Error> {
        self.ensure_open()?;
        let (epoch, max_bytes) = {
            let context = self.context.lock().unwrap_or_else(|e| e.into_inner());
            (context.epoch(), context.measure()?.limit_bytes)
        };
        let state = self.state.preview();
        let limits = state.snapshot().limits;
        let variables_visible = state.model_variables()?;
        let variables_all = state.view_all()?;
        let roles = self.model_roles();
        let (client, model_max_output_tokens) = match roles.functional_generate {
            Some(model) => (model.client(), model.max_output_tokens()),
            None => (self.main_at(epoch), self.main_max_output_tokens_at(epoch)),
        };
        let session_id = self.state.processes().session_id().to_owned();
        Ok(crate::runtime::control_model::PreparedControlGenerate {
            client,
            model_max_output_tokens,
            variables_visible,
            variables_all,
            session_id,
            epoch,
            max_bytes,
            default_max_output_tokens: limits.max_output_tokens,
            request,
        })
    }

    pub(crate) async fn execute_prepared_generate(
        &self,
        prepared: crate::runtime::control_model::PreparedControlGenerate,
        cancellation: CancellationToken,
    ) -> Result<crate::runtime::control_model::ControlGenerateResponse, Error> {
        let variables = crate::runtime::control_model::ControlVariables {
            visible: prepared.variables_visible,
            all: prepared.variables_all,
        };
        crate::runtime::control_model::execute_generate(
            prepared.client.as_ref(),
            prepared.model_max_output_tokens,
            self.auditor.inner.as_ref(),
            &variables,
            &prepared.session_id,
            prepared.epoch,
            prepared.max_bytes,
            prepared.default_max_output_tokens,
            prepared.request,
            cancellation,
        )
        .await
    }

    pub(crate) async fn control_generate(
        &self,
        request: crate::runtime::control_model::ControlGenerateRequest,
        cancellation: CancellationToken,
    ) -> Result<crate::runtime::control_model::ControlGenerateResponse, Error> {
        let prepared = self.prepare_control_generate(request)?;
        self.execute_prepared_generate(prepared, cancellation).await
    }
}

#[cfg(test)]
mod self_compact_tests {
    use crate::runtime::execution::process::ProcessRegistry;
    use crate::runtime::tool::AllowTools;
    use crate::runtime::{Runtime, tool::ToolContext};
    use crate::{Auditor, Client, Session, SessionKind};
    use microcrab_auditor::VariableView;
    use microcrab_protocol::{Response, Usage};
    use std::sync::Arc;
    use tokio_util::sync::CancellationToken;

    struct DummyClient;

    #[async_trait::async_trait]
    impl Client for DummyClient {
        async fn complete(
            &self,
            _: &crate::context::Content,
            _: &dyn Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            Ok(Response {
                provider_metadata: None,
                content: "ok".into(),
                tool_calls: vec![],
                usage: Usage::default(),
            })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oneshot_session_control_denies_self_compact() {
        let runtime =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let session = Session::builder_arc(Arc::new(DummyClient), runtime)
            .kind(SessionKind::OneShot)
            .build()
            .unwrap();
        let control = session
            .inner
            .state
            .builtin_control()
            .expect("session control attached");
        let tc = ToolContext::new(
            session.inner.state.clone(),
            ProcessRegistry::detached(Default::default()),
            CancellationToken::new(),
            "c1".into(),
            "self_compact".into(),
            session.inner.state.processes().session_id().to_owned(),
            String::new(),
            None,
        );
        let err = control.request_self_compact(None, None, &tc).unwrap_err();
        assert!(
            matches!(err, crate::Error::Denied(_))
                && err
                    .to_string()
                    .contains("one-shot Sessions cannot request self-compaction"),
            "unexpected error for OneShot request_self_compact: {err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recover_resets_self_compact_turn_and_boundary_flags() {
        let runtime =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let session = Session::builder_arc(Arc::new(DummyClient), runtime)
            .build()
            .unwrap();
        session.submit("hello").await.unwrap();
        let checkpoint = session.checkpoint().await.unwrap();

        *super::lock_unpoisoned(&session.inner.pending_self_compact) =
            Some(super::PendingSelfCompact {
                instructions: Some("stale".into()),
                hint_json: None,
            });
        session
            .inner
            .self_compacted_this_turn
            .store(true, std::sync::atomic::Ordering::Release);
        session
            .inner
            .compact_boundary_aborted
            .store(true, std::sync::atomic::Ordering::Release);

        session.recover(checkpoint).await.unwrap();
        assert!(super::lock_unpoisoned(&session.inner.pending_self_compact).is_none());
        assert!(
            !session
                .inner
                .self_compacted_this_turn
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(
            !session
                .inner
                .compact_boundary_aborted
                .load(std::sync::atomic::Ordering::Acquire)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn session_rename_control_stages_once_per_turn_and_denies_oneshot() {
        let runtime =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let session = Session::builder_arc(Arc::new(DummyClient), runtime)
            .build()
            .unwrap();
        session.submit("rename target prompt").await.unwrap();
        let epoch_before = session.state().epoch_id;
        let control = session
            .inner
            .state
            .builtin_control()
            .expect("session control attached");
        let tc = ToolContext::new(
            session.inner.state.clone(),
            ProcessRegistry::detached(Default::default()),
            CancellationToken::new(),
            "c1".into(),
            "rename_tool".into(),
            session.inner.state.processes().session_id().to_owned(),
            String::new(),
            None,
        );
        let receipt = control.request_session_rename(&tc).unwrap();
        assert_eq!(receipt, serde_json::json!({"requested": true}));
        assert_eq!(session.state().epoch_id, epoch_before);
        // Second call in same turn fails
        assert!(control.request_session_rename(&tc).is_err());
        assert!(session.take_pending_rename());
        assert!(!session.take_pending_rename());
        assert_eq!(
            session.latest_user_text_for_rename().as_deref(),
            Some("rename target prompt")
        );

        let oneshot_rt =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let oneshot = Session::builder_arc(Arc::new(DummyClient), oneshot_rt)
            .kind(SessionKind::OneShot)
            .build()
            .unwrap();
        let oneshot_ctrl = oneshot.inner.state.builtin_control().unwrap();
        let oneshot_tc = ToolContext::new(
            oneshot.inner.state.clone(),
            ProcessRegistry::detached(Default::default()),
            CancellationToken::new(),
            "c2".into(),
            "rename_tool".into(),
            oneshot.inner.state.processes().session_id().to_owned(),
            String::new(),
            None,
        );
        assert!(matches!(
            oneshot_ctrl.request_session_rename(&oneshot_tc),
            Err(crate::Error::Denied(_))
        ));
    }
}
