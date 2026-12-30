//! Shared snapshots, queued custom writes, and atomic Session hook commits.
mod agent_vars;
mod local_time;
mod projection;
mod references;
mod secrets;
use projection::authorized_delegatable_agents;
#[cfg(test)]
use projection::current_view;
pub(crate) use projection::projection_error;
use references::{capture_reference_projections, reject_owned_keys};
pub use secrets::PreparedSecretWrite;
#[cfg(test)]
mod tests;
use super::endpoint::VariableEndpoint;
#[cfg(test)]
use super::reference::References;
use super::{Limits, SessionState, Variables};
use crate::admission::variables::is_reserved_key;
pub(crate) use crate::admission::variables::{validate_change, validate_custom_key};
use crate::boundary::Boundary;
use crate::utils::lock::lock_unpoisoned;
use crate::{Error, VariablesChange};
use microcrab_protocol::VariableRole;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariableWitness {
    pub runtime_instance_id: String,
    pub variables_revision: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VariableDescriptor {
    pub kind: String,
    pub editable: bool,
    pub owner_editable: bool,
    pub deletable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VariableInspection {
    pub values: Value,
    pub metadata: Value,
    pub descriptors: BTreeMap<String, VariableDescriptor>,
    pub witness: VariableWitness,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableCommit {
    pub before: VariableWitness,
    pub after: VariableWitness,
    pub changed: bool,
}

#[derive(Clone)]
pub struct State {
    pub(super) inner: Arc<Mutex<LiveState>>,
    pub(super) writer: Writer,
    pub(super) actor: VariableRole,
    // Independent of LiveState so registry callbacks never reenter its lock.
    pub(super) notice_inbox: Arc<Mutex<Weak<crate::admission::inbox::Inbox>>>,
    messaging: Arc<Mutex<Option<Weak<dyn crate::runtime::messaging::AgentPeer>>>>,
    control: Arc<Mutex<Option<Weak<dyn crate::runtime::tool::switch_mode::SessionControl>>>>,
    delegate: Arc<Mutex<Option<Weak<dyn crate::runtime::tool::delegate::DelegateExecutor>>>>,
}
#[derive(Clone)]
pub(super) enum Writer {
    Detached,
    Session(Weak<VariableEndpoint>),
}
#[derive(Clone, Default)]
pub(super) struct ReferenceState {
    pub(super) installed: bool,
    pub(super) revision: u64,
    pub(super) loaded: bool,
    pub(super) dynamic_mounts_applied: bool,
    pub(super) default_writable: Option<String>,
    pub(super) focused_snapshots: Vec<super::reference::focus::FocusSnapshot>,
    pub(super) shared_entries: Vec<(String, super::reference::DynReference)>,
    /// Last projection returned by each reference kind. Not a custom variable.
    pub(super) projection: Vec<(String, super::reference::ReferenceProjection)>,
}
#[derive(Clone)]
pub(super) struct AgentCapabilities {
    pub(super) catalog: Vec<microcrab_agent_types::AgentInfo>,
    pub(super) agent: Option<microcrab_agent_types::AgentInfo>,
    pub(super) is_main: bool,
    pub(super) delegate_available: bool,
    pub(super) switch_mode_available: bool,
}
impl Default for AgentCapabilities {
    fn default() -> Self {
        Self {
            catalog: Vec::new(),
            agent: None,
            is_main: true,
            delegate_available: false,
            switch_mode_available: false,
        }
    }
}
#[derive(Clone)]
pub(super) struct LiveState {
    pub(super) snapshot: SessionState,
    pub(super) host: Option<Arc<dyn microcrab_host_api::Host>>,
    #[cfg(feature = "wasm")]
    mutation_owner: Option<Arc<crate::runtime::wasm::MutationOwner>>,
    pub(super) short_model_refs: bool,
    /// Live-owner commit counter, separate from frozen Recover serialization.
    pub(super) variables_revision: u64,
    pub(super) runtime_instance_id: String,
    processes: Arc<dyn crate::runtime::execution::process::ProcessControl>,
    pub(super) executions: Arc<crate::runtime::execution::ExecutionRegistry>,
    pub(super) permission: Option<crate::policy::PermissionObservation>,
    pub(super) permission_model_names: Option<Arc<std::collections::BTreeSet<String>>>,
    pub(super) context_usage: Option<crate::context::ContextUsageProjection>,
    pub(super) builtins: Map<String, Value>,
    pub(super) references: ReferenceState,
    pub(super) capabilities: AgentCapabilities,
    pub(super) active_correspondents:
        std::collections::BTreeSet<crate::state::communication::AgentId>,
    pub(super) vault_context: super::vault::VaultUnlockContext,
    cache_points: Arc<crate::runtime::cache::Collector>,
    /// Live epoch resources: shared by handles of this Session, never serialized.
    #[cfg(feature = "wasm")]
    wasm: Arc<crate::runtime::wasm::EpochInstances>,
}
impl LiveState {
    pub(super) fn witness(&self) -> VariableWitness {
        VariableWitness {
            runtime_instance_id: self.runtime_instance_id.clone(),
            variables_revision: self.variables_revision.to_string(),
        }
    }
    pub(super) fn with_all_variables(mut self) -> Self {
        // This detached capture is only an explicit owner projection.
        self.snapshot.variables.expose_for_inspection();
        self.builtins
            .insert("agent_init".into(), json!(self.snapshot.agent_init));
        self.builtins.insert(
            "agent_initialization_pending".into(),
            json!(self.snapshot.agent_initialization_pending),
        );
        self
    }
}
impl State {
    pub(crate) fn for_agent(&self) -> Self {
        let mut state = self.clone();
        state.actor = VariableRole::Agent;
        state
    }
    pub(crate) fn same_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
    pub fn new(limits: Limits) -> Self {
        Self::from_snapshot(SessionState::new(limits))
    }
    pub(crate) fn from_snapshot(snapshot: SessionState) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LiveState {
                processes: crate::runtime::execution::process::ProcessRegistry::detached(
                    snapshot.limits.clone(),
                ),
                executions: crate::runtime::execution::ExecutionRegistry::new(
                    snapshot.limits.clone(),
                ),
                permission: None,
                permission_model_names: None,
                context_usage: None,
                snapshot,
                host: None,
                #[cfg(feature = "wasm")]
                mutation_owner: None,
                short_model_refs: false,
                variables_revision: 0,
                runtime_instance_id: uuid::Uuid::new_v4().to_string(),
                builtins: Map::new(),
                references: ReferenceState::default(),
                capabilities: AgentCapabilities::default(),
                active_correspondents: Default::default(),
                vault_context: super::vault::VaultUnlockContext::default_for_session("detached"),
                cache_points: Arc::new(crate::runtime::cache::Collector::default()),
                #[cfg(feature = "wasm")]
                wasm: Arc::new(crate::runtime::wasm::EpochInstances::default()),
            })),
            writer: Writer::Detached,
            actor: VariableRole::Client,
            messaging: Default::default(),
            control: Default::default(),
            delegate: Default::default(),
            notice_inbox: Arc::new(Mutex::new(Weak::new())),
        }
    }
    /// Admission may reject this state. Reuse the last committed projection;
    /// invoking a kind here would call user code before load or consume updates.
    pub(crate) fn preview(&self) -> Self {
        let live = self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Self {
            inner: Arc::new(Mutex::new(live)),
            writer: Writer::Detached,
            actor: self.actor,
            messaging: Default::default(),
            control: Default::default(),
            delegate: Default::default(),
            notice_inbox: Arc::new(Mutex::new(Weak::new())),
        }
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn install_mutation_owner(&self, owner: Arc<crate::runtime::wasm::MutationOwner>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mutation_owner = Some(owner);
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn mutation_owner(&self) -> Option<Arc<crate::runtime::wasm::MutationOwner>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mutation_owner
            .clone()
    }

    pub(crate) fn set_short_model_refs(&self, enabled: bool) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .short_model_refs = enabled;
    }

    pub(crate) fn set_context_usage(&self, usage: Option<crate::context::ContextUsageProjection>) {
        lock_unpoisoned(&self.inner).context_usage = usage;
    }

    pub(crate) fn short_model_refs(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .short_model_refs
    }

    pub(crate) fn install_host(&self, host: Option<Arc<dyn microcrab_host_api::Host>>) {
        lock_unpoisoned(&self.inner).host = host;
    }

    pub(crate) fn install_inbox(&self, inbox: Weak<crate::admission::inbox::Inbox>) {
        *lock_unpoisoned(&self.notice_inbox) = inbox;
    }

    /// Framework-only port. No execution producer is classified here: registry
    /// visibility is not evidence that the invocation result was delivered.
    /// This port only locks the independent weak-inbox binding and the inbox;
    /// registry callbacks may use it without reentering LiveState or a registry.
    pub(crate) fn post_notice(
        &self,
        notice: crate::admission::inbox::StateNotice,
    ) -> Result<(), Error> {
        let inbox = self
            .notice_inbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()
            .ok_or(Error::Closed)?;
        {
            let mut pending = inbox.state.lock().unwrap_or_else(|e| e.into_inner());
            pending.deliver_notice(notice, &inbox.notices_changed)?;
        }
        inbox.changed.notify_one();
        Ok(())
    }

    pub(crate) fn cache_points(&self) -> Arc<crate::runtime::cache::Collector> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .cache_points
            .clone()
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn wasm_instances(&self) -> Arc<crate::runtime::wasm::EpochInstances> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wasm
            .clone()
    }

    pub(crate) fn end_wasm_epoch(&self) {
        #[cfg(feature = "wasm")]
        self.wasm_instances().end();
    }

    pub(crate) fn close_wasm(&self) {
        #[cfg(feature = "wasm")]
        self.wasm_instances().close();
    }

    /// Keep the live execution and control ports, but isolate preparation writes.
    pub(crate) fn lifecycle_candidate(
        &self,
        closed: Arc<AtomicBool>,
        faulted: Arc<AtomicBool>,
    ) -> (State, State, Arc<VariableEndpoint>) {
        let original = self.preview();
        let mut candidate = self.clone();
        candidate.inner = original.preview().inner;
        let (candidate, endpoint) = candidate.bind_writer(closed, faulted);
        (original, candidate, endpoint)
    }

    #[cfg(feature = "wasm")]
    pub(crate) fn agent_initialization_pending(&self) -> bool {
        lock_unpoisoned(&self.inner)
            .snapshot
            .agent_initialization_pending
    }

    pub(crate) fn validate_preparation(&self, original: &State) -> Result<(), Error> {
        let before = lock_unpoisoned(&original.inner);
        let live = lock_unpoisoned(&self.inner);
        Self::validate_preparation_witness(&before, &live)
    }

    fn validate_preparation_witness(before: &LiveState, live: &LiveState) -> Result<(), Error> {
        if before.runtime_instance_id != live.runtime_instance_id
            || before.variables_revision != live.variables_revision
            || before.references.revision != live.references.revision
            || before.references.projection != live.references.projection
            || before.snapshot.selected_mode != live.snapshot.selected_mode
            || before.snapshot.epoch_id != live.snapshot.epoch_id
        {
            return Err(Error::StateObservationConflict);
        }
        Ok(())
    }

    /// The caller holds the live variable fence through the Ready acknowledgement.
    pub(crate) fn publish_creation(&self, candidate: &State, publish_mode: bool) {
        let staged = lock_unpoisoned(&candidate.inner);
        let mut live = lock_unpoisoned(&self.inner);
        if publish_mode {
            live.snapshot.selected_mode = staged.snapshot.selected_mode.clone();
            live.builtins = staged.builtins.clone();
        }
        live.snapshot.agent_init = staged.snapshot.agent_init.clone();
        live.snapshot.agent_initialization_pending = false;
        live.snapshot.agent_fork_pending = false;
        Self::publish_lifecycle_writes(&mut live, &staged);
    }

    pub(crate) fn commit_epoch_hook(
        &self,
        original: &State,
        candidate: &State,
    ) -> Result<(), Error> {
        let before = lock_unpoisoned(&original.inner);
        let staged = lock_unpoisoned(&candidate.inner);
        let mut live = lock_unpoisoned(&self.inner);
        Self::validate_preparation_witness(&before, &live)?;
        Self::publish_lifecycle_writes(&mut live, &staged);
        Ok(())
    }

    fn publish_lifecycle_writes(live: &mut LiveState, staged: &LiveState) {
        live.snapshot.variables = staged.snapshot.variables.clone();
        live.snapshot.vault_store = staged.snapshot.vault_store.clone();
        live.variables_revision = staged.variables_revision;
        live.snapshot.dynamic_reference_mounts = staged.snapshot.dynamic_reference_mounts.clone();
        live.snapshot.references = staged.snapshot.references.clone();
        live.references = staged.references.clone();
    }

    /// Share this store with a nongeneric writer without retaining the Session owner.
    pub(crate) fn bind_writer(
        &self,
        closed: Arc<AtomicBool>,
        faulted: Arc<AtomicBool>,
    ) -> (Self, Arc<VariableEndpoint>) {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot
            .variables
            .activate();
        let detached = Self {
            inner: self.inner.clone(),
            writer: Writer::Detached,
            actor: self.actor,
            messaging: self.messaging.clone(),
            control: self.control.clone(),
            delegate: self.delegate.clone(),
            notice_inbox: self.notice_inbox.clone(),
        };
        let endpoint = VariableEndpoint::new(detached, closed, faulted);
        let attached = Self {
            inner: self.inner.clone(),
            writer: Writer::Session(Arc::downgrade(&endpoint)),
            actor: self.actor,
            messaging: self.messaging.clone(),
            control: self.control.clone(),
            delegate: self.delegate.clone(),
            notice_inbox: self.notice_inbox.clone(),
        };
        (attached, endpoint)
    }
    /// Install kinds before the session starts. Recovery never reloads them from a snapshot.
    pub(crate) fn set_correspondent_active(
        &self,
        agent_id: crate::state::communication::AgentId,
        active: bool,
    ) {
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if active {
            live.active_correspondents.insert(agent_id);
        } else {
            live.active_correspondents.remove(&agent_id);
        }
    }
    pub(crate) fn clear_active_correspondents(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .active_correspondents
            .clear();
    }
    pub(crate) fn install_messaging_peer(
        &self,
        peer: Weak<dyn crate::runtime::messaging::AgentPeer>,
    ) {
        *self
            .messaging
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(peer);
    }
    pub(crate) fn messaging_peer(
        &self,
    ) -> Result<Arc<dyn crate::runtime::messaging::AgentPeer>, Error> {
        self.messaging
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::denied("Session communication endpoint is unavailable"))
    }
    pub(crate) fn install_builtin_controls(
        &self,
        control: Weak<dyn crate::runtime::tool::switch_mode::SessionControl>,
    ) {
        *self
            .control
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(control);
    }
    pub(crate) fn builtin_control(
        &self,
    ) -> Option<Arc<dyn crate::runtime::tool::switch_mode::SessionControl>> {
        self.control
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(Weak::upgrade)
    }
    pub(crate) fn install_delegate_executor(
        &self,
        executor: Weak<dyn crate::runtime::tool::delegate::DelegateExecutor>,
    ) {
        *self
            .delegate
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(executor);
    }
    pub(crate) fn delegate_executor(
        &self,
    ) -> Option<Arc<dyn crate::runtime::tool::delegate::DelegateExecutor>> {
        lock_unpoisoned(&self.delegate)
            .as_ref()
            .and_then(Weak::upgrade)
    }

    /// Replace counters and variables while the caller holds the variable fence.
    /// Keep the init reference list and drop the derived projection.
    pub(crate) fn replace(&self, mut snapshot: SessionState) {
        // WASM memory is live execution state, not a historical checkpoint.
        // Even a same-number recovery starts a new instance generation.
        self.end_wasm_epoch();
        self.cache_points().clear();
        let mut state = lock_unpoisoned(&self.inner);
        snapshot.references = state.snapshot.references.clone();
        // Frozen Recover values retain their encoding for hash validation; newly
        // active state and future checkpoints use the current limit vocabulary.
        snapshot.clear_historical_limits();
        // Recover can retain a historical certificate, but selecting history or
        // restarting alone does not certify a currently owned dialogue Turn.
        snapshot.dialogue_turn_live = false;
        snapshot.variables.clear_ephemeral();
        let unlock_status = snapshot.vault_store.unlock(&state.vault_context);
        if unlock_status == super::vault::VaultUnlockStatus::Unlocked {
            snapshot
                .variables
                .restore_vault_handles(&snapshot.vault_store);
        }
        snapshot.variables.activate();
        state.runtime_instance_id = uuid::Uuid::new_v4().to_string();
        if let Some(revision) = state.variables_revision.checked_add(1) {
            state.variables_revision = revision;
        } else {
            // Exhausting a counter starts a new incarnation, never an ABA witness.
            state.runtime_instance_id = uuid::Uuid::new_v4().to_string();
            state.variables_revision = 0;
        }
        state.snapshot = snapshot;
        state.context_usage = None;
        state.builtins.clear();
        state.references.projection.clear();
        state.references.loaded = false;
        state.references.dynamic_mounts_applied = false;
        drop(state);
    }
    /// Only numeric facts are read here: do not clone payloads or invoke
    /// execution-source capability callbacks under the observation fence.
    pub(crate) fn observation_position(&self) -> crate::observation::Position {
        let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        crate::observation::Position {
            epoch: live.snapshot.epoch_id,
            turn: live.snapshot.turn_id,
            round: live.snapshot.round_id,
        }
    }
    pub(crate) fn selected_mode(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .snapshot
            .selected_mode
            .clone()
    }
    /// Exact live identity and selected mode, without projecting other State facts.
    pub(crate) fn permission_position(&self) -> (String, Option<String>) {
        let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        (
            live.runtime_instance_id.clone(),
            live.snapshot.selected_mode.clone(),
        )
    }

    /// Issuer mode and its literal instructions, observed under one State lock.
    pub(crate) fn selected_mode_instructions(&self) -> (String, String) {
        let live = lock_unpoisoned(&self.inner);
        let Some(mode) = &live.snapshot.selected_mode else {
            return (String::new(), String::new());
        };
        let prompt = live
            .capabilities
            .agent
            .as_ref()
            .and_then(|agent| agent.modes.iter().find(|metadata| metadata.name == *mode));
        (
            mode.clone(),
            prompt.map_or_else(String::new, |metadata| metadata.prompt.clone()),
        )
    }
    /// Borrow the raw live snapshot under the lock without cloning it.
    pub(crate) fn with_snapshot<R>(&self, f: impl FnOnce(&SessionState) -> R) -> R {
        let live = lock_unpoisoned(&self.inner);
        f(&live.snapshot)
    }
    pub fn snapshot(&self) -> SessionState {
        let (mut snapshot, executions) = {
            let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            (live.snapshot.clone(), live.executions.clone())
        };
        snapshot.executions = executions.model_projection();
        snapshot.vault_store.clear_all();
        snapshot.dialogue_turn = None;
        snapshot.dialogue_turn_live = false;
        snapshot
    }
    /// The live Turn claim is deliberately independent of serializable Recover.
    pub(crate) fn live_dialogue_turn(
        &self,
    ) -> Option<super::communication::turn::DialogueTurnWitness> {
        let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let witness = live.snapshot.dialogue_turn.as_ref()?;
        (live.snapshot.dialogue_turn_live
            && live.snapshot.epoch_id == witness.exact_parts().1
            && live.snapshot.turn_id == Some(witness.exact_parts().2.number()))
        .then(|| witness.clone())
    }

    /// Checkpoint-only payload projection. Public/model State never exposes the
    /// owner-specific restoration payloads retained by this separate port.
    pub(crate) fn recovery_snapshot(&self) -> SessionState {
        let (mut snapshot, executions) = {
            let live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            (live.snapshot.clone(), live.executions.clone())
        };
        snapshot.variables.clear_ephemeral();
        snapshot.dialogue_turn_live = false;
        snapshot.executions = executions.recovery_snapshot();
        snapshot
    }
    pub(crate) fn executions(&self) -> Arc<crate::runtime::execution::ExecutionRegistry> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .executions
            .clone()
    }
    pub(crate) fn is_attached(&self) -> bool {
        matches!(self.writer, Writer::Session(_))
    }
    pub(crate) fn install_permission(&self, permission: crate::policy::PermissionObservation) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .permission = Some(permission);
    }
    pub(crate) fn set_model_permission_names(
        &self,
        definitions: &[microcrab_protocol::ToolDefinition],
    ) {
        let names = definitions.iter().map(|tool| tool.name.clone()).collect();
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .permission_model_names = Some(Arc::new(names));
    }

    pub(crate) fn install_processes(
        &self,
        processes: Arc<dyn crate::runtime::execution::process::ProcessControl>,
    ) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .processes = processes;
    }
    pub(crate) fn agent_metadata(&self) -> Option<microcrab_agent_types::AgentInfo> {
        lock_unpoisoned(&self.inner).capabilities.agent.clone()
    }
    /// Selected Agent metadata changes only with an admitted projection.
    pub(crate) fn install_agent_metadata(&self, agent: Option<microcrab_agent_types::AgentInfo>) {
        lock_unpoisoned(&self.inner).capabilities.agent = agent;
    }
    pub(crate) fn install_catalog(
        &self,
        catalog: Vec<microcrab_agent_types::AgentInfo>,
        is_main: bool,
    ) {
        let mut state = lock_unpoisoned(&self.inner);
        state.capabilities.catalog = catalog;
        state.capabilities.is_main = is_main;
    }
    pub(crate) fn resolve_delegate(
        &self,
        target: &str,
        mode: Option<&str>,
    ) -> Result<(String, String), Error> {
        let live = lock_unpoisoned(&self.inner);
        if !live.capabilities.is_main || !live.capabilities.delegate_available {
            return Err(Error::tool(
                "delegate executor unavailable for this Session",
            ));
        }
        crate::runtime::tool::delegate::select_child(
            &live.capabilities.catalog,
            live.snapshot.selected_mode.as_deref(),
            target,
            mode,
        )?;
        let eligible = authorized_delegatable_agents(
            &live.capabilities.catalog,
            live.snapshot.selected_mode.as_deref(),
            true,
            live.permission.as_ref(),
        )
        .map_err(projection_error)?;
        let mut catalog = live.capabilities.catalog.clone();
        catalog.retain_mut(|agent| {
            if let Some(descriptor) = eligible
                .iter()
                .find(|descriptor| descriptor.name == agent.name)
            {
                agent.modes.retain(|mode| {
                    descriptor
                        .modes
                        .iter()
                        .any(|candidate| candidate.name == mode.name)
                });
                !agent.modes.is_empty()
            } else {
                false
            }
        });
        if live
            .capabilities
            .catalog
            .iter()
            .any(|agent| agent.name == target)
            && !catalog.iter().any(|agent| agent.name == target)
        {
            return Err(Error::denied(
                "delegate target has no authorized eligible modes",
            ));
        }
        let (agent, mode) = crate::runtime::tool::delegate::select_child(
            &catalog,
            live.snapshot.selected_mode.as_deref(),
            target,
            mode,
        )
        .map_err(|error| match error.public_reason() {
            Some(reason) => Error::Denied(crate::error::ErrorReason::with_private(
                reason,
                error.to_string(),
            )),
            None => Error::Denied(crate::error::ErrorReason::with_private(
                &error.diagnostic_reason(),
                error.to_string(),
            )),
        })?;
        Ok((agent.name, mode))
    }
    pub(crate) fn install_delegate_availability(&self, available: bool) {
        lock_unpoisoned(&self.inner).capabilities.delegate_available = available;
    }
    pub(crate) fn install_switch_mode_availability(&self, available: bool) {
        lock_unpoisoned(&self.inner)
            .capabilities
            .switch_mode_available = available;
    }
    /// Safe durable projection; authority digests must use the original input.
    pub fn receipt_change(&self, change: &VariablesChange) -> VariablesChange {
        lock_unpoisoned(&self.inner)
            .snapshot
            .variables
            .receipt_change(change)
    }

    pub fn processes(&self) -> Arc<dyn crate::runtime::execution::process::ProcessControl> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .processes
            .clone()
    }
    pub fn variables(&self) -> Value {
        let mut values = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot
            .variables
            .as_value();
        if let Value::Object(values) = &mut values {
            values.remove(crate::admission::variables::EXECUTION_CAPACITY_KEY);
            values.remove("permission");
            values.remove("context_usage");
        }
        values
    }
    pub fn extract(&self, key: &str) -> Option<Value> {
        if matches!(
            key,
            crate::admission::variables::EXECUTION_CAPACITY_KEY | "permission" | "context_usage"
        ) {
            return None;
        }
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot
            .variables
            .get(key)
            .cloned()
    }
    /// Private guest/auditor read path. Public extract remains custom-only;
    /// detached snapshots cannot impersonate an attached Session variable view.
    pub(super) fn ensure_variable_open(&self) -> Result<(), Error> {
        let Writer::Session(owner) = &self.writer else {
            return Err(Error::Closed);
        };
        owner.upgrade().ok_or(Error::Closed)?.ensure_open()
    }
    pub(crate) fn clear_ephemeral_variables(&self) {
        let mut live = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        live.snapshot.variables.clear_ephemeral();
        live.snapshot.vault_store.clear_all();
    }
    pub(crate) fn wasm_extract(&self, key: &str) -> Result<Option<Value>, Error> {
        let Writer::Session(owner) = &self.writer else {
            return Err(Error::Closed);
        };
        let owner = owner.upgrade().ok_or(Error::Closed)?;
        owner.ensure_open()?;
        if is_reserved_key(key)
            || self
                .inner
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .snapshot
                .references
                .owns(key)
        {
            Ok(self.view()?.get(key).cloned())
        } else {
            Ok(self
                .inner
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .snapshot
                .variables
                .get(key)
                .cloned())
        }
    }
    pub async fn inject(&self, key: impl Into<String>, value: Value) -> Result<(), Error> {
        self.change(VariablesChange {
            scoped_set: vec![],
            set: Map::from_iter([(key.into(), value)]),
            remove: vec![],
        })
        .await
    }
    pub async fn patch(&self, value: Value) -> Result<(), Error> {
        let patch = Variables::new(value)?;
        let Value::Object(set) = patch.as_value() else {
            unreachable!("Variables is an object")
        };
        self.change(VariablesChange {
            scoped_set: vec![],
            set,
            remove: vec![],
        })
        .await
    }
    pub async fn remove(&self, key: &str) -> Result<(), Error> {
        self.change(VariablesChange {
            scoped_set: vec![],
            set: Map::new(),
            remove: vec![key.into()],
        })
        .await
    }
    pub async fn change(&self, change: VariablesChange) -> Result<(), Error> {
        validate_change(&change)?;
        self.reject_reference_keys(&change)?;
        match &self.writer {
            Writer::Session(owner) => {
                let owner = owner.upgrade().ok_or(Error::Closed)?;
                owner.change(change, self.actor, None).await.map(|_| ())
            }
            Writer::Detached => Err(Error::config(
                "State is not attached to a Session command channel",
            )),
        }
    }
    pub(crate) async fn change_batch(&self, changes: Vec<VariablesChange>) -> Result<(), Error> {
        if changes.is_empty() {
            return Ok(());
        }
        for change in &changes {
            validate_change(change)?;
            self.reject_reference_keys(change)?;
        }
        match &self.writer {
            Writer::Session(owner) => {
                let owner = owner.upgrade().ok_or(Error::Closed)?;
                owner.change_batch(changes, self.actor).await
            }
            Writer::Detached => Err(Error::config(
                "State is not attached to a Session command channel",
            )),
        }
    }
    pub async fn change_checked(
        &self,
        change: VariablesChange,
        expected: VariableWitness,
    ) -> Result<VariableCommit, Error> {
        validate_change(&change)?;
        self.reject_reference_keys(&change)?;
        match &self.writer {
            Writer::Session(owner) => {
                owner
                    .upgrade()
                    .ok_or(Error::Closed)?
                    .change(change, self.actor, Some(expected))
                    .await
            }
            Writer::Detached => Err(Error::config(
                "State is not attached to a Session command channel",
            )),
        }
    }
    /// Atomic commit used by the variable pump and the Session hook wrapper.
    /// The wrapper owns hook admission, deadlines, and terminal-write policy;
    /// validation and mutation remain one lock-protected transaction here.
    pub(crate) fn apply_change(&self, change: VariablesChange) -> Result<(), Error> {
        self.apply_change_checked(change, self.actor, None)
            .map(|_| ())
    }
    pub(crate) fn apply_change_batch(
        &self,
        changes: Vec<VariablesChange>,
        actor: VariableRole,
    ) -> Result<(), Error> {
        if changes.is_empty() {
            return Ok(());
        }
        for change in &changes {
            validate_change(change)?;
        }
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for change in &changes {
            reject_owned_keys(&state.snapshot.references, change)?;
        }
        let mut variables = state.snapshot.variables.clone();
        for change in &changes {
            variables.change(change, actor)?;
        }
        let mut vault_changed = false;
        let vault_ctx = state.vault_context.clone();
        let mut vault_candidate = state.snapshot.vault_store.clone();
        for change in &changes {
            vault_changed |= sync_vault_from_change(
                &variables,
                change,
                actor,
                &mut vault_candidate,
                &vault_ctx,
            )?;
        }
        if variables != state.snapshot.variables {
            state.variables_revision =
                state.variables_revision.checked_add(1).ok_or_else(|| {
                    crate::budget::reject(
                        crate::LimitKind::Arithmetic,
                        "variable revision overflow",
                    )
                })?;
            state.snapshot.variables = variables;
        }
        if vault_changed {
            state.snapshot.vault_store = vault_candidate;
        }
        Ok(())
    }
    pub(super) fn apply_change_checked(
        &self,
        change: VariablesChange,
        actor: VariableRole,
        expected: Option<VariableWitness>,
    ) -> Result<VariableCommit, Error> {
        validate_change(&change)?;
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = state.witness();
        if expected
            .as_ref()
            .is_some_and(|expected| expected != &before)
        {
            return Err(Error::VariableConflict);
        }
        reject_owned_keys(&state.snapshot.references, &change)?;
        let mut variables = state.snapshot.variables.clone();
        variables.change(&change, actor)?;
        let mut vault_changed = false;
        let vault_ctx = state.vault_context.clone();
        let mut vault_candidate = state.snapshot.vault_store.clone();
        vault_changed |=
            sync_vault_from_change(&variables, &change, actor, &mut vault_candidate, &vault_ctx)?;
        let changed = variables != state.snapshot.variables;
        if changed {
            state.variables_revision =
                state.variables_revision.checked_add(1).ok_or_else(|| {
                    crate::budget::reject(
                        crate::LimitKind::Arithmetic,
                        "variable revision overflow",
                    )
                })?;
            state.snapshot.variables = variables;
        }
        if vault_changed {
            state.snapshot.vault_store = vault_candidate;
        }
        Ok(VariableCommit {
            before,
            after: state.witness(),
            changed,
        })
    }
    /// Publish a validated input candidate under the caller's variable fence.
    /// Context validation and reference callbacks already finished on the preview;
    /// a concurrent mode/configuration change rejects this candidate before commit.
    pub(crate) fn commit_input(&self, original: &State, candidate: &State) -> bool {
        let original = lock_unpoisoned(&original.inner).clone();
        let candidate = lock_unpoisoned(&candidate.inner).clone();
        let mut live = lock_unpoisoned(&self.inner);
        if live.runtime_instance_id != original.runtime_instance_id
            || live.variables_revision != original.variables_revision
            || live.references.revision != original.references.revision
            || live.active_correspondents != original.active_correspondents
            || live.snapshot.communication != original.snapshot.communication
            || live.snapshot.dialogue_turn != original.snapshot.dialogue_turn
            || live.snapshot.dialogue_turn_live != original.snapshot.dialogue_turn_live
            || live.snapshot.active_external_dialogues
                != original.snapshot.active_external_dialogues
            || live.snapshot.selected_mode != original.snapshot.selected_mode
            || live.snapshot.epoch_id != original.snapshot.epoch_id
            || live.snapshot.last_turn_id != original.snapshot.last_turn_id
            || live.snapshot.consecutive_agent_wakes != original.snapshot.consecutive_agent_wakes
            || live.snapshot.last_agent_wake != original.snapshot.last_agent_wake
            || live.snapshot.limits != original.snapshot.limits
            || live.short_model_refs != original.short_model_refs
            || live.references.projection != original.references.projection
        {
            return false;
        }
        live.snapshot.communication = candidate.snapshot.communication;
        live.snapshot.dialogue_turn = candidate.snapshot.dialogue_turn;
        live.snapshot.dialogue_turn_live = candidate.snapshot.dialogue_turn_live;
        live.snapshot.active_external_dialogues = candidate.snapshot.active_external_dialogues;
        live.snapshot.variables = candidate.snapshot.variables;
        live.snapshot.vault_store = candidate.snapshot.vault_store;
        live.variables_revision = candidate.variables_revision;
        live.snapshot.turn_id = candidate.snapshot.turn_id;
        live.snapshot.round_id = candidate.snapshot.round_id;
        live.snapshot.last_turn_id = candidate.snapshot.last_turn_id;
        live.snapshot.consecutive_agent_wakes = candidate.snapshot.consecutive_agent_wakes;
        live.snapshot.last_agent_wake = candidate.snapshot.last_agent_wake;
        live.builtins = candidate.builtins;
        live.references.projection = candidate.references.projection;
        true
    }

    pub(crate) fn update(&self, change: impl FnOnce(&mut SessionState)) {
        change(&mut lock_unpoisoned(&self.inner).snapshot);
    }
    pub(crate) fn refresh(&self, event: Boundary) -> Result<(), Error> {
        // Closing an unstarted Session or a failed initialization still refreshes
        // termination, but must not call a projection that requires load first.
        let read_references =
            event != Boundary::SessionTerminated || lock_unpoisoned(&self.inner).references.loaded;
        self.refresh_inner(event, read_references)
    }

    /// Refresh framework counters for validation without running reference code.
    pub(crate) fn refresh_preview(&self, event: Boundary) -> Result<(), Error> {
        self.refresh_inner(event, false)
    }

    fn refresh_inner(&self, event: Boundary, read_references: bool) -> Result<(), Error> {
        let time = local_time::time_value_now()?;
        let projection = if read_references {
            let references = self.with_snapshot(|snapshot| snapshot.references.clone());
            Some(capture_reference_projections(&references)?)
        } else {
            None
        };
        let mut state = lock_unpoisoned(&self.inner);
        // This string is a State projection, not part of the shared lifecycle enum.
        let boundary = match event {
            Boundary::SessionCreated => "session_created",
            Boundary::SessionRestored => "session_restored",
            Boundary::EpochStarted => "epoch_started",
            Boundary::EpochEnded => "epoch_ended",
            Boundary::TurnStarted => "turn_started",
            Boundary::TurnEnded => "turn_ended",
            Boundary::RoundStarted => "round_started",
            Boundary::RoundSuspended => "round_suspended",
            Boundary::RoundResumed => "round_resumed",
            Boundary::RoundEnded => "round_ended",
            Boundary::SessionTerminated => "session_terminated",
        };
        let snapshot = &state.snapshot;
        let session = json!({"epoch":snapshot.epoch_id,"turn":snapshot.turn_id,"round":snapshot.round_id,"boundary":boundary});
        state.builtins.insert("session".into(), session);
        state.builtins.insert("time".into(), time);
        if let Some(projection) = projection {
            state.references.projection = projection;
        }
        Ok(())
    }

    pub(crate) fn variables_revision(&self) -> u64 {
        lock_unpoisoned(&self.inner).variables_revision
    }
    pub(crate) fn validate_control_witness(
        &self,
        original: &State,
        allow_epoch_advance: bool,
    ) -> Result<(), Error> {
        let before = lock_unpoisoned(&original.inner);
        let live = lock_unpoisoned(&self.inner);
        Self::check_control_witness(&before, &live, allow_epoch_advance)
    }
    fn check_control_witness(
        before: &LiveState,
        live: &LiveState,
        allow_epoch_advance: bool,
    ) -> Result<(), Error> {
        if before.runtime_instance_id != live.runtime_instance_id
            || before.variables_revision != live.variables_revision
            || before.references.revision != live.references.revision
            || before.references.projection != live.references.projection
            || before.snapshot.selected_mode != live.snapshot.selected_mode
            || (!allow_epoch_advance
                && (before.snapshot.epoch_id != live.snapshot.epoch_id
                    || before.snapshot.last_turn_id != live.snapshot.last_turn_id))
        {
            return Err(Error::StateObservationConflict);
        }
        Ok(())
    }
    pub(crate) fn apply_staged_control(&self, candidate: &State) {
        let staged = lock_unpoisoned(&candidate.inner);
        let mut preview = lock_unpoisoned(&self.inner);
        preview.snapshot.variables = staged.snapshot.variables.clone();
        preview.snapshot.vault_store = staged.snapshot.vault_store.clone();
        preview.variables_revision = staged.variables_revision.max(preview.variables_revision);
    }
    pub(crate) fn commit_control_state(
        &self,
        original: &State,
        candidate: &State,
    ) -> Result<(), Error> {
        let before = lock_unpoisoned(&original.inner);
        let staged = lock_unpoisoned(&candidate.inner);
        let mut live = lock_unpoisoned(&self.inner);
        Self::check_control_witness(&before, &live, false)?;
        live.snapshot.variables = staged.snapshot.variables.clone();
        live.snapshot.vault_store = staged.snapshot.vault_store.clone();
        live.variables_revision = staged.variables_revision.max(live.variables_revision);
        Ok(())
    }
    pub(crate) fn reject_reference_keys(&self, change: &VariablesChange) -> Result<(), Error> {
        let state = lock_unpoisoned(&self.inner);
        reject_owned_keys(&state.snapshot.references, change)
    }
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State").finish_non_exhaustive()
    }
}

fn sync_vault_from_change(
    variables: &Variables,
    change: &VariablesChange,
    actor: VariableRole,
    vault_candidate: &mut super::vault::VaultSecretStore,
    vault_ctx: &super::vault::VaultUnlockContext,
) -> Result<bool, Error> {
    let mut changed = false;
    for removed in &change.remove {
        if !variables.is_secret(removed)
            && vault_candidate.remove_secret_for_actor(removed, actor, vault_ctx)?
        {
            changed = true;
        }
    }
    if actor == VariableRole::Client {
        for (key, value) in &change.set {
            if variables.is_secret(key)
                && let Some(raw) = value.as_str()
            {
                vault_candidate.upsert_named_secret(
                    key,
                    raw.as_bytes(),
                    super::vault::SecretOrigin::Client,
                    vault_ctx,
                )?;
                changed = true;
            }
        }
        for scoped in &change.scoped_set {
            if variables.is_secret(&scoped.name)
                && let Some(raw) = scoped.value.as_str()
            {
                vault_candidate.upsert_named_secret(
                    &scoped.name,
                    raw.as_bytes(),
                    super::vault::SecretOrigin::Client,
                    vault_ctx,
                )?;
                changed = true;
            }
        }
    }
    Ok(changed)
}
