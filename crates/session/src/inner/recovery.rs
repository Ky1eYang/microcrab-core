//! Settled conversation recovery and explicit guest-selected round cache evidence.
mod travel;
pub use travel::{TravelOutcome, TravelPlan};

use super::*;
use crate::runtime::handler::RoundRecorder;
use crate::runtime::journal::{
    AdmissionCheckpoint, NavigationBoundary, Recover, RoundContinuation,
};

pub(super) fn fallback_turn_start_item_index(
    items: &[microcrab_generate_transport::ContentItem],
) -> usize {
    items
        .iter()
        .rposition(|item| matches!(item, microcrab_generate_transport::ContentItem::User { .. }))
        .map_or(items.len(), |idx| idx.saturating_add(1).min(items.len()))
}

impl SessionInner {
    pub(super) fn sync_continuation_turn_state(
        &self,
        context: &Context,
        continuation: Option<&RoundContinuation>,
    ) {
        let (ctx_epoch, items) = context.admitted_items();
        let start = if let Some(cont) = continuation {
            *self
                .active_pending_slash
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = cont.pending_slash.clone();
            self.turn_tool_calls_executed
                .store(cont.turn_tool_calls_executed, Ordering::Release);
            cont.turn_start_item_index
                .map(|idx| idx.min(items.len()))
                .unwrap_or_else(|| fallback_turn_start_item_index(items))
        } else {
            *self
                .active_pending_slash
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            self.turn_tool_calls_executed.store(0, Ordering::Release);
            items.len()
        };
        *self
            .turn_context_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = (ctx_epoch, start);
    }
}

struct RecoveryInputs {
    prepared: Option<crate::PreparedModelAdmission>,
    issued_mode_generation: u64,
    model_changed: bool,
}

#[cfg(feature = "wasm")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ProjectionChange {
    Unchanged,
    Permissions,
    Prefix,
}

impl SessionInner {
    /// Route evidence is written before the Journal effect and acknowledged only
    /// after its durable cursor. Interrupted publication is quarantined by callers.
    pub(super) async fn commit_recover(&self, recover: Recover) -> Result<(), Error> {
        self.commit_recover_with_boundary(recover, None).await
    }
    async fn commit_recover_with_boundary_and_mutations(
        &self,
        recover: Recover,
        boundary: Option<NavigationBoundary>,
        mutations: Vec<crate::runtime::journal::AgentMutationRecord>,
    ) -> Result<(), Error> {
        if mutations.is_empty() {
            return self
                .commit_recover_provenance(recover, boundary, None)
                .await;
        }
        if let Some(route) = &self.route {
            route.before_checkpoint(&recover).await?;
        }
        self.journal
            .commit_with_mutations(recover.clone(), boundary, mutations)
            .await?;
        self.remember_durable_carrier_consumption(&recover)?;
        if let Some(route) = &self.route {
            route.checkpoint_committed(&recover).await?;
        }
        Ok(())
    }
    async fn commit_recover_with_boundary(
        &self,
        recover: Recover,
        boundary: Option<NavigationBoundary>,
    ) -> Result<(), Error> {
        self.commit_recover_provenance(recover, boundary, None)
            .await
    }
    async fn commit_recover_provenance(
        &self,
        recover: Recover,
        boundary: Option<NavigationBoundary>,
        admission: Option<AdmissionCheckpoint>,
    ) -> Result<(), Error> {
        if let Some(route) = &self.route {
            route.before_checkpoint(&recover).await?;
        }
        match (boundary, admission) {
            (None, Some(admission)) => {
                self.journal
                    .commit_admission(recover.clone(), admission)
                    .await?
            }
            (Some(boundary), None) => {
                self.journal
                    .commit_boundary(recover.clone(), boundary)
                    .await?
            }
            (None, None) => self.journal.commit(recover.clone()).await?,
            (Some(_), Some(_)) => {
                return Err(Error::protocol("admission cannot certify navigation"));
            }
        }
        self.remember_durable_carrier_consumption(&recover)?;
        if let Some(route) = &self.route {
            route.checkpoint_committed(&recover).await?;
        }
        Ok(())
    }
    pub(super) fn acknowledge_checkpoint(&self, generation: u64) {
        self.navigation
            .selected_checkpoint
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        self.navigation
            .task_persisted_generation
            .fetch_max(generation, Ordering::SeqCst);
    }

    fn acknowledge_recovered_checkpoint(&self, recover: &Recover) {
        let generation = self.state.executions().generation();
        self.navigation
            .task_persisted_generation
            .fetch_max(generation, Ordering::SeqCst);
        *self
            .navigation
            .selected_checkpoint
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some((generation, recover.clone()));
    }

    pub(super) async fn persist_terminal(&self) -> Result<(), Error> {
        if self.kind == crate::SessionKind::OneShot {
            return Ok(());
        }
        if self.faulted.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _fence = self.endpoint.terminal_fence().await?;
        let context = self
            .context
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let continuation = self
            .navigation
            .continuation
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let task_generation = self.state.executions().generation();
        let mut state = self.state.recovery_snapshot();
        if continuation.is_none() {
            state.turn_id = None;
            state.round_id = None;
        }
        let recover = Recover {
            state,
            context: context.snapshot()?,
            continuation: continuation.map(|mut continuation| {
                continuation.usage.provider_details.clear();
                continuation
            }),
            workspace: None,
            cache_report: self
                .navigation
                .cache_report
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
            agent: self.state.agent_metadata().map(Into::into),
            prompt_config: Some(self.prompt_config.clone()),
        };
        recover.validate()?;
        self.commit_recover(recover).await?;
        self.acknowledge_checkpoint(task_generation);
        Ok(())
    }

    pub(crate) fn retry_ready(&self) -> bool {
        !self.faulted.load(Ordering::SeqCst)
            && !self.closed.load(Ordering::SeqCst)
            && self
                .navigation
                .continuation
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .as_ref()
                .is_some_and(|value| value.request_prepared || value.state_observation_pending)
    }

    pub(crate) fn has_continuation(&self) -> bool {
        self.navigation
            .continuation
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    }

    pub(super) async fn persist_initial(&self, context: &Context) -> Result<Recover, Error> {
        let _fence = self.endpoint.fence().await?;
        self.commit_epoch_entry_fenced(
            context,
            self.state.recovery_snapshot(),
            None,
            self.state.agent_metadata(),
        )
        .await
    }

    /// The caller holds the live writer fence. Commit the complete entry once,
    /// without an intermediate checkpoint containing the next catalog.
    pub(super) async fn commit_epoch_entry_fenced(
        &self,
        context: &Context,
        mut state: crate::SessionState,
        hook: Option<super::lifecycle::PreparedEpochHook>,
        agent: Option<AgentInfo>,
    ) -> Result<Recover, Error> {
        if let Some(hook) = &hook {
            self.state.validate_preparation(&hook.original)?;
            let staged = hook.candidate.recovery_snapshot();
            state.variables = staged.variables;
            state.dynamic_reference_mounts = staged.dynamic_reference_mounts;
            state.references = staged.references;
        }
        if state.epoch_id != context.epoch() {
            state.enter_epoch(context.epoch());
        }
        state.turn_id = None;
        state.round_id = None;
        #[cfg(feature = "wasm")]
        if let Some(owner) = self.state.mutation_owner()
            && owner.supports_mutations()
            && let Some(seed) = owner.read_seed().await?
        {
            state.agent_seed = Some(seed);
        }
        let recover = Recover {
            state,
            context: context.snapshot()?,
            continuation: None,
            workspace: None,
            cache_report: None,
            agent: agent.map(Into::into),
            prompt_config: Some(self.prompt_config.clone()),
        };
        recover.validate()?;
        let mut commit_guard = FaultOnDrop {
            faulted: &self.faulted,
            armed: true,
        };
        self.commit_recover_with_boundary(recover.clone(), Some(NavigationBoundary::EpochInitial))
            .await?;
        if let Some(hook) = hook {
            self.state
                .commit_epoch_hook(&hook.original, &hook.candidate)?;
        }
        #[cfg(feature = "wasm")]
        self.state
            .update(|snapshot| snapshot.agent_seed = recover.state.agent_seed.clone());
        self.acknowledge_recovered_checkpoint(&recover);
        *self
            .active_pending_slash
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.turn_tool_calls_executed.store(0, Ordering::Release);
        *self
            .navigation
            .epoch
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(context.epoch());
        commit_guard.armed = false;
        Ok(recover)
    }

    // Compaction replaces every item. A continuation must skip the summary,
    // including when automatic compaction retains the same epoch number.
    pub(super) async fn persist_compacted(
        &self,
        replacement: &Context,
        mut continuation: Option<RoundContinuation>,
    ) -> Result<(), Error> {
        let (epoch, items) = replacement.admitted_items();
        let cursor = (epoch, items.len());
        if let Some(cont) = &mut continuation {
            cont.turn_start_item_index = Some(cursor.1);
        }
        self.persist(replacement, continuation).await?;
        *self
            .turn_context_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = cursor;
        Ok(())
    }

    pub(super) async fn persist(
        &self,
        context: &Context,
        continuation: Option<RoundContinuation>,
    ) -> Result<Recover, Error> {
        self.persist_checkpoint(context, continuation, false, None, false, None)
            .await
    }

    pub(super) async fn persist_inter_turn(
        &self,
        context: &Context,
        successor_turn: bool,
    ) -> Result<Recover, Error> {
        self.persist_checkpoint(
            context,
            None,
            true,
            None,
            successor_turn,
            Some(NavigationBoundary::InterTurn),
        )
        .await
    }

    pub(super) async fn persist_agent_initialization_complete(
        &self,
        context: &Context,
        continuation: Option<RoundContinuation>,
        creation: super::CreationCommit<'_>,
    ) -> Result<(), Error> {
        // Ready and the initial navigation baseline share one acknowledgement,
        // including explicit retries. A pending replacement Epoch freezes later.
        let boundary = (self.kind != crate::SessionKind::OneShot
            && !context.pending_epoch()
            && self
                .navigation
                .epoch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_none())
        .then_some(NavigationBoundary::EpochInitial);
        self.persist_checkpoint(
            context,
            continuation,
            false,
            Some(creation),
            false,
            boundary,
        )
        .await?;
        if boundary.is_some() {
            *self
                .navigation
                .epoch
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(context.epoch());
        }
        Ok(())
    }

    async fn persist_checkpoint(
        &self,
        context: &Context,
        continuation: Option<RoundContinuation>,
        preserve_selection: bool,
        creation: Option<super::CreationCommit<'_>>,
        #[cfg_attr(not(feature = "wasm"), allow(unused_variables))] successor_turn: bool,
        boundary: Option<NavigationBoundary>,
    ) -> Result<Recover, Error> {
        let started = std::time::Instant::now();
        let _fence = self.endpoint.fence().await?;
        // Only explicitly selected observations are summarized. Checkpoint/close
        // never enumerate the workspace or infer files changed by shell commands.
        if let Some(report) = self.state.cache_points().finish() {
            *self
                .navigation
                .cache_report
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(report);
        }
        let cache_report = self
            .navigation
            .cache_report
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let point_count = cache_report
            .as_ref()
            .map_or(0, |report| report.points.len());
        let cache_bytes: usize = cache_report.as_ref().map_or(0, |report| {
            report
                .points
                .iter()
                .map(|point| point.point.data.as_ref().map_or(0, Vec::len))
                .sum()
        });
        let task_generation = self.state.executions().generation();
        let mut state = self.state.recovery_snapshot();
        let mut reserved_mode = None;
        if let Some(creation) = &creation {
            self.state.validate_preparation(creation.original)?;
            let staged = creation.candidate.recovery_snapshot();
            if let Some(mode) = creation.mode {
                self.validate_creation_mode(mode)?;
                let agent = self
                    .state
                    .agent_metadata()
                    .ok_or_else(|| Error::config("Session has no Agent modes"))?;
                let selected = agent
                    .modes
                    .iter()
                    .find(|entry| entry.name == mode.target)
                    .ok_or_else(|| Error::config("unknown Agent mode"))?;
                let generation = mode
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| Error::config("mode admission generation overflow"))?;
                creation
                    .candidate
                    .refresh_preview(crate::boundary::Boundary::SessionRestored)?;
                let policy = self
                    .permission_controller()
                    .reserve_creation_mode(
                        mode.revision,
                        &agent.name,
                        &selected.name,
                        &selected.permissions,
                    )
                    .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
                let from = state.selected_mode.replace(mode.target.clone());
                reserved_mode = Some((policy, generation, from, mode.target.clone()));
            }
            state.agent_init = staged.agent_init;
            state.variables = staged.variables;
            state.dynamic_reference_mounts = staged.dynamic_reference_mounts;
            state.references = staged.references;
            state.agent_initialization_pending = false;
            state.agent_fork_pending = false;
        }
        if continuation.is_none() {
            state.turn_id = None;
            state.round_id = None;
        }
        #[cfg(feature = "wasm")]
        let (settled_mutations, pending_travel_failure) = if let Some(owner) =
            self.state.mutation_owner()
            && owner.supports_mutations()
        {
            let guard = owner.lock_ledger().await?;
            let ledger = guard.ledger();
            if let Some(seed) = &ledger.seed {
                state.agent_seed = Some(seed.clone());
            }
            // A late Job update or an inspection checkpoint can persist
            // State without creating a successor conversation branch.
            let pending_travel_failure = if successor_turn {
                ledger.travel_failure.clone()
            } else {
                None
            };
            if let Some(failure) = &pending_travel_failure {
                state.travel_failure_barrier = Some(failure.clone());
            }
            (ledger.settled_buffer.clone(), pending_travel_failure)
        } else {
            (Vec::new(), None)
        };
        #[cfg(not(feature = "wasm"))]
        let settled_mutations: Vec<crate::runtime::journal::AgentMutationRecord> = Vec::new();
        let recover = Recover {
            state: state.clone(),
            context: context.snapshot()?,
            // Provider details remain in the per-round audit.
            continuation: continuation.clone().map(|mut continuation| {
                continuation.usage.provider_details.clear();
                continuation
            }),
            workspace: None,
            cache_report,
            agent: self.state.agent_metadata().map(Into::into),
            prompt_config: Some(self.prompt_config.clone()),
        };
        recover.validate()?;
        #[cfg(feature = "wasm")]
        let preserve_check =
            preserve_selection && settled_mutations.is_empty() && pending_travel_failure.is_none();
        #[cfg(not(feature = "wasm"))]
        let preserve_check = preserve_selection;
        if preserve_check {
            let selected = self
                .navigation
                .selected_checkpoint
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some((generation, historical)) = selected.as_ref()
                && *generation == task_generation
            {
                let mut comparable = serde_json::to_value(&recover)?;
                let mut selected_bytes = serde_json::to_value(historical)?;
                // Only the retained live observation overlay may differ.
                // All conversation, custom State and cache bytes must match.
                comparable["state"]
                    .as_object_mut()
                    .ok_or_else(|| Error::protocol("invalid checkpoint State"))?
                    .remove("executions");
                selected_bytes["state"]
                    .as_object_mut()
                    .ok_or_else(|| Error::protocol("invalid selected State"))?
                    .remove("executions");
                if comparable == selected_bytes {
                    return Ok(historical.clone());
                }
            }
        }
        // A dropped adapter future may have committed; quarantine unknown outcomes.
        let mut commit_guard = FaultOnDrop {
            faulted: &self.faulted,
            armed: true,
        };
        let result = self
            .commit_recover_with_boundary_and_mutations(
                recover.clone(),
                boundary,
                settled_mutations.clone(),
            )
            .await;
        tracing::info!(
            cache_point_count = point_count,
            cache_bytes,
            elapsed_ms = started.elapsed().as_millis() as u64,
            succeeded = result.is_ok(),
            "session round persistence settled"
        );
        result?;
        #[cfg(feature = "wasm")]
        if (!settled_mutations.is_empty() || pending_travel_failure.is_some())
            && let Some(owner) = self.state.mutation_owner()
            && owner.supports_mutations()
        {
            let mut guard = owner.lock_ledger().await?;
            let drain_count = settled_mutations
                .len()
                .min(guard.ledger().settled_buffer.len());
            guard.ledger_mut().settled_buffer.drain(..drain_count);
            if let Some(failure) = pending_travel_failure {
                let barrier = failure.expected_head.clone();
                let ledger = guard.ledger_mut();
                ledger.travel_failure = None;
                if crate::runtime::journal::valid_sha256(&barrier)
                    && !ledger.irreversible_barriers.contains(&barrier)
                {
                    ledger.irreversible_barriers.push(barrier);
                }
            }
            guard.commit().await?;
        }
        if boundary.is_some() {
            self.acknowledge_recovered_checkpoint(&recover);
        } else {
            self.acknowledge_checkpoint(task_generation);
        }
        *self
            .navigation
            .continuation
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = continuation;
        if let Some(creation) = creation {
            if let Some((policy, generation, from, target)) = reserved_mode {
                let mut configured = self
                    .mode_config
                    .configured_mode
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                policy.publish(|| {
                    self.state.publish_creation(creation.candidate, true);
                    *configured = (generation, Some(target.clone()));
                    if from.as_deref() != Some(target.as_str()) {
                        *self
                            .mode_config
                            .pending_mode_event
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some((from, target));
                    }
                });
            } else {
                self.state.publish_creation(creation.candidate, false);
            }
        }
        self.state.update(|snapshot| {
            snapshot.agent_seed = state.agent_seed.clone();
            snapshot.travel_failure_barrier = state.travel_failure_barrier.clone();
        });
        commit_guard.armed = false;
        Ok(recover)
    }

    pub(crate) async fn checkpoint(self: &Arc<Self>) -> Result<Recover, Error> {
        self.checkpoint_impl(false).await
    }

    pub(crate) async fn navigation_checkpoint(self: &Arc<Self>) -> Result<Recover, Error> {
        self.checkpoint_impl(true).await
    }

    async fn checkpoint_impl(self: &Arc<Self>, navigation: bool) -> Result<Recover, Error> {
        let operation = self.reserve().await?;
        let inner = self.clone();
        tokio::spawn(async move {
            let _operation = operation;
            inner.ensure_open()?;
            let context = inner
                .context
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            let continuation = inner
                .navigation
                .continuation
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            if !navigation {
                return inner
                    .persist_checkpoint(&context, continuation, true, None, false, None)
                    .await;
            }
            let state = inner.state();
            if state.agent_startup() != crate::state::AgentStartup::Published {
                return Err(Error::config(
                    "conversation checkpoint requires completed Agent initialization",
                ));
            }
            if continuation.is_some() || state.turn_id.is_some() || context.pending_epoch() {
                return Err(Error::config(
                    "conversation checkpoint requires a settled Turn and materialized epoch",
                ));
            }
            let initial_required = *inner
                .navigation
                .epoch
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                != Some(context.epoch());
            if initial_required {
                return inner.persist_initial(&context).await;
            }
            if inner.state().last_turn_id() == 0 {
                return inner
                    .persist_checkpoint(
                        &context,
                        None,
                        true,
                        None,
                        false,
                        Some(NavigationBoundary::EpochInitial),
                    )
                    .await;
            }
            inner.persist_inter_turn(&context, false).await
        })
        .await
        .map_err(|_| Error::tool("checkpoint worker failed; recover from durable state"))?
    }

    fn validate_recover(&self, recover: &Recover) -> Result<Context, Error> {
        self.validate_recover_catalog(recover, &self.runtime.definitions())
    }
    fn validate_recover_catalog(
        &self,
        recover: &Recover,
        definitions: &[microcrab_protocol::ToolDefinition],
    ) -> Result<Context, Error> {
        recover.validate()?;
        #[cfg(feature = "wasm")]
        let installed = self
            .runtime
            .agent_binding()
            .map(|binding| binding.component());
        #[cfg(not(feature = "wasm"))]
        let installed: Option<&str> = None;
        if installed != recover.state.agent_component() {
            return Err(Error::config(
                "recovery requires the exact frozen Agent component",
            ));
        }
        if recover.prompt_config.clone().unwrap_or_default().resolved() != self.prompt_config {
            return Err(Error::config(
                "recovery prompt configuration differs from the frozen Session",
            ));
        }
        if recover
            .state
            .session_kind
            .is_some_and(|kind| kind != self.kind)
        {
            return Err(Error::config(
                "recovery Session kind differs from the configured lifecycle",
            ));
        }
        if let Some(relation) = &recover.state.parent_relationship
            && (self.kind != crate::SessionKind::Delegated
                || self.process_parent_session_id.as_deref()
                    != Some(relation.parent_session_id.as_str()))
        {
            return Err(Error::config("invalid recovered parent relationship"));
        }
        let configured = self
            .mode_config
            .limits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let restored = &recover.state.limits;
        if restored.max_processes != configured.max_processes
            || restored.max_execution_buffers != configured.max_execution_buffers
            || restored.max_retained_processes != configured.max_retained_processes
            || restored.output_buffer_bytes != configured.output_buffer_bytes
            || restored.sleep_max_ms != configured.sleep_max_ms
            || restored.max_pending_executions != configured.max_pending_executions
            || restored.max_retained_executions != configured.max_retained_executions
            || restored.interaction_timeout_ms != configured.interaction_timeout_ms
        {
            return Err(Error::config(
                "recovery requires compatible configured process, execution, output and sleep budgets",
            ));
        }
        self.state.executions().validate_recovery_limits(restored)?;
        self.state()
            .references
            .validate_variables(&recover.state.variables)?;
        crate::runtime::execution::job::require_current_definition(&recover.context.tools)?;
        let managed = self
            .model_admission
            .as_ref()
            .map(|owner| owner.dialogue_reply().definition());
        if recover
            .context
            .tools
            .iter()
            .any(|frozen| managed.is_some_and(|tool| frozen.name == tool.name && frozen != tool))
        {
            return Err(Error::IncompatibleModelCatalog);
        }
        let exact_frozen = recover.context.tools.iter().all(|frozen| {
            managed.is_some_and(|tool| frozen == tool)
                || definitions.iter().any(|installed| {
                    crate::runtime::tool::capture::matches_declared_definition(frozen, installed)
                        || (frozen.name == "delegate"
                            && self.runtime.origin(&frozen.name)
                                == Some(crate::runtime::tool::ToolOrigin::Builtin)
                            && Self::prior_delegate_definition(frozen, installed))
                })
        });
        let extras_are_native = definitions
            .iter()
            .filter(|installed| {
                !recover
                    .context
                    .tools
                    .iter()
                    .any(|frozen| frozen.name == installed.name)
            })
            .all(|extra| {
                managed.is_some_and(|tool| extra == tool)
                    || self.runtime.origin(&extra.name)
                        == Some(crate::runtime::tool::ToolOrigin::Builtin)
            });
        if !exact_frozen || !extras_are_native {
            return Err(Error::config(
                "restored epoch requires different tool implementations",
            ));
        }
        let same_agent = match (&self.state.agent_metadata(), &recover.agent) {
            (None, None) => true,
            (Some(expected), Some(actual)) => {
                let actual = actual.current()?;
                expected.name == actual.name
                    && expected.modes == actual.modes
                    && expected.lifecycle_events == actual.lifecycle_events
                    && expected.round_hooks == actual.round_hooks
                    && expected.prompt_overrides == actual.prompt_overrides
                    && expected.tools == actual.tools
                    && expected.variables == actual.variables
            }
            _ => false,
        };
        if !same_agent {
            return Err(Error::config("recovery requires compatible agent metadata"));
        }
        if let Some(mode) = recover.state.selected_mode.as_deref()
            && self
                .agent
                .as_ref()
                .is_none_or(|agent| !agent.modes.iter().any(|entry| entry.name == mode))
        {
            return Err(Error::config("unknown recovered agent mode"));
        }
        if recover.workspace.is_some() {
            tracing::warn!("legacy full-workspace snapshot is inert; restoring conversation only");
        }
        if let Some(mode) = recover.state.selected_mode.as_deref() {
            self.validate_mode(mode)?;
        }
        if self
            .state()
            .communication
            .as_ref()
            .map(|value| &value.identity)
            != recover
                .state
                .communication
                .as_ref()
                .map(|value| &value.identity)
        {
            return Err(Error::config(
                "recovery cannot replace or upgrade the Session communication identity",
            ));
        }
        Context::from_snapshot(recover.context.clone())
    }

    #[cfg(feature = "wasm")]
    pub(super) fn compare_agent_projection(
        &self,
        recover: &mut Recover,
        registry: &crate::runtime::tool::ToolRegistry,
        expected: Option<&AgentInfo>,
    ) -> Result<ProjectionChange, Error> {
        let Some(binding) = self.runtime.agent_binding() else {
            return Ok(ProjectionChange::Unchanged);
        };
        if recover.state.agent_component.as_deref() != Some(binding.component()) {
            return Err(Error::config(
                "recovery requires the exact frozen Agent component",
            ));
        }
        let old = recover
            .state
            .agent_tools
            .as_ref()
            .ok_or_else(|| Error::config("recovery requires frozen Agent tool ownership"))?;
        let current = registry.agent_tool_names(binding.identity());
        let owned = |name: &String| old.binary_search(name).is_ok();
        let admitted = |name: &String| current.binary_search(name).is_ok();
        if old
            .iter()
            .any(|name| !admitted(name) && registry.origin(name).is_some())
            || recover
                .context
                .tools
                .iter()
                .any(|tool| !owned(&tool.name) && admitted(&tool.name))
        {
            return Err(Error::config(
                "restored Agent tools require the original Guest owner",
            ));
        }
        let mut system = None;
        let mut permissions_changed = false;
        if let (Some(expected), Some(historical)) = (expected, &recover.agent) {
            let previous = historical.current()?;
            if previous.name != expected.name
                || previous.modes.len() != expected.modes.len()
                || previous.lifecycle_events != expected.lifecycle_events
                || previous.round_hooks != expected.round_hooks
                || previous.prompt_overrides != expected.prompt_overrides
            {
                return Err(Error::config("recovery requires compatible agent metadata"));
            }
            for (before, after) in previous.modes.iter().zip(&expected.modes) {
                if before.name != after.name
                    || before.role != after.role
                    || before.prompt != after.prompt
                    || before.description != after.description
                {
                    return Err(Error::config(
                        "recovery requires the frozen Agent mode identity",
                    ));
                }
                permissions_changed |= before.permissions != after.permissions;
            }
            if old.iter().any(|name| {
                !previous.tools.iter().any(|tool| {
                    &tool.name == name
                        && recover.context.tools.iter().any(|frozen| {
                            crate::runtime::tool::capture::matches_declared_definition(tool, frozen)
                        })
                })
            }) {
                return Err(Error::config(
                    "frozen Agent tool differs from its recorded definition",
                ));
            }
            if previous.variables != expected.variables {
                let rendered = self.prompt_config.render_system(Some(expected))?;
                if rendered != recover.context.system {
                    system = Some(rendered);
                }
            }
            recover.agent = Some(expected.clone().into());
        }
        let definitions = registry.definitions();
        let prefix_changed = system.is_some()
            || *old != current
            || recover.context.tools.iter().any(|tool| {
                owned(&tool.name)
                    && !definitions.iter().any(|installed| {
                        crate::runtime::tool::capture::matches_declared_definition(tool, installed)
                    })
            });
        if !prefix_changed && !permissions_changed {
            return Ok(ProjectionChange::Unchanged);
        }
        if recover.continuation.is_some() {
            return Err(Error::config(
                "cannot replace the Agent projection during a suspended turn",
            ));
        }
        // Permissions are enforced by the controller and projected through
        // SessionState. Publish them without touching the frozen model prefix.
        if !prefix_changed {
            return Ok(ProjectionChange::Permissions);
        }
        // Retain every non-Guest definition verbatim. Never adopt a newly
        // available builtin, Client tool or managed effect as part of Resolve.
        let mut tools = recover
            .context
            .tools
            .iter()
            .filter(|tool| !owned(&tool.name))
            .cloned()
            .collect::<Vec<_>>();
        tools.extend(
            definitions
                .into_iter()
                .filter(|tool| admitted(&tool.name))
                .map(|mut tool| {
                    tool.parameters.sort_all_objects();
                    tool
                }),
        );
        let mut context = Context::from_snapshot(recover.context.clone())?;
        context.replace_agent_projection(tools, system)?;
        recover.context = context.snapshot()?;
        recover.state.agent_tools = Some(current);
        Ok(ProjectionChange::Prefix)
    }

    pub(crate) async fn install_initial(&self, recover: Recover) -> Result<(), Error> {
        recover.validate()?;
        let historical = recover.clone();
        #[cfg(feature = "wasm")]
        let (recover, projection_changed, prefix_changed) = {
            if let Some(binding) = self.runtime.agent_binding()
                && recover.state.selected_mode.as_deref() != Some(binding.resolved_mode())
            {
                return Err(Error::config(
                    "Resolved Agent mode differs from the selected checkpoint",
                ));
            }
            let mut candidate = recover;
            let change = self.compare_agent_projection(
                &mut candidate,
                &self.runtime.registry(),
                self.agent.as_ref(),
            )?;
            (
                candidate,
                change != ProjectionChange::Unchanged,
                change == ProjectionChange::Prefix,
            )
        };
        #[cfg(not(feature = "wasm"))]
        let (projection_changed, prefix_changed) = (false, false);
        let prepared = self.prepare_restore_model(&recover).await?;
        let registry = self.prepare_recovery_registry(&recover, prepared.as_ref(), None)?;
        let context = match &registry {
            Some(registry) => self.validate_recover_catalog(&recover, &registry.definitions())?,
            None => self.validate_recover(&recover)?,
        };
        // Validate the exact effect delta before any recovery reconciliation.
        let model_changed =
            self.validate_recovered_model_context(&recover, &context, prepared.as_ref())?;
        if let Some(route) = &self.route {
            route.validate_restore(&recover).await?;
        }
        let route_refresh = self.refresh_required(&recover);
        let selected_history = self.journal.has_selected_history().await;
        let (recover, context) = self.live_recovery(
            recover,
            context,
            route_refresh,
            model_changed,
            prepared.as_ref(),
        )?;
        #[cfg(feature = "wasm")]
        if self.journal.supports_file_versions() {
            let session = self.state.processes().session_id().to_owned();
            if let Some(ledger) = self.journal.load_file_versions(&session).await?
                && (!selected_history
                    || !self
                        .host
                        .as_ref()
                        .and_then(|host| host.file_version_authority())
                        .is_some_and(|host| ledger.matches(&host, context.epoch())))
            {
                self.journal.retire_file_versions(&session).await?;
            }
        }
        self.reconcile_recovered_dialogues(historical.state.dialogue_turn.as_ref())
            .await?;
        if let Some(registry) = registry {
            let controller = self.runtime.permission_controller();
            let origins = registry.origins();
            let defaults = registry.provider_defaults()?;
            let policy = controller
                .tool_config(&origins, &defaults, &[])
                .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
            self.runtime
                .publish_catalog(registry, defaults, policy)
                .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        }
        // Attachment has not selected a new Journal head. Publish the live
        // pending-epoch delta over the already-selected original below.
        let refresh = route_refresh || model_changed || prefix_changed;
        // A cold fork has a selected checkpoint before it has a destination
        // navigation baseline. Only the successful creation commit certifies it.
        let certified =
            selected_history && !refresh && !recover.state.agent_startup().pending_fork();
        *self
            .navigation
            .epoch
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = certified.then_some(context.epoch());
        self.install_policy_mode(recover.state.selected_mode.as_deref())?;
        self.bind_frozen_tools(&recover.context.tools);
        self.state.executions().release_for_restore().await?;
        self.state.executions().restore(&recover.state.executions)?;
        if let Some(route) = &self.route {
            route.restore(&recover).await?;
        }
        // Initial attachment has not published a Journal selection. A fresh fork
        // still needs its first checkpoint; only suppress restoration's own
        // execution notification here, without a selected-checkpoint witness.
        self.navigation
            .task_persisted_generation
            .fetch_max(self.state.executions().generation(), Ordering::SeqCst);
        *self
            .delegation
            .parent_relationship
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = recover.state.parent_relationship.clone();
        let focus = recover
            .state
            .communication
            .as_ref()
            .filter(|value| value.identity.depth == 1)
            .map(|value| value.focus.clone());
        self.remember_durable_carrier_consumption(&historical)?;
        self.state.replace(recover.state);
        if let Some(focus) = focus {
            self.state.install_focused_references(focus)?;
        }
        self.reset_communication_endpoints()?;
        self.sync_context_usage(&context)?;
        self.sync_continuation_turn_state(&context, recover.continuation.as_ref());
        self.admitted_inputs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rebuild_from_context(
                &context,
                self.state().turn_id,
                recover.continuation.as_ref(),
                &self.state().slash_item_prefixes,
            );
        *self
            .context
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = context;
        *self
            .navigation
            .continuation
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = recover.continuation;
        *self
            .navigation
            .cache_report
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = recover.cache_report;
        self.navigation.restored.store(true, Ordering::SeqCst);
        // Child assembly must verify the selected cursor and reattach to the
        // parent before writing. Its first ordinary checkpoint carries the delta.
        if (model_changed || projection_changed)
            && selected_history
            && self.kind != crate::SessionKind::Delegated
        {
            self.commit_model_environment().await?;
        }
        Ok(())
    }

    fn prior_delegate_definition(
        frozen: &microcrab_protocol::ToolDefinition,
        installed: &microcrab_protocol::ToolDefinition,
    ) -> bool {
        let mut previous = installed.clone();
        if let Some(properties) = previous.parameters["properties"].as_object_mut() {
            properties.remove("interaction");
            properties.remove("references");
            if let Some(input) = properties.get_mut("input") {
                input["description"]=Value::String("Task instructions including all context the child needs. Required, nonempty and not whitespace-only; null is invalid.".into());
            }
        }
        if &previous == frozen {
            return true;
        }
        previous.parameters["required"] = serde_json::json!(["target", "input"]);
        if let Some(parameters) = previous.parameters.as_object_mut() {
            parameters.remove("allOf");
        }
        if let Some(properties) = previous.parameters["properties"].as_object_mut() {
            properties.remove("action");
            properties.remove("child_id");
        }
        if let Some(description) =
            previous.parameters["properties"]["target"]["description"].as_str()
        {
            previous.parameters["properties"]["target"]["description"] =
                Value::String(description.replace("<delegatable_agents>", "<subagents>"));
        }
        &previous == frozen
    }

    fn refresh_required(&self, _recover: &Recover) -> bool {
        self.route
            .as_ref()
            .is_some_and(|route| route.refresh_context_on_restore())
    }

    fn validate_recovered_model_context(
        &self,
        recover: &Recover,
        context: &Context,
        prepared: Option<&crate::PreparedModelAdmission>,
    ) -> Result<bool, Error> {
        match prepared {
            Some(prepared) => self.model_catalog_candidate(
                &mut context.clone(),
                prepared,
                recover.continuation.is_some(),
            ),
            None => Ok(false),
        }
    }

    fn live_recovery(
        &self,
        mut recover: Recover,
        mut context: Context,
        route_refresh: bool,
        model_changed: bool,
        prepared: Option<&crate::PreparedModelAdmission>,
    ) -> Result<(Recover, Context), Error> {
        if model_changed {
            self.model_catalog_candidate(
                &mut context,
                prepared.expect("managed catalog changed"),
                false,
            )?;
            // The selected immutable checkpoint retains the historical dialogue
            // certificate; carrier consumption is remembered from that original.
            if route_refresh {
                recover.state.dialogue_turn = None;
            }
        }
        if route_refresh {
            self.refresh_live_recover(&recover, context)
        } else {
            recover.context = context.snapshot()?;
            recover.validate()?;
            Ok((recover, context))
        }
    }

    async fn commit_model_environment(&self) -> Result<(), Error> {
        let context = self
            .context
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // The recovered selection is acknowledged first. This is a separate
        // internal checkpoint, never a rewrite of the selected historical node.
        self.persist(&context, None).await?;
        Ok(())
    }

    fn refresh_live_recover(
        &self,
        original: &Recover,
        mut context: Context,
    ) -> Result<(Recover, Context), Error> {
        // Upgrade only installed builtin names already present in the frozen
        // catalog. External/client tool definitions retain their exact authority;
        // the Context owner archives the old catalog for historical call checks.
        let installed = self.runtime.definitions();
        let tools = context
            .frozen_tools()
            .iter()
            .map(|frozen| {
                if self.runtime.origin(&frozen.name)
                    == Some(crate::runtime::tool::ToolOrigin::Builtin)
                {
                    let mut tool = installed
                        .iter()
                        .find(|tool| tool.name == frozen.name)
                        .cloned()
                        .unwrap_or_else(|| frozen.clone());
                    tool.parameters.sort_all_objects();
                    tool
                } else {
                    frozen.clone()
                }
            })
            .collect();
        context.replace_tools_for_recovery(tools)?;
        context.refresh_recovery_epoch()?;
        let mut live = original.clone();
        live.context = context.snapshot()?;
        live.state.epoch_id = context.epoch();
        live.validate()?;
        Ok((live, context))
    }

    pub(crate) async fn recover(self: &Arc<Self>, recover: Recover) -> Result<(), Error> {
        self.recover_impl(recover, None).await
    }
    pub(crate) async fn recover_with_external_tools(
        self: &Arc<Self>,
        recover: Recover,
        tools: Vec<Arc<dyn crate::runtime::tool::Tool>>,
    ) -> Result<(), Error> {
        self.recover_impl(recover, Some(tools)).await
    }
    fn prepare_recovery_registry(
        &self,
        recover: &Recover,
        prepared: Option<&crate::PreparedModelAdmission>,
        tools: Option<Vec<Arc<dyn crate::runtime::tool::Tool>>>,
    ) -> Result<Option<Arc<crate::runtime::tool::ToolRegistry>>, Error> {
        let registry = match prepared {
            Some(prepared) => Some(self.model_registry(prepared, tools)?),
            None => tools
                .map(|tools| self.runtime.prepare_external_tools(tools))
                .transpose()?,
        };
        let source = registry.clone().unwrap_or_else(|| self.runtime.registry());
        #[cfg(feature = "wasm")]
        if let Some(binding) = self.runtime.agent_binding()
            && recover.state.agent_tools.as_ref()
                != Some(&source.agent_tool_names(binding.identity()))
        {
            return Err(Error::config(
                "restored Agent tools require the original Guest owner",
            ));
        }
        Ok(source
            .for_frozen_report(&recover.context.tools)?
            .map(Arc::new)
            .or(registry))
    }

    async fn validate_recover_inputs(
        &self,
        recover: &Recover,
        tools: Option<Vec<Arc<dyn crate::runtime::tool::Tool>>>,
    ) -> Result<RecoveryInputs, Error> {
        // Only initial attachment may adopt a fork's pre-start checkpoint.
        // Live recovery and travel must not restore first-attempt eligibility.
        let startup = recover.state.agent_startup();
        if startup != crate::state::AgentStartup::Published {
            return Err(Error::config(if startup.pending_fork() {
                "cannot navigate to pending fork initialization"
            } else {
                "cannot navigate to incomplete Agent initialization"
            }));
        }
        let prepared = self.prepare_restore_model(recover).await?;
        let registry = self.prepare_recovery_registry(recover, prepared.as_ref(), tools)?;
        let context = match &registry {
            Some(registry) => self.validate_recover_catalog(recover, &registry.definitions())?,
            None => self.validate_recover(recover)?,
        };
        let model_changed =
            self.validate_recovered_model_context(recover, &context, prepared.as_ref())?;
        let issued_mode_generation = self
            .mode_config
            .configured_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0;
        if let Some(route) = &self.route {
            route.validate_restore(recover).await?;
        }
        if self.refresh_required(recover) || model_changed {
            self.live_recovery(
                recover.clone(),
                context,
                self.refresh_required(recover),
                model_changed,
                prepared.as_ref(),
            )?;
        }
        Ok(RecoveryInputs {
            prepared,
            issued_mode_generation,
            model_changed,
        })
    }

    async fn apply_recovery_locked(
        self: &Arc<Self>,
        recover: Recover,
        inputs: RecoveryInputs,
        tools: Option<Vec<Arc<dyn crate::runtime::tool::Tool>>>,
    ) -> Result<(), Error> {
        let RecoveryInputs {
            prepared,
            issued_mode_generation,
            model_changed,
        } = inputs;
        let registry = self.prepare_recovery_registry(&recover, prepared.as_ref(), tools)?;
        let context = match &registry {
            Some(registry) => self.validate_recover_catalog(&recover, &registry.definitions())?,
            None => self.validate_recover(&recover)?,
        };
        let selected_mode = recover.state.selected_mode.as_deref();
        let agent = self.state.agent_metadata();
        // A mode choice can change during Journal I/O. Both choices must use
        // the admitted Guest metadata, not the original builder's permissions.
        let permissions_for = |selected: Option<&str>| {
            agent
                .as_ref()
                .and_then(|agent| {
                    agent
                        .modes
                        .iter()
                        .find(|mode| Some(mode.name.as_str()) == selected)
                })
                .map(|mode| mode.permissions.as_slice())
                .unwrap_or(&[])
        };
        let agent_name = agent
            .as_ref()
            .map(|agent| agent.name.as_str())
            .unwrap_or("");
        let provider = registry
            .as_ref()
            .map(|registry| registry.provider_defaults())
            .transpose()?;
        if let (Some(registry), Some(provider)) = (&registry, &provider) {
            self.runtime
                .permission_controller()
                .tool_config_for_mode(
                    &registry.origins(),
                    provider,
                    permissions_for(selected_mode),
                    agent_name,
                    selected_mode.unwrap_or(""),
                )
                .map_err(|error| {
                    Error::config_with_private(error.public_reason(), error.to_string())
                })?;
        }
        // History selection restores conversation, never filesystem bytes directly.
        // The creator's selected node stays byte-for-byte intact; subsequent
        // new checkpoints omit its inert legacy snapshot.
        let mut transition = FaultOnDrop {
            faulted: &self.faulted,
            armed: true,
        };
        if let Some(route) = &self.route {
            route.validate_restore(&recover).await?;
        }
        let (live_recover, context) = self.live_recovery(
            recover.clone(),
            context,
            self.refresh_required(&recover),
            model_changed,
            prepared.as_ref(),
        )?;
        self.flush_durable_carrier_consumption_locked().await?;
        // Fence aliases BEFORE moving the durable selection. If movement
        // fails or ACK is lost, conservatively require a reread on either head.
        self.journal
            .retire_file_versions(self.state.processes().session_id())
            .await?;
        self.journal.recovered(recover.clone()).await?;
        self.remember_durable_carrier_consumption(&recover)?;
        self.reconcile_recovered_dialogues(recover.state.dialogue_turn.as_ref())
            .await?;
        let selected_recover = recover;
        let recover = live_recover;
        if let Some(route) = &self.route {
            route.restore(&recover).await?;
        }
        {
            let mut configured_mode = self
                .mode_config
                .configured_mode
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let live_mode = (configured_mode.0 != issued_mode_generation)
                .then(|| configured_mode.1.clone())
                .flatten();
            let effective_mode = live_mode
                .as_deref()
                .or(recover.state.selected_mode.as_deref());
            let effective_guest = permissions_for(effective_mode);
            if let (Some(registry), Some(provider)) = (registry, provider) {
                let controller = self.runtime.permission_controller();
                let mut published = false;
                for _ in 0..3 {
                    let snapshot = controller
                        .tool_config_for_mode(
                            &registry.origins(),
                            &provider,
                            effective_guest,
                            agent_name,
                            effective_mode.unwrap_or(""),
                        )
                        .map_err(|error| {
                            Error::config_with_private(error.public_reason(), error.to_string())
                        })?;
                    match self
                        .runtime
                        .publish_catalog(registry.clone(), provider.clone(), snapshot)
                    {
                        Ok(()) => {
                            published = true;
                            break;
                        }
                        Err(crate::policy::PermissionError::StalePolicy) => continue,
                        Err(error) => {
                            return Err(Error::config_with_private(
                                error.public_reason(),
                                error.to_string(),
                            ));
                        }
                    }
                }
                if !published {
                    return Err(Error::config(
                        "permission changed during recovered tool publication",
                    ));
                }
            } else {
                self.install_policy_mode(effective_mode)?;
            }
            self.bind_frozen_tools(&recover.context.tools);
            self.state.executions().restore(&recover.state.executions)?;
            self.wake_stuck_tracker
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset();
            let recovered_turn_id = recover.state.turn_id;
            {
                let context = self.context.lock().unwrap_or_else(|e| e.into_inner());
                self.sync_continuation_turn_state(&context, recover.continuation.as_ref());
                self.admitted_inputs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .rebuild_from_context(
                        &context,
                        recovered_turn_id,
                        recover.continuation.as_ref(),
                        &recover.state.slash_item_prefixes,
                    );
            }
            self.last_wake_evaluation.send_replace(None);
            // Registry restoration publishes an observation change. It belongs
            // to this selection, not a new execution checkpoint or undo branch.
            // The endpoint fence prevents persistence before this acknowledgment.
            self.acknowledge_recovered_checkpoint(&selected_recover);
            *self
                .navigation
                .epoch
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = (recover.context.epoch
                == selected_recover.context.epoch)
                .then_some(recover.context.epoch);
            *self
                .delegation
                .parent_relationship
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = recover.state.parent_relationship.clone();
            let focus = recover
                .state
                .communication
                .as_ref()
                .filter(|value| value.identity.depth == 1)
                .map(|value| value.focus.clone());
            self.state.replace(recover.state);
            if let Some(focus) = focus {
                self.state.install_focused_references(focus)?;
            }
            self.reset_communication_endpoints()?;
            if let Some(mode) = live_mode.as_ref() {
                self.state
                    .update(|state| state.selected_mode = Some(mode.clone()));
            } else {
                configured_mode.1 = None;
            }
        }
        self.restore_communication_inbox_locked().await?;
        let cleared_wake = self
            .inbox
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_unclaimed_agent_wake();
        if let Some(anchor) = cleared_wake.and_then(|wake| wake.span_anchor) {
            crate::observation::lifecycle::complete_wake_delivery(
                self.auditor.as_ref(),
                anchor,
                self.state.processes().session_id(),
                self.lifecycle_subagent_id().as_deref(),
                None,
                microcrab_auditor::LifecycleSpanOutcome::Cancelled,
                Some("restored"),
            );
        }
        self.mode_config.applied_tools.store(0, Ordering::Release);
        *lock_unpoisoned(&self.pending_self_compact) = None;
        self.self_compacted_this_turn
            .store(false, Ordering::Release);
        self.compact_boundary_aborted
            .store(false, Ordering::Release);
        self.pending_rename_requested
            .store(false, Ordering::Release);
        self.rename_requested_this_turn
            .store(false, Ordering::Release);
        self.sync_context_usage(&context)?;
        *self
            .context
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = context;
        *self
            .navigation
            .continuation
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = recover.continuation;
        *self
            .navigation
            .cache_report
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = recover.cache_report;
        self.navigation.restored.store(true, Ordering::SeqCst);
        transition.armed = false;
        Ok(())
    }

    async fn finish_recovery_unlocked(
        self: &Arc<Self>,
        model_changed: bool,
        token: &CancellationToken,
    ) -> Result<(), Error> {
        let mut transition = FaultOnDrop {
            faulted: &self.faulted,
            armed: true,
        };
        if model_changed {
            self.commit_model_environment().await?;
        }
        self.load_references(token).await?;
        self.boundary(Boundary::SessionRestored, token).await?;
        self.started.store(true, Ordering::SeqCst);
        transition.armed = false;
        self.prepare_restored_session(token).await
    }

    async fn recover_impl(
        self: &Arc<Self>,
        recover: Recover,
        tools: Option<Vec<Arc<dyn crate::runtime::tool::Tool>>>,
    ) -> Result<(), Error> {
        // Reject malformed/incompatible requests before interrupting live work.
        let inputs = self
            .validate_recover_inputs(&recover, tools.clone())
            .await?;
        let model_changed = inputs.model_changed;
        let operation = self.reserve_replacement().await?;
        let inner = self.clone();
        tokio::spawn(async move {
            let _operation = operation;
            inner.ensure_open()?;
            // Producers outlive foreground turns. Await their actual cleanup
            // acknowledgement before publishing any historical selection or policy;
            // failed cleanup retains its owner and prevents Journal publication.
            inner.state.executions().quiesce_for_restore().await?;
            inner
                .processes
                .quiesce_session_for_restore(inner.state.processes().session_id())
                .await?;
            let token = CancellationToken::new();
            inner.register_replacement_token(&token)?;
            let _active = TurnGuard {
                inner: inner.clone(),
                clear: false,
            };
            let _cancel = CancelOnDrop(token.clone());
            inner.ensure_open()?;
            let communication = inner.communication.transaction.lock().await;
            let fence = inner.endpoint.fence().await?;
            inner.state.executions().release_for_restore().await?;
            inner.apply_recovery_locked(recover, inputs, tools).await?;
            drop(fence);
            drop(communication);
            inner.finish_recovery_unlocked(model_changed, &token).await
        })
        .await
        .map_err(|_| Error::tool("recovery worker failed; recover from durable state"))?
    }
}

impl RoundRecorder for SessionInner {
    fn check_tool_settlement(&self, cleanup_unacknowledged: bool) -> Result<(), Error> {
        if cleanup_unacknowledged {
            self.faulted.store(true, Ordering::Release);
            return Err(Error::ExecutionInterrupted);
        }
        if self.faulted.load(Ordering::Acquire) {
            return Err(Error::config("session faulted; create a new session"));
        }
        Ok(())
    }

    fn set_model_retry_ready(&self, ready: bool) {
        self.model_retry_ready.store(ready, Ordering::Release);
    }
    fn record_tool_executed(&self) {
        self.turn_tool_calls_executed.fetch_add(1, Ordering::AcqRel);
    }
    fn build_continuation(
        &self,
        next_round: usize,
        unattended_rounds: usize,
        usage: microcrab_protocol::Usage,
        request_prepared: bool,
        state_observation_pending: bool,
    ) -> RoundContinuation {
        let pending_slash = self
            .active_pending_slash
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let turn_tool_calls_executed = self.turn_tool_calls_executed.load(Ordering::Acquire);
        let turn_start_item_index = {
            let (cursor_epoch, cursor_len) = *self
                .turn_context_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (cursor_epoch == self.state().epoch_id).then_some(cursor_len)
        };
        RoundContinuation {
            next_round,
            unattended_rounds,
            usage,
            request_prepared,
            state_observation_pending,
            pending_slash,
            turn_tool_calls_executed,
            turn_start_item_index,
        }
    }
    async fn wait_for_steer(&self) {
        self.inbox.wait_for_steer().await;
    }
    fn request_route(&self, content: &crate::context::Content) -> Result<Option<String>, Error> {
        let configured = self
            .auto_compaction
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some((policy, estimator)) = configured else {
            return Ok(None);
        };
        if !policy.enabled {
            return Ok(None);
        }
        // Route resolution does not depend on whether the request contains an
        // image whose cost the text heuristic cannot price.
        let mut probe = content.clone();
        probe.items.clear();
        Ok(estimator.estimate(&probe)?.map(|estimate| estimate.route))
    }
    async fn resolve_output_tokens(&self, fallback: u32) -> Result<u32, Error> {
        match self.route.as_ref() {
            Some(route) => Ok(route
                .output_tokens()
                .await?
                .map_or(fallback, std::num::NonZeroU32::get)),
            None => Ok(fallback),
        }
    }
    async fn compact_boundary(
        &self,
        context: &mut Context,
        continuation: Option<RoundContinuation>,
        final_round: bool,
        output_tokens: u32,
        cancellation: &CancellationToken,
    ) -> Result<(), Error> {
        let pending_self = self
            .pending_self_compact
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(pending) = pending_self {
            return self
                .self_compact_settled(
                    pending,
                    context,
                    continuation,
                    final_round,
                    output_tokens,
                    cancellation,
                )
                .await;
        }
        self.auto_compact_settled(
            context,
            continuation,
            final_round,
            output_tokens,
            cancellation,
        )
        .await
    }
    fn round_exhaustion(&self) -> crate::budget::Exhaustion {
        self.round_limit_callback
            .as_ref()
            .map_or(crate::budget::Exhaustion::Stop, |callback| {
                crate::budget::Exhaustion::Ask(callback.clone())
            })
    }
    fn stop_at_round_limit(&self) {
        self.inbox
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .downgrade_framework();
    }
    async fn admit_step(
        &self,
        _: &State,
        context: &mut Context,
        allow_framework: bool,
        sending: bool,
        round: usize,
        _: &dyn Auditor,
        cancellation: &CancellationToken,
    ) -> Result<crate::runtime::handler::StepAdmission, Error> {
        self.admit_inbox_step(context, allow_framework, sending, round, cancellation)
            .await
    }
    fn observe_context(&self, context: &Context) -> Result<(), Error> {
        let measurement = context.measure()?;
        self.sync_context_usage(context)?;
        {
            // The foreground owns mutation of its local Context. Publish only
            // admitted material, together with its measurement, for live reads.
            // Match with_context_measurement's lock order; never hold either
            // owner across IO or publish a synthetic recovery/task receipt here.
            let mut live = self
                .live_context_measurement
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let mut visible = self
                .context
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *visible = context.clone();
            *live = Some(measurement);
        }
        self.context_measurement_changes.send_replace(());
        Ok(())
    }
    async fn record_task_admission(&self, context: &Context) -> Result<(), Error> {
        // Foreground owns the operation reservation. Preserve the generated
        // response with real task receipts, and explicitly mark not-yet-admitted
        // siblings as unexecuted. Restart has no automatic model continuation or
        // tool replay, even if the previous settled round had a continuation.
        let _fence = self.endpoint.fence().await?;
        let tasks = self.state.executions();
        let rows = tasks.snapshot();
        let admission = AdmissionCheckpoint::from_context(context)?;
        let mut context = context.clone();
        for call_id in context.pending_call_ids() {
            let result = rows
                .iter()
                .find(|row| row.call_id == call_id)
                .map(|row| {
                    tasks.receipt(row.execution_id, false).unwrap_or_else(|_| {
                        "{\"error\":\"execution admitted; inspect its history before retrying\"}".into()
                    })
                })
                .unwrap_or_else(|| {
                    "{\"error\":\"not executed; interrupted before invocation admission\"}".into()
                });
            context.append_tool_result(call_id, result)?;
        }
        let task_generation = self.state.executions().generation();
        let mut state = self.state.recovery_snapshot();
        state.turn_id = None;
        state.round_id = None;
        let recover = Recover {
            state,
            context: context.snapshot()?,
            continuation: None,
            workspace: None,
            cache_report: self
                .navigation
                .cache_report
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
            agent: self.state.agent_metadata().map(Into::into),
            prompt_config: Some(self.prompt_config.clone()),
        };
        recover.validate()?;
        admission.validate(&recover)?;
        let mut guard = FaultOnDrop {
            faulted: &self.faulted,
            armed: true,
        };
        self.commit_recover_provenance(recover, None, Some(admission))
            .await?;
        self.acknowledge_checkpoint(task_generation);
        guard.armed = false;
        Ok(())
    }
    async fn record(
        &self,
        context: &Context,
        continuation: Option<RoundContinuation>,
    ) -> Result<(), Error> {
        self.persist(context, continuation).await.map(|_| ())
    }
}
