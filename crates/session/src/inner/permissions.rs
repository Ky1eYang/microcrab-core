//! User policy edits and explicit external-catalog epoch admission.
use super::*;
use crate::policy::{
    CurrentPermissionList, CurrentToolPermission, ListBudget, Matcher, PermissionConfig,
    PermissionController, PermissionError, PermissionInventory, PermissionInventoryMode,
    PermissionInventoryRule, PermissionInventoryTool, PermissionList, PermissionListError,
    PermissionListView, PolicySnapshot,
};
use crate::runtime::handler::permissions::AppliedCatalog;

#[cfg(feature = "wasm")]
pub(super) struct ProjectionGuard<'a>(&'a AtomicBool);

#[cfg(feature = "wasm")]
impl Drop for ProjectionGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) struct AgentRefresh {
    #[cfg(feature = "wasm")]
    host_info: Arc<Result<String, String>>,
    pub(super) mode: String,
    pub(super) agent: AgentInfo,
    owned: Vec<String>,
}

impl SessionInner {
    pub(crate) fn permission_list(
        &self,
        view: PermissionListView,
    ) -> Result<PermissionList, PermissionListError> {
        let controller = self.runtime.permission_controller();
        let (generation, position, catalog, policy) = self.permission_list_position()?;
        let revision = policy.revision;
        let lineage = controller.lineage()?;
        controller.ensure_witness(revision, &lineage)?;
        let mut budget = ListBudget::new();
        let tools = catalog.policy_rows(&policy, &lineage, &mut budget)?;
        let inventory = match view {
            PermissionListView::Current => None,
            PermissionListView::Management => Some(self.permission_management(
                &controller,
                &catalog,
                &policy,
                &lineage,
                &tools,
                &mut budget,
            )?),
        };
        let current = CurrentPermissionList {
            runtime_instance_id: position.0.clone(),
            catalog_revision: catalog.revision().to_string(),
            policy_revision: policy.revision.to_string(),
            ancestor_witness: PermissionController::ancestor_witness(&lineage),
            agent: policy.config.agent.clone(),
            mode: policy.config.mode.clone(),
            tools,
        };
        let list = match inventory {
            Some(tool_inventory) => PermissionList::Management {
                current,
                policy,
                tool_inventory,
            },
            None => PermissionList::Current { current },
        };
        // Include envelope, config and collection delimiters in
        // the exact byte bound. No response allocation is needed for counting.
        ListBudget::new().charge(&list)?;
        let (latest_generation, latest_position, latest_catalog, latest_policy) =
            self.permission_list_position()?;
        if latest_generation != generation
            || latest_position != position
            || !catalog.matches(&latest_catalog)
            || latest_policy.revision != revision
        {
            return Err(PermissionError::StalePolicy.into());
        }
        controller.ensure_witness(revision, &lineage)?;
        self.ensure_open()
            .map_err(|_| PermissionListError::Unavailable)?;
        if self.replacing.load(Ordering::Acquire) {
            return Err(PermissionListError::Busy);
        }
        Ok(list)
    }

    /// `select_mode_now` can publish outside the turn operation latch. Its
    /// existing mode guard keeps selected State and applied policy coherent.
    /// A regular active turn does not itself exclude a current-list read.
    #[expect(clippy::type_complexity)]
    fn permission_list_position(
        &self,
    ) -> Result<
        (
            u64,
            (String, Option<String>),
            AppliedCatalog,
            PolicySnapshot,
        ),
        PermissionListError,
    > {
        self.ensure_open()
            .map_err(|_| PermissionListError::Unavailable)?;
        let mode = self
            .mode_config
            .configured_mode
            .try_lock()
            .map_err(|error| match error {
                std::sync::TryLockError::WouldBlock => PermissionListError::Busy,
                std::sync::TryLockError::Poisoned(_) => PermissionListError::Unavailable,
            })?;
        if self.replacing.load(Ordering::Acquire) {
            return Err(PermissionListError::Busy);
        }
        let position = self.state.permission_position();
        let (catalog, policy) = self.runtime.observe_applied_policy()?;
        if position.1.as_deref().unwrap_or_default() != policy.config.mode {
            return Err(PermissionError::StalePolicy.into());
        }
        self.ensure_open()
            .map_err(|_| PermissionListError::Unavailable)?;
        Ok((mode.0, position, catalog, policy))
    }

    fn permission_management(
        &self,
        controller: &PermissionController,
        catalog: &AppliedCatalog,
        policy: &PolicySnapshot,
        lineage: &[(Arc<PermissionController>, PolicySnapshot)],
        current_rows: &[CurrentToolPermission],
        budget: &mut ListBudget,
    ) -> Result<PermissionInventory, PermissionListError> {
        let origins = catalog.registry().origins();
        let mut modes = Vec::new();
        let mut add_mode = |name: &str,
                            metadata: Option<&microcrab_agent_types::AgentMode>|
         -> Result<(), PermissionListError> {
            let current = name == policy.config.mode;
            let projection = match metadata {
                Some(mode) if !current => controller.inventory_mode(
                    &origins,
                    &mode.permissions,
                    &policy.config.agent,
                    name,
                )?,
                _ => policy.clone(),
            };
            if projection.revision != policy.revision {
                return Err(PermissionError::StalePolicy.into());
            }
            budget.charge(&projection.config)?;
            let mut tools = Vec::new();
            let mut compiled = Vec::new();
            let owners: Vec<_> = std::iter::once(controller.provenance(&projection))
                .chain(
                    lineage
                        .iter()
                        .map(|(owner, snapshot)| owner.provenance(snapshot)),
                )
                .collect();
            for ((name, description), row) in
                catalog.registry().tool_descriptions().zip(current_rows)
            {
                let tool = PermissionInventoryTool {
                    name: name.to_owned(),
                    description: description.to_owned(),
                };
                budget.charge(&tool)?;
                tools.push(tool);
                let compiled_policy = if current {
                    row.policy.clone()
                } else {
                    PermissionController::compile_witness(&projection, lineage, name)?
                };
                let rule = PermissionInventoryRule {
                    tool: Matcher::Exact(name.to_owned()),
                    policy: compiled_policy,
                    owners: owners.clone(),
                };
                budget.charge(&rule)?;
                compiled.push(rule);
            }
            let description = metadata.map(|mode| mode.description.clone());
            let prompt = metadata.map(|mode| mode.prompt.clone());
            budget.charge(&description)?;
            budget.charge(&prompt)?;
            modes.push(PermissionInventoryMode {
                name: name.to_owned(),
                description,
                prompt,
                current,
                tools,
                policy: projection.config,
                compiled,
            });
            Ok(())
        };
        let mut found_current = false;
        if let Some(agent) = self.state.agent_metadata() {
            for mode in &agent.modes {
                if crate::session::mode_role_eligible(self.is_main, mode.role) {
                    found_current |= policy.config.mode == mode.name;
                    add_mode(&mode.name, Some(mode))?;
                }
            }
        }
        if !found_current {
            add_mode(&policy.config.mode, None)?;
        }
        Ok(PermissionInventory {
            agent: policy.config.agent.clone(),
            modes,
        })
    }

    pub(crate) fn replace_permissions(
        &self,
        expected_revision: u64,
        config: PermissionConfig,
    ) -> Result<PolicySnapshot, PermissionError> {
        self.ensure_open()
            .map_err(|error| PermissionError::InvalidConfiguration(error.to_string()))?;
        self.runtime
            .permission_controller()
            .replace_user(expected_revision, config)
    }

    /// Admission is serialized with turns and variable writes. Validate the next
    /// Context and policy before durable commit; a failed commit faults this owner
    /// because its durable effect may be unknown. No pending invocation is replayed.
    pub(crate) async fn replace_external_tools(
        self: &Arc<Self>,
        tools: Vec<Arc<dyn crate::runtime::tool::Tool>>,
    ) -> Result<(), Error> {
        self.ensure_open()?;
        // Validate without replacing the applied registry or an active lease.
        let registry = self.runtime.prepare_external_tools(tools.clone())?;
        if let Some(owner) = &self.model_admission {
            registry.validate_model_owner(owner.as_ref())?;
        }
        let mut configured = self
            .mode_config
            .pending_tools
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let generation = configured
            .as_ref()
            .map_or(Some(1), |(generation, _)| generation.checked_add(1))
            .ok_or_else(|| Error::config("external catalog configuration generation overflow"))?;
        *configured = Some((generation, tools));
        Ok(())
    }
    #[cfg(feature = "wasm")]
    pub(super) async fn prepare_agent_refresh(
        &self,
        catalog: &mut (Arc<crate::runtime::tool::ToolRegistry>, Context),
    ) -> Result<Option<(ProjectionGuard<'_>, AgentRefresh)>, Error> {
        let mut projection_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
            self.auditor.as_ref(),
            microcrab_auditor::LifecycleSpanKind::ToolProjection,
            || crate::observation::lifecycle::SpanMeta {
                session_id: Some(self.state.processes().session_id().to_owned()),
                subagent_id: self.lifecycle_subagent_id(),
                epoch: Some(self.state().epoch_id),
                hook_name: Some("agent_refresh".into()),
                ..Default::default()
            },
        );
        let result = self.prepare_agent_refresh_inner(catalog).await;
        projection_guard.finish_result(&result);
        result
    }
    #[cfg(feature = "wasm")]
    async fn prepare_agent_refresh_inner(
        &self,
        catalog: &mut (Arc<crate::runtime::tool::ToolRegistry>, Context),
    ) -> Result<Option<(ProjectionGuard<'_>, AgentRefresh)>, Error> {
        let Some(binding) = self.runtime.agent_binding() else {
            return Ok(None);
        };
        let (guard, mode) = {
            let _configured = lock_unpoisoned(&self.mode_config.configured_mode);
            let Some(mode) = self.state().selected_mode else {
                return Ok(None);
            };
            if self
                .mode_config
                .refreshing_agent
                .swap(true, Ordering::AcqRel)
            {
                return Err(Error::StateObservationConflict);
            }
            (ProjectionGuard(&self.mode_config.refreshing_agent), mode)
        };
        let mut recover = crate::runtime::journal::Recover {
            state: self.state.recovery_snapshot(),
            context: lock_unpoisoned(&self.context).snapshot()?,
            continuation: lock_unpoisoned(&self.navigation.continuation).clone(),
            workspace: None,
            cache_report: None,
            agent: self.state.agent_metadata().map(Into::into),
            prompt_config: Some(self.prompt_config.clone()),
        };
        if recover.continuation.is_none() {
            recover.state.turn_id = None;
            recover.state.round_id = None;
        }
        let bootstrap = crate::runtime::wasm::ResolveBootstrap::from_recover(&recover)?;
        let owner = binding.clone();
        let (agent, mut tools, host_info) =
            tokio::task::spawn_blocking(move || owner.refresh_projection(bootstrap))
                .await
                .map_err(|error| {
                    Error::config_with_private("Agent refresh worker failed", error.to_string())
                })??;
        self.runtime.retain_provisioned_tools(&mut tools);
        let registry = Arc::new(catalog.0.replacing_agent(binding.identity(), tools)?);
        if let Some(owner) = &self.model_admission {
            registry.validate_model_owner(owner.as_ref())?;
        }
        recover.context = catalog.1.snapshot()?;
        use super::recovery::ProjectionChange;
        if let ProjectionChange::Prefix =
            self.compare_agent_projection(&mut recover, &registry, Some(&agent))?
        {
            *catalog = (registry.clone(), Context::from_snapshot(recover.context)?);
        }
        let owned = registry.agent_tool_names(binding.identity());
        Ok(Some((
            guard,
            AgentRefresh {
                mode,
                agent,
                owned,
                host_info,
            },
        )))
    }

    pub(super) async fn apply_catalog(
        &self,
        registry: Arc<crate::runtime::tool::ToolRegistry>,
        context: Context,
        hook: Option<super::lifecycle::PreparedEpochHook>,
        refresh: Option<&AgentRefresh>,
    ) -> Result<(), Error> {
        let _fence = self.endpoint.fence().await?;
        let provider = registry.provider_defaults()?;
        let mut state = self.state.recovery_snapshot();
        state.turn_id = None;
        state.round_id = None;
        let agent = refresh
            .map(|entry| entry.agent.clone())
            .or_else(|| self.state.agent_metadata());
        if let Some(entry) = refresh {
            if state.selected_mode.as_deref() != Some(&entry.mode) {
                return Err(Error::StateObservationConflict);
            }
            state.agent_tools = Some(entry.owned.clone());
        }
        let guest = agent
            .as_ref()
            .and_then(|agent| {
                agent
                    .modes
                    .iter()
                    .find(|mode| Some(mode.name.as_str()) == state.selected_mode.as_deref())
            })
            .map(|mode| mode.permissions.as_slice())
            .unwrap_or(&[]);
        let reserved = self
            .runtime
            .reserve_catalog(registry, provider, guest, state.selected_mode.as_deref())
            .map_err(|error| {
                Error::config_with_private(error.public_reason(), error.to_string())
            })?;
        let mut guard = FaultOnDrop {
            faulted: &self.faulted,
            armed: true,
        };
        if context.epoch() != state.epoch_id {
            self.commit_epoch_entry_fenced(&context, state, hook, agent.clone())
                .await?;
        } else {
            // Explicit reconciliation can publish a pending catalog before input.
            let task_generation = self.state.executions().generation();
            let recover = crate::runtime::journal::Recover {
                state,
                context: context.snapshot()?,
                continuation: None,
                workspace: None,
                cache_report: None,
                agent: agent.clone().map(Into::into),
                prompt_config: Some(self.prompt_config.clone()),
            };
            recover.validate()?;
            self.commit_recover(recover).await?;
            self.acknowledge_checkpoint(task_generation);
        }
        reserved.publish();
        if let Some(entry) = refresh {
            #[cfg(feature = "wasm")]
            if let Some(binding) = self.runtime.agent_binding() {
                self.state
                    .wasm_instances()
                    .publish_host_info(binding.admission_identity(), entry.host_info.clone());
            }
            self.state.install_agent_metadata(Some(entry.agent.clone()));
            self.state
                .update(|state| state.agent_tools = Some(entry.owned.clone()));
        }
        self.state
            .set_model_permission_names(context.frozen_tools());
        self.state
            .set_short_model_refs(crate::runtime::tool::short_model_refs(
                context.frozen_tools(),
            ));
        self.state
            .install_delegate_availability(self.runtime.delegate_available());
        self.state
            .install_switch_mode_availability(switch_mode_available(
                self.kind,
                context.frozen_tools(),
            ));
        // Materialized transitions already released the previous instance at
        // EpochEnded. Only an explicitly staged new Epoch still needs release.
        if context.pending_epoch() {
            self.state.end_wasm_epoch();
        }
        *self
            .context
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = context;
        self.state.refresh_preview(Boundary::SessionRestored)?;
        guard.armed = false;
        Ok(())
    }
}

impl SessionInner {
    /// Late completions serialize behind active turns. A weak observer cannot keep
    /// the Session alive; close cancels waits but never drops an in-flight commit.
    pub(super) fn start_task_persistence(&self) {
        if self
            .navigation
            .task_persistence_started
            .swap(true, Ordering::SeqCst)
        {
            return;
        }
        let mut changed = self.state.executions().subscribe();
        let weak = self.self_weak.clone();
        let cancellation = self.navigation.task_persistence_cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! { biased; _ = cancellation.cancelled() => return, update = changed.changed() => if update.is_err() { return; } }
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let operation = inner.operation.clone();
                let journal = inner.journal.clone();
                drop(inner);
                // A prepared selection needs the Session operation lock to settle.
                // Wait outside it and leave the generation unconsumed until then.
                let _checkpoint = tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => return,
                    reservation = journal.reserve_task_checkpoint() => reservation,
                };
                let _operation = tokio::select! { biased; _ = cancellation.cancelled() => return, operation = operation.lock_owned() => operation };
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                if inner.closed.load(Ordering::SeqCst) {
                    return;
                }
                // Consume coalesced notifications after admission has settled.
                let generation = *changed.borrow_and_update();
                if generation
                    <= inner
                        .navigation
                        .task_persisted_generation
                        .load(Ordering::SeqCst)
                {
                    continue;
                }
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
                if inner.persist(&context, continuation).await.is_err() {
                    inner.faulted.store(true, Ordering::SeqCst);
                    tracing::warn!("tool task result persistence failed; Session faulted");
                    return;
                }
            }
        });
    }
}
