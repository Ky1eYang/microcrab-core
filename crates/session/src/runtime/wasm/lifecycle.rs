//! Admitted retained-instance initialization. Session owns durable intent/settlement;
//! this leaf owns the serialized guest call and scope-only producer cleanup.
use super::*;

/// Opaque shared component identity retained by each advertised tool.
#[derive(Clone)]
pub struct AgentLifecycle {
    pub(super) compiled: Arc<Compiled>,
}
impl AgentLifecycle {
    pub(crate) fn declares_agent(&self, name: &str) -> bool {
        self.compiled.identities.agents().iter().any(|agent| agent.name == name)
    }

    /// Prepare a new invocation owner using the exact registered bytes and
    /// limits, never a mutable file path or the previous owner's tool handles.
    pub fn resolve_selected(
        &self,
        host: Arc<dyn Host>,
        agent: &str,
        mode: &str,
        bootstrap: Option<&ResolveBootstrap>,
    ) -> Result<WasmAgent, Error> {
        inspect_component(
            &self.compiled.source,
            self.compiled.limits.clone(),
            host,
            Some((agent, mode)),
            bootstrap,
        )
        .map(|inspected| inspected.agent)
        .map_err(|failure| failure.error)
    }

    /// Resolve in isolation, but keep the Session's initialized execution owner.
    /// Discovery never supplies an invocation handle for a different Host.
    #[expect(
        clippy::type_complexity,
        reason = "Returns the resolved agent metadata, projected tool list, and cached host info snapshot"
    )]
    pub(crate) fn refresh_projection(
        &self,
        bootstrap: ResolveBootstrap,
    ) -> Result<(AgentInfo, Vec<Arc<dyn Tool>>, Arc<Result<String, String>>), Error> {
        let host = self.compiled.host.clone()
            .ok_or_else(|| Error::config("Agent refresh requires the bound Host"))?;
        let resolved = self.resolve_selected(host, &bootstrap.agent, &bootstrap.mode, Some(&bootstrap))?;
        let [agent] = resolved.agents() else {
            return Err(Error::config("Agent refresh requires one selected identity"));
        };
        let tools = resolved.tools.iter().map(|tool| {
            Arc::new(WasmTool {
                compiled: self.compiled.clone(),
                definition: tool.definition(),
            }) as Arc<dyn Tool>
        }).collect();
        Ok((agent.clone(), tools, resolved.lifecycle.compiled.host_info_json.clone()))
    }

    pub(crate) fn resolved_mode(&self) -> &str {
        &self.compiled.resolved_mode
    }

    pub(crate) fn agents(&self) -> &[AgentInfo] {
        self.compiled.agents.get().expect("validated catalog installed before publishing binding")
    }
    pub(crate) fn identity(&self) -> usize {
        Arc::as_ptr(&self.compiled) as usize
    }
    pub(crate) fn admission_identity(&self) -> &str {
        &self.compiled.admission_identity
    }
    pub fn component(&self) -> &str {
        &self.compiled.evidence_component
    }
    pub(crate) fn supports_mutation_travel(&self) -> bool {
        self.compiled.mutation_interface.is_some()
    }
    pub(crate) fn supports_slash_commands(&self) -> bool {
        self.compiled.slash_interface.is_some()
    }
    pub(crate) fn subscribes_to(
        &self,
        agent_name: &str,
        kind: microcrab_agent_types::LifecycleEventKind,
    ) -> bool {
        self.compiled.lifecycle_interface.is_some()
            && self.agents().iter().any(|agent| {
                agent.name == agent_name && agent.lifecycle_events.contains(&kind)
            })
    }
    pub(crate) fn subscribes_to_round(
        &self,
        agent_name: &str,
        edge: microcrab_agent_types::RoundEdge,
    ) -> bool {
        self.compiled.round_interface.is_some()
            && self
                .agents()
                .iter()
                .any(|agent| agent.name == agent_name && agent.round_hooks.contains(&edge))
    }
    pub(crate) fn subscribes_to_collaboration(
        &self,
        agent_name: &str,
        kind: microcrab_agent_types::CollaborationEventKind,
    ) -> bool {
        self.compiled.collaboration_interface.is_some()
            && self.agents().iter().any(|agent| {
                agent.name == agent_name && agent.collaboration_events.contains(&kind)
            })
    }
    pub fn generation(&self, state: &crate::State) -> Result<u64, Error> {
        Ok(state.wasm_instances().slot(&self.compiled)?.generation)
    }
    pub(crate) async fn ready(
        &self,
        state: &crate::State,
        cancellation: &CancellationToken,
    ) -> Result<bool, Error> {
        let slot = state.wasm_instances().slot(&self.compiled)?;
        let worker = slot.lease(cancellation).await?;
        Ok(worker.ready())
    }
    pub(crate) fn reset(&self, state: &crate::State) {
        state.wasm_instances().reset(&self.compiled);
    }
    /// Direct embedding must supply a separately admitted AgentInit subject,
    /// typed admission proof and execution identity, and persist its own intent.
    /// Session supplies these duties automatically before ordinary model sending.
    pub async fn initialize(&self, mut invocation: ToolContext) -> Result<(), Error> {
        invocation
            .ensure_admitted(Some(self.admission_identity()))
            .map_err(admission_error)?;
        let crate::policy::InvocationSubject::AgentInit {
            component,
            generation,
            ..
        } = &invocation.subject
        else {
            return Err(Error::lifecycle(
                "initialization requires a trusted lifecycle subject",
            ));
        };
        if invocation.execution_id.is_none() || !invocation.tool.is_empty() {
            return Err(Error::lifecycle(
                "initialization requires its own admitted execution identity",
            ));
        }
        let slot = invocation.state.wasm_instances().slot(&self.compiled)?;
        if component != self.component() || *generation != slot.generation {
            return Err(Error::lifecycle(
                "initialization generation changed before admission",
            ));
        }
        invocation
            .begin_dispatch(Some(self.admission_identity()))
            .map_err(admission_error)?;
        invocation.begin_initialization_cache()?;
        let cancellation = invocation.cancellation.child_token();
        let _cancel = CancelOnDrop(cancellation.clone());
        let lease = slot.lease(&cancellation).await?;
        let compiled = self.compiled.clone();
        let runtime = tokio::runtime::Handle::current();
        let binding = invocation
            .state
            .is_attached()
            .then(|| SessionBinding::from_state(invocation.state.clone()));
        let ingress = if compiled.session_script {
            Some(references::Ingress::new(&invocation, &cancellation).await?)
        } else {
            None
        };
        let ready = lease.ready();
        slot.run_actor(lease, &runtime, |actor, epoch| {
            let invocation = invocation.clone();
            let cancellation = cancellation.clone();
            let runtime = runtime.clone();
            async move {
                if ready {
                    // A replacement inherits only the settled permission to
                    // invoke. It never repeats the initialization export.
                    return (
                        Ok(()),
                        super::actor::ActorOutcomeMeta {
                            init_ready: true,
                            poisoned: false,
                            failure_evidence: None,
                            recovery_cleanup: None,
                        },
                    );
                }
                let reply = actor
                    .init(
                        cancellation.clone(),
                        binding,
                        invocation.clone(),
                        ingress.clone(),
                        runtime,
                    )
                    .await;
                let reply = match reply {
                    Ok(reply) => reply,
                    Err(err) => {
                        let failure_evidence = FailureEvidence::from_error(&err);
                        return (
                            Err(err),
                            super::actor::ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence,
                                recovery_cleanup: None,
                            },
                        );
                    }
                };
                let super::actor::InitReply {
                    result,
                    mut meta,
                } = reply;
                let final_res = match result {
                    Ok(Some(staged)) => {
                        let commit_cancel = cancellation.child_token();
                        let commit = staged.commit(&invocation, &commit_cancel);
                        tokio::pin!(commit);
                        tokio::select! {
                            biased;
                            _ = epoch.cancelled() => {
                                commit_cancel.cancel();
                                commit.await.map(|_| ())
                            }
                            res = &mut commit => res.map(|_| ()),
                        }
                    }
                    Ok(None) => Ok(()),
                    Err(err) => Err(err),
                };
                meta.init_ready = final_res.is_ok();
                meta.poisoned |= final_res.is_err();
                (final_res, meta)
            }
        })
        .await
    }

    /// Dispatch a subscribed `microcrab:agent/lifecycle` event into the
    /// retained instance without re-running `init` or triggering tool `Ask` prompts.
    pub(crate) async fn dispatch_event_with_wake_and_facts(
        &self,
        invocation: ToolContext,
        event: super::lifecycle_hooks::LifecycleEvent,
        staged_wake: Option<Arc<std::sync::Mutex<Option<crate::runtime::lifecycle::StagedWakeIntent>>>>,
        turn_facts: Option<crate::runtime::lifecycle::TurnCompletionFacts>,
        timeout_ms: u64,
    ) -> Result<super::lifecycle_hooks::LifecycleOutcome, Error> {
        if self.compiled.lifecycle_interface.is_none() {
            return Ok(super::lifecycle_hooks::LifecycleOutcome::Ack);
        }
        invocation
            .ensure_admitted(Some(self.admission_identity()))
            .map_err(admission_error)?;
        let crate::policy::InvocationSubject::AgentLifecycle {
            component,
            event: subject_kind,
        } = &invocation.subject
        else {
            return Err(Error::lifecycle(
                "lifecycle dispatch requires an AgentLifecycle subject",
            ));
        };
        if component != self.component()
            || subject_kind != event.kind().as_str()
            || invocation.execution_id.is_none()
            || !invocation.tool.is_empty()
        {
            return Err(Error::lifecycle(
                "lifecycle dispatch identity or execution mismatch",
            ));
        }
        invocation
            .begin_dispatch(Some(self.admission_identity()))
            .map_err(admission_error)?;
        let slot = invocation.state.wasm_instances().slot(&self.compiled)?;
        let cancellation = invocation.cancellation.child_token();
        let _cancel = CancelOnDrop(cancellation.clone());
        let lease = slot.lease(&cancellation).await?;
        let compiled = self.compiled.clone();
        let runtime = tokio::runtime::Handle::current();
        let binding = invocation
            .state
            .is_attached()
            .then(|| SessionBinding::from_state(invocation.state.clone()));
        let ingress = if compiled.session_script {
            Some(references::Ingress::new(&invocation, &cancellation).await?)
        } else {
            None
        };
        slot.run_actor(lease, &runtime, |actor, epoch| {
            let invocation = invocation.clone();
            let cancellation = cancellation.clone();
            let runtime = runtime.clone();
            let turn_facts = turn_facts.clone();
            async move {
                let reply = actor
                    .lifecycle(
                        event,
                        cancellation.clone(),
                        binding,
                        invocation.clone(),
                        ingress,
                        staged_wake.clone(),
                        turn_facts,
                        timeout_ms,
                        runtime,
                    )
                    .await;
                let reply = match reply {
                    Ok(reply) => reply,
                    Err(err) => {
                        let failure_evidence = FailureEvidence::from_error(&err);
                        return (
                            Err(err),
                            super::actor::ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence,
                                recovery_cleanup: None,
                            },
                        );
                    }
                };
                let super::actor::LifecycleReply { result, mut meta } = reply;
                let final_res = match result {
                    Ok((outcome, Some(staged))) => {
                        let commit_cancel = cancellation.child_token();
                        let commit = staged.commit(&invocation, &commit_cancel);
                        tokio::pin!(commit);
                        tokio::select! {
                            biased;
                            _ = epoch.cancelled() => {
                                commit_cancel.cancel();
                                commit.await.map(|_| outcome)
                            }
                            res = &mut commit => res.map(|_| outcome),
                        }
                    }
                    Ok((outcome, None)) => Ok(outcome),
                    Err(err) => Err(err),
                };
                meta.init_ready = false;
                (final_res, meta)
            }
        })
        .await
    }

    /// Dispatch a subscribed `microcrab:agent/round` callback into the retained instance
    /// with bounded snapshot and transactional Vars staging.
    pub(crate) async fn dispatch_round(
        &self,
        invocation: ToolContext,
        event: super::round_hooks::RoundHookEvent,
        snapshot: crate::runtime::round_snapshot::RoundSnapshotHandle,
        staged_vars: Arc<Mutex<crate::runtime::round_snapshot::StagedRoundVars>>,
        timeout_ms: u64,
    ) -> Result<(), Error> {
        if self.compiled.round_interface.is_none() {
            return Ok(());
        }
        invocation
            .ensure_admitted(Some(self.admission_identity()))
            .map_err(admission_error)?;
        let crate::policy::InvocationSubject::AgentLifecycle {
            component,
            event: subject_kind,
        } = &invocation.subject
        else {
            return Err(Error::lifecycle(
                "round dispatch requires an AgentLifecycle subject",
            ));
        };
        let expected_subject = format!("round:{}", event.edge.as_str());
        if component != self.component()
            || subject_kind != &expected_subject
            || invocation.execution_id.is_none()
            || !invocation.tool.is_empty()
        {
            return Err(Error::lifecycle(
                "round dispatch identity or execution mismatch",
            ));
        }
        invocation
            .begin_dispatch(Some(self.admission_identity()))
            .map_err(admission_error)?;
        let slot = invocation.state.wasm_instances().slot(&self.compiled)?;
        let cancellation = invocation.cancellation.child_token();
        let _cancel = CancelOnDrop(cancellation.clone());
        let lease = slot.lease(&cancellation).await?;
        let runtime = tokio::runtime::Handle::current();
        let binding = invocation
            .state
            .is_attached()
            .then(|| SessionBinding::from_state(invocation.state.clone()));
        slot.run_actor(lease, &runtime, |actor, _epoch| {
            let invocation = invocation.clone();
            let cancellation = cancellation.clone();
            let runtime = runtime.clone();
            let snapshot = snapshot.clone();
            let staged_vars = Arc::clone(&staged_vars);
            async move {
                let reply = actor
                    .round(
                        event,
                        snapshot,
                        staged_vars,
                        cancellation.clone(),
                        binding,
                        invocation,
                        timeout_ms,
                        runtime,
                    )
                    .await;
                match reply {
                    Ok(super::actor::RoundReply { result, mut meta }) => {
                        meta.init_ready = false;
                        (result, meta)
                    }
                    Err(err) => {
                        let failure_evidence = FailureEvidence::from_error(&err);
                        (
                            Err(err),
                            super::actor::ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence,
                                recovery_cleanup: None,
                            },
                        )
                    }
                }
            }
        })
        .await
    }

    /// Dispatch a subscribed `microcrab:agent/collaboration` notification into the
    /// retained instance without interactive Ask prompts.
    pub(crate) async fn dispatch_collaboration(
        &self,
        invocation: ToolContext,
        event: super::collaboration_hooks::CollaborationEvent,
        timeout_ms: u64,
    ) -> Result<(), Error> {
        if self.compiled.collaboration_interface.is_none() {
            return Ok(());
        }
        invocation
            .ensure_admitted(Some(self.admission_identity()))
            .map_err(admission_error)?;
        let crate::policy::InvocationSubject::AgentLifecycle {
            component,
            event: subject_kind,
        } = &invocation.subject
        else {
            return Err(Error::lifecycle(
                "collaboration dispatch requires an AgentLifecycle subject",
            ));
        };
        let expected_subject = format!("collaboration:{}", event.kind().as_str());
        if component != self.component()
            || subject_kind != &expected_subject
            || invocation.execution_id.is_none()
            || !invocation.tool.is_empty()
        {
            return Err(Error::lifecycle(
                "collaboration dispatch identity or execution mismatch",
            ));
        }
        invocation
            .begin_dispatch(Some(self.admission_identity()))
            .map_err(admission_error)?;
        let slot = invocation.state.wasm_instances().slot(&self.compiled)?;
        let cancellation = invocation.cancellation.child_token();
        let _cancel = CancelOnDrop(cancellation.clone());
        let lease = slot.lease(&cancellation).await?;
        let runtime = tokio::runtime::Handle::current();
        let binding = invocation
            .state
            .is_attached()
            .then(|| SessionBinding::from_state(invocation.state.clone()));
        slot.run_actor(lease, &runtime, |actor, _epoch| {
            let invocation = invocation.clone();
            let cancellation = cancellation.clone();
            let runtime = runtime.clone();
            async move {
                let reply = actor
                    .collaboration(
                        event,
                        cancellation.clone(),
                        binding,
                        invocation,
                        timeout_ms,
                        runtime,
                    )
                    .await;
                match reply {
                    Ok(super::actor::CollaborationReply { result, mut meta }) => {
                        meta.init_ready = false;
                        (result, meta)
                    }
                    Err(err) => {
                        let failure_evidence = FailureEvidence::from_error(&err);
                        (
                            Err(err),
                            super::actor::ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence,
                                recovery_cleanup: None,
                            },
                        )
                    }
                }
            }
        })
        .await
    }

    pub(crate) async fn list_slash_commands(
        &self,
        state: &crate::State,
        cancellation: &CancellationToken,
    ) -> Result<Vec<crate::SlashCommandSpec>, Error> {
        if !self.supports_slash_commands() {
            return Ok(Vec::new());
        }
        let compiled = self.compiled.clone();
        let host_info = state.wasm_instances().host_info(&compiled);
        let binding = state
            .is_attached()
            .then(|| SessionBinding::from_state(state.clone()));
        let cancel = cancellation.child_token();
        let _cancel = CancelOnDrop(cancel.clone());
        let runtime = tokio::runtime::Handle::current();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                compiled.list_slash_commands(host_info, binding, cancel, runtime)
            })
        })
        .await
        .map_err(|_| Error::wasm("WASM slash list worker failed"))?
    }

    pub(crate) async fn execute_slash(
        &self,
        state: &crate::State,
        request: crate::SlashRequest,
        batch_facts: Option<crate::runtime::slash::SlashBatchFacts>,
        cancellation: &CancellationToken,
    ) -> Result<crate::SlashTurnDirective, Error> {
        if !self.supports_slash_commands() {
            return Err(Error::config("active Agent does not implement slash commands"));
        }
        let compiled = self.compiled.clone();
        let host_info = state.wasm_instances().host_info(&compiled);
        let binding = state
            .is_attached()
            .then(|| SessionBinding::from_state(state.clone()));
        let runtime = tokio::runtime::Handle::current();
        let cancel = cancellation.child_token();
        let _cancel = CancelOnDrop(cancel.clone());
        if request.session_busy {
            let dispatch = tracing::dispatcher::get_default(Clone::clone);
            return tokio::task::spawn_blocking(move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    compiled.execute_slash_busy(
                        request,
                        batch_facts,
                        host_info,
                        binding,
                        cancel,
                        runtime,
                    )
                })
            })
            .await
            .map_err(|_| Error::wasm("WASM busy slash worker failed"))?;
        }
        let slot = state.wasm_instances().slot(&self.compiled)?;
        let lease = slot.lease(&cancel).await?;
        slot.run_actor(lease, &runtime, |actor, _epoch| {
            let cancel = cancel.clone();
            let runtime = runtime.clone();
            let batch_facts = batch_facts.clone();
            async move {
                let reply = actor
                    .slash_execute(request, batch_facts, host_info, cancel, binding, runtime)
                    .await;
                match reply {
                    Ok(super::actor::SlashReply { result, mut meta }) => {
                        meta.init_ready = false;
                        (result, meta)
                    }
                    Err(err) => {
                        let failure_evidence = FailureEvidence::from_error(&err);
                        (
                            Err(err),
                            super::actor::ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence,
                                recovery_cleanup: None,
                            },
                        )
                    }
                }
            }
        })
        .await
    }

    pub(crate) async fn travel_mutation(
        &self,
        state: &crate::State,
        scope: super::MutationScope,
        request: super::mutation_travel::TravelRequest,
        cancellation: CancellationToken,
    ) -> Result<TravelStepOutcome, Error> {
        let Some(mutation_interface) = self.compiled.mutation_interface.clone() else {
            return Err(Error::wasm(
                "Agent component does not support mutation travel for its ABI",
            ));
        };
        let compiled = self.compiled.clone();
        let host_info = state.wasm_instances().host_info(&compiled);
        let runtime = tokio::runtime::Handle::current();
        let travel_scope = scope.clone();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let wit_result = tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                // Run travel in an isolated ephemeral instance so cold-recovered
                // sessions work without init() and travel failures never poison
                // the retained conversation slot.
                let mut ephemeral: Option<Instance> = None;
                compiled.run_with_instance(
                    &mut ephemeral,
                    host_info,
                    cancellation,
                    CancellationToken::new(),
                    Some(runtime),
                    None,
                    None,
                    None,
                    |instance, boundary| {
                        let st = instance.store.data_mut();
                        st.mutation_scope = Some(travel_scope);
                        st.operation_calls_remaining = 255;
                        super::mutation_travel::call_travel_mutation(
                            &instance.component_instance,
                            &mut instance.store,
                            &mutation_interface,
                            request,
                        )
                        .map_err(|error| compiled.execution_failure(boundary, error, Phase::Travel))
                    },
                )
            })
        })
        .await
        .map_err(|_| Error::wasm("WASM travel worker failed"))??;
        let (intent, checkpoint, host_receipts, _) = scope.take_travel_outcome();
        Ok(TravelStepOutcome {
            wit_result,
            intent,
            checkpoint,
            host_receipts,
        })
    }
}

pub(crate) struct TravelStepOutcome {
    pub(crate) wit_result: Result<(), super::mutation_travel::TravelFailure>,
    pub(crate) intent: Option<super::mutation_scope::RegisteredIntent>,
    pub(crate) checkpoint: Option<super::mutation_scope::SubmittedCheckpoint>,
    pub(crate) host_receipts: Vec<crate::runtime::journal::HostEffectReceipt>,
}

pub(super) fn cleanup_init_processes(state: &mut RuntimeState) -> Result<(), Error> {
    let Some(context) = state
        .tool_context
        .as_ref()
        .filter(|context| !context.subject.is_tool())
        .cloned()
    else {
        return Ok(());
    };
    let Some(runtime) = state.runtime.clone() else {
        return Ok(());
    };
    let handles: Vec<_> = state
        .process_grants
        .keys()
        .chain(state.private_process_grants.keys())
        .copied()
        .collect();
    let started = Instant::now();
    let result = block_on_host(&runtime, async {
        let mut failed = false;
        for id in handles {
            let handle =
                microcrab_host_api::process::ProcessHandle(microcrab_host_api::HandleId(id));
            if (context.processes.owns_process(handle)
                || context.processes.owns_private_process(handle))
                && context
                    .processes
                    .release_process(handle, CancellationToken::new())
                    .await
                    .is_err()
            {
                failed = true;
            }
        }
        if failed {
            Err(Error::lifecycle(
                "initialization process cleanup failed; inspect execution history",
            ))
        } else {
            Ok(())
        }
    });
    state.deadline += started.elapsed();
    if result.is_ok() {
        state.process_grants.clear();
        state.private_process_grants.clear();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn initialization_proof_binds_exact_component_generation_and_attempt() {
        let mut invocation = ToolContext::detached(
            crate::SessionState::new(Default::default()),
            Default::default(),
        );
        invocation.call_id = "initialization-attempt".into();
        invocation.execution_id = Some(crate::runtime::execution::ExecutionId(1));
        invocation.subject = crate::policy::InvocationSubject::AgentInit {
            component: "component-a".into(),
            generation: 3,
            attempt: 4,
        };
        super::super::test_admission::admit(&mut invocation, Some("component-a".into()));
        assert!(invocation.ensure_admitted(Some("component-a")).is_ok());
        assert!(invocation.ensure_admitted(Some("component-b")).is_err());
        for subject in [
            crate::policy::InvocationSubject::Tool,
            crate::policy::InvocationSubject::AgentInit {
                component: "component-a".into(),
                generation: 3,
                attempt: 5,
            },
            crate::policy::InvocationSubject::AgentInit {
                component: "component-a".into(),
                generation: 4,
                attempt: 4,
            },
        ] {
            let mut rebound = invocation.clone();
            rebound.subject = subject;
            assert!(rebound.ensure_admitted(Some("component-a")).is_err());
        }
    }
}
