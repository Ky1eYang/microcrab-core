//! Admitted retained-instance initialization. Session owns durable intent/settlement;
//! this leaf owns the serialized guest call and scope-only producer cleanup.
use super::*;

/// Opaque shared component identity retained by each advertised tool.
#[derive(Clone)]
pub struct AgentLifecycle {
    pub(super) compiled: Arc<Compiled>,
}
impl AgentLifecycle {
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
    pub(crate) fn subscribes_to(
        &self,
        agent_name: &str,
        kind: microcrab_agent_types::LifecycleEventKind,
    ) -> bool {
        self.compiled.lifecycle_interface.is_some()
            && self
                .compiled
                .lifecycle_subscriptions
                .get()
                .and_then(|subs| subs.get(agent_name))
                .is_some_and(|events| events.contains(&kind))
    }
    pub(crate) fn is_initialized_for_close(&self, state: &crate::State) -> bool {
        state
            .wasm_instances()
            .is_initialized_for_close(&self.compiled)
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
    pub(crate) fn import_scope(&self) -> Vec<String> {
        self.compiled
            .host_info_json
            .as_ref()
            .ok()
            .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
            .and_then(|value| value.get("capabilities").cloned())
            .and_then(|value| serde_json::from_value(value).ok())
            .unwrap_or_default()
    }
    /// Direct embedding must supply a separately admitted AgentInit subject,
    /// typed admission proof and execution identity, and persist its own intent.
    /// Session supplies these duties automatically before ordinary model sending.
    pub async fn initialize(&self, mut invocation: ToolContext) -> Result<Vec<String>, Error> {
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
                        Ok(Vec::new()),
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
                    excluded_tools,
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
                                commit.await.map(|_| excluded_tools)
                            }
                            res = &mut commit => res.map(|_| excluded_tools),
                        }
                    }
                    Ok(None) => Ok(excluded_tools),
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
    pub(crate) async fn dispatch_event(
        &self,
        invocation: ToolContext,
        event: super::lifecycle_hooks::LifecycleEvent,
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
            async move {
                let reply = actor
                    .lifecycle(
                        event,
                        cancellation.clone(),
                        binding,
                        invocation.clone(),
                        ingress,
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
        let _ = state;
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
