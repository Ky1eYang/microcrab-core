//! Epoch deadline hub/ticker and `Tool` execution adapter for `WasmTool`.
use super::*;

pub(super) const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);

pub(super) struct EpochHubState {
    pub(super) active: Vec<(Engine, usize)>,
    thread_started: bool,
}

pub(super) struct EpochHub {
    pub(super) state: Mutex<EpochHubState>,
    pub(super) wake: Condvar,
}

impl EpochHub {
    pub(super) fn global() -> &'static Arc<Self> {
        static EPOCH_HUB: OnceLock<Arc<EpochHub>> = OnceLock::new();
        EPOCH_HUB.get_or_init(|| {
            Arc::new(Self {
                state: Mutex::new(EpochHubState {
                    active: Vec::new(),
                    thread_started: false,
                }),
                wake: Condvar::new(),
            })
        })
    }

    fn ensure_thread(self: &Arc<Self>, state: &mut EpochHubState) -> Result<(), Error> {
        if state.thread_started {
            return Ok(());
        }
        let hub = self.clone();
        std::thread::Builder::new()
            .name("microcrab-wasm-epoch".into())
            .spawn(move || {
                let mut engines: Vec<Engine> = Vec::new();
                let mut guard = hub.state.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    while guard.active.is_empty() {
                        guard = hub.wake.wait(guard).unwrap_or_else(|e| e.into_inner());
                    }
                    let (next, _) = hub
                        .wake
                        .wait_timeout(guard, EPOCH_TICK_INTERVAL)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next;
                    if guard.active.is_empty() {
                        continue;
                    }
                    engines.clear();
                    engines.extend(guard.active.iter().map(|(e, _)| e.clone()));
                    drop(guard);
                    for engine in engines.drain(..) {
                        engine.increment_epoch();
                    }
                    guard = hub.state.lock().unwrap_or_else(|e| e.into_inner());
                }
            })?;
        state.thread_started = true;
        Ok(())
    }
}

/// Shared lazy epoch ticker: parks with zero wakeups while no guest calls run,
/// and ticks every 10 ms on one daemon thread while one or more guards are live.
pub(super) struct EpochTicker {
    pub(super) hub: &'static Arc<EpochHub>,
    pub(super) engine: Engine,
}
impl EpochTicker {
    pub(super) fn start(engine: Engine) -> Result<Self, Error> {
        let hub = EpochHub::global();
        let mut guard = hub.state.lock().unwrap_or_else(|e| e.into_inner());
        hub.ensure_thread(&mut guard)?;
        let was_idle = guard.active.is_empty();
        if let Some((_, count)) = guard
            .active
            .iter_mut()
            .find(|(existing, _)| Engine::same(existing, &engine))
        {
            *count += 1;
        } else {
            guard.active.push((engine.clone(), 1));
        }
        if was_idle {
            hub.wake.notify_one();
        }
        Ok(Self { hub, engine })
    }
}
impl Drop for EpochTicker {
    fn drop(&mut self) {
        let mut guard = self.hub.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard
            .active
            .iter()
            .position(|(existing, _)| Engine::same(existing, &self.engine))
        {
            guard.active[pos].1 -= 1;
            if guard.active[pos].1 == 0 {
                guard.active.swap_remove(pos);
            }
        }
    }
}

#[async_trait]
impl Tool for WasmTool {
    fn definition(&self) -> ToolDefinition {
        self.definition.clone()
    }
    fn component_identity(&self) -> Option<&str> {
        Some(&self.compiled.admission_identity)
    }
    fn uses_glob_path_default(&self) -> bool {
        self.compiled.glob_paths_linked
            && self
                .definition
                .parameters
                .pointer("/properties/ignored_list/default")
                .and_then(Value::as_str)
                == Some(crate::runtime::tool::GLOB_PATH_DEFAULT)
    }
    fn wasm_lifecycle(&self) -> Option<AgentLifecycle> {
        Some(AgentLifecycle {
            compiled: self.compiled.clone(),
        })
    }
    async fn execute(
        &self,
        arguments: Value,
        invocation: ToolContext,
    ) -> Result<NativeToolOutput, Error> {
        if invocation.cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if !invocation.subject.is_tool() || invocation.tool != self.definition.name {
            return Err(Error::denied(
                "WASM export differs from the admitted invocation",
            ));
        }
        invocation
            .ensure_admitted(Some(&self.compiled.admission_identity))
            .map_err(admission_error)?;
        invocation
            .ensure_admitted_arguments(&arguments)
            .map_err(admission_error)?;
        let state = invocation.state.clone();
        if !state.is_attached() {
            return self
                .execute_bound(arguments, invocation, None, state.wasm_instances())
                .await;
        }
        let instances = state.wasm_instances();
        self.execute_bound(
            arguments,
            invocation,
            Some(SessionBinding::from_state(state)),
            instances,
        )
        .await
    }
}

impl WasmTool {
    async fn execute_bound(
        &self,
        arguments: Value,
        invocation: ToolContext,
        binding: Option<SessionBinding>,
        instances: Arc<EpochInstances>,
    ) -> Result<NativeToolOutput, Error> {
        if invocation.cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if !arguments.is_object() {
            return Err(Error::Tool("WASM arguments must be an object".into()));
        }
        let arguments = serde_json::to_string(&arguments)?;
        let argument_limit = if self.compiled.framed.is_some() {
            self.compiled.limits.memory_bytes
        } else {
            self.compiled.limits.max_input_bytes
        };
        crate::budget::check(
            crate::LimitKind::ToolArguments,
            arguments.len(),
            argument_limit,
        )
        .map_err(|error| match error {
            Error::Limit(limit) => {
                Error::Limit(limit.with_label("WASM argument bytes").before_effects())
            }
            error => error,
        })?;
        let compiled = self.compiled.clone();
        let name = self.definition.name.clone();
        struct InvokeCancelGuard(Option<CancellationToken>);
        impl Drop for InvokeCancelGuard {
            fn drop(&mut self) {
                if let Some(token) = self.0.take() {
                    token.cancel();
                }
            }
        }
        let cancellation = invocation.cancellation.child_token();
        let mut guard = InvokeCancelGuard(Some(cancellation.clone()));
        let runtime = tokio::runtime::Handle::current();
        let slot = instances.slot(&compiled)?;
        // In-flight waiters on the old generation keep that identity. Only a
        // separately dispatched call that sees it already fenced may select a
        // successor, and then it cannot retry after another trap.
        let observed_failed = slot.already_failed();
        let mut lease = slot.tool_lease(&cancellation).await?;
        if !lease.ready() && lease.poisoned().is_ok() {
            return Err(Error::Lifecycle("Agent initialization has not settled for this retained instance; initialize it with an explicit AgentInit scope or use Session".into()));
        }
        invocation
            .begin_dispatch(Some(&self.compiled.admission_identity))
            .map_err(admission_error)?;
        let (slot, lease) = if let Err(error) = lease.poisoned() {
            if !observed_failed {
                return Err(error);
            }
            let acknowledged = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(Error::Cancelled),
                result = lease.acknowledge_retirement(&slot) => result,
            };
            if !acknowledged {
                return Err(error);
            }
            let successor = instances.replace(&compiled, &slot)?.ok_or(error)?;
            drop(lease);
            let successor_lease = successor.tool_lease(&cancellation).await?;
            successor_lease.poisoned()?;
            (successor, successor_lease)
        } else {
            (slot, lease)
        };
        if !lease.ready() {
            return Err(Error::Lifecycle("Agent initialization has not settled for this retained instance; initialize it with an explicit AgentInit scope or use Session".into()));
        }
        let ingress = if compiled.session_script {
            Some(references::Ingress::new(&invocation, &cancellation).await?)
        } else {
            None
        };
        let mutation_scope = if compiled.mutation_interface.is_some()
            && let Some(owner) = invocation.state.mutation_owner()
            && owner.supports_mutations()
            && let Some(host) = compiled.host.clone()
            && let Some(host_authority) = host.file_version_authority()
        {
            let (base_ref, invocation_id) = {
                let ledger_guard = owner.lock_ledger().await?;
                let snapshot = invocation.state.snapshot();
                let inv = crate::runtime::journal::MutationInvocation {
                    epoch_id: snapshot.epoch_id,
                    turn_id: invocation.turn_id.unwrap_or(snapshot.turn_id.unwrap_or(0)),
                    round_id: invocation
                        .round_id
                        .unwrap_or(snapshot.round_id.unwrap_or(0)),
                    call_id: invocation.call_id.clone(),
                    tool_name: name.clone(),
                };
                (ledger_guard.ledger().controlled_state_ref.clone(), inv)
            };
            let base_state = owner.read_controlled_state(base_ref.as_ref()).await?;
            Some(MutationScope::for_invoke(
                owner,
                host,
                invocation_id,
                compiled.evidence_component.clone(),
                host_authority,
                base_state,
                base_ref,
                arguments.len(),
            ))
        } else {
            None
        };
        let mutation = mutation_scope.map(|scope| (scope, arguments.clone()));
        let invoke_scope = mutation.as_ref().map(|(scope, _)| scope.clone());
        let result = slot
            .run_actor(lease, &runtime, |actor, epoch_cancellation| {
                let cancellation = cancellation.clone();
                let invocation = invocation.clone();
                let runtime = runtime.clone();
                let ingress = ingress.clone();
                Box::pin(async move {
                    let reply = actor
                        .invoke(
                            name,
                            arguments,
                            cancellation.clone(),
                            binding,
                            invocation.clone(),
                            ingress.clone(),
                            invoke_scope,
                            runtime,
                        )
                        .await;
                    let reply = match reply {
                        Ok(reply) => reply,
                        Err(err) => {
                            let failure_evidence = FailureEvidence::from_error(&err);
                            return (
                                Err(err),
                                actor::ActorOutcomeMeta {
                                    init_ready: false,
                                    poisoned: true,
                                    failure_evidence,
                                    recovery_cleanup: None,
                                },
                            );
                        }
                    };
                    let actor::InvokeReply { result, meta } = reply;
                    let committed = match result {
                        Ok((outcome, Some(staged))) => {
                            let commit_cancel = cancellation.child_token();
                            let commit = staged.commit(&invocation, &commit_cancel);
                            tokio::pin!(commit);
                            let commit_res = tokio::select! {
                                biased;
                                _ = epoch_cancellation.cancelled() => {
                                    commit_cancel.cancel();
                                    commit.await
                                }
                                res = &mut commit => res,
                            };
                            commit_res.map(|_| outcome)
                        }
                        Ok((outcome, None)) => Ok(outcome),
                        Err(err) => Err(err),
                    };
                    (committed, meta)
                })
            })
            .await;
        if result.is_ok() {
            guard.0 = None;
        }
        drop(guard);
        if let Some((scope, invoke_arguments)) = mutation {
            let (guest_returned_cleanly, result_json) = match &result {
                Ok(NativeToolOutput::Final(final_out)) => (true, final_out.content.clone()),
                Ok(NativeToolOutput::Buffered(_)) => (true, String::new()),
                Err(_) => (false, String::new()),
            };
            scope
                .finish_invoke(guest_returned_cleanly, invoke_arguments, result_json)
                .await?;
        }
        result
    }
}
