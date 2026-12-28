//! AccessorTask implementations for each foreground and control-plane WASM actor command.
use super::*;

pub(super) struct InitActorTask {
    pub(super) compiled: Arc<Compiled>,
    pub(super) bindings: Arc<GuestBindings>,
    pub(super) epoch_ended: CancellationToken,
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) cancellation: CancellationToken,
    pub(super) binding: Option<SessionBinding>,
    pub(super) invocation: ToolContext,
    pub(super) ingress: Option<references::Ingress>,
    pub(super) poison_tx: watch::Sender<bool>,
    pub(super) pending_reply: Arc<Mutex<Option<PendingForegroundReply>>>,
}

impl AccessorTask<RuntimeState> for InitActorTask {
    async fn run(self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<()> {
        let send_init = |reply_msg: InitReply| {
            if let Some(PendingForegroundReply::Init { reply, .. }) = self
                .pending_reply
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = reply.send(reply_msg);
            }
        };
        let boundary = super::super::EvidenceBoundary::new(
            &self.compiled.evidence_component,
            Some(&self.invocation),
        );
        if self.cancellation.is_cancelled() || self.epoch_ended.is_cancelled() {
            send_init(InitReply {
                result: Err(Error::Cancelled),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_millis(self.compiled.limits.timeout_ms);
        let ticker = match EpochTicker::start(self.compiled.engine.clone()) {
            Ok(ticker) => ticker,
            Err(err) => {
                send_init(InitReply {
                    result: Err(err),
                    meta: ActorOutcomeMeta::default(),
                });
                return Ok(());
            }
        };

        let origin = self.bindings.creation.as_ref().map(|creation| {
            let state = self.invocation.state.snapshot();
            let origin = if state.agent_startup().pending_fork() {
                super::super::CreationOrigin::Fork
            } else if state.session_kind == Some(crate::SessionKind::Delegated) {
                super::super::CreationOrigin::Delegate
            } else {
                super::super::CreationOrigin::New
            };
            (creation, origin)
        });
        let prep = accessor.with(|mut access| {
            prepare_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                self.cancellation.clone(),
                self.epoch_ended.clone(),
                deadline,
                Some(self.runtime.clone()),
                self.binding,
                Some(self.invocation),
                Some((String::new(), serde_json::json!({}))),
            )?;
            let state = access.data_mut();
            state.references = self.ingress;
            Ok::<_, Error>(())
        });
        if let Err(err) = prep {
            drop(ticker);
            let meta = accessor.with(|mut access| {
                let failure_evidence = FailureEvidence::from_error(&err);
                let poisoned = failure_evidence.is_some() || matches!(&err, Error::Wasm(_));
                access.data_mut().idle_background = true;
                clear_foreground_state(access.data_mut());
                ActorOutcomeMeta {
                    init_ready: false,
                    poisoned,
                    failure_evidence,
                    recovery_cleanup: None,
                }
            });
            if meta.poisoned {
                let _ = self.poison_tx.send(true);
            }
            send_init(InitReply {
                result: Err(err),
                meta,
            });
            return Ok(());
        }

        let call_res = match origin {
            Some((creation, origin)) => creation.call_on_session_created(accessor, origin).await,
            None => Ok(super::super::InitResult::Ready),
        };
        drop(ticker);

        let reply = accessor.with(|mut access| {
            let mapped = call_res
                .map_err(|err| self.compiled.execution_failure(&boundary, err, Phase::Init))
                .and_then(|res| match res {
                    super::super::InitResult::Ready => Ok(access
                        .data_mut()
                        .references
                        .as_mut()
                        .and_then(references::Ingress::take)),
                    super::super::InitResult::Failed(err) => {
                        let failure =
                            crate::runtime::execution::ToolFailure::failed(err.code, err.message);
                        failure.validate()?;
                        Err(Error::ToolFailure(failure))
                    }
                });
            let (settled, mut meta) = settle_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                &boundary,
                &self.cancellation,
                &self.epoch_ended,
                mapped,
                false,
            );
            // Guest-reported InitResult::Failed is terminal on the Slot too.
            meta.init_ready = settled.is_ok();
            meta.poisoned |= settled.is_err();
            access.data_mut().idle_background = true;
            clear_foreground_state(access.data_mut());
            InitReply {
                result: settled,
                meta,
            }
        });
        if reply.meta.poisoned {
            let _ = self.poison_tx.send(true);
        }
        send_init(reply);
        Ok(())
    }
}

pub(super) struct InvokeActorTask {
    pub(super) compiled: Arc<Compiled>,
    pub(super) bindings: Arc<GuestBindings>,
    pub(super) epoch_ended: CancellationToken,
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) name: String,
    pub(super) arguments: String,

    pub(super) cancellation: CancellationToken,
    pub(super) binding: Option<SessionBinding>,
    pub(super) invocation: ToolContext,
    pub(super) ingress: Option<references::Ingress>,
    pub(super) mutation_scope: Option<MutationScope>,
    pub(super) poison_tx: watch::Sender<bool>,
    pub(super) pending_reply: Arc<Mutex<Option<PendingForegroundReply>>>,
}

impl AccessorTask<RuntimeState> for InvokeActorTask {
    async fn run(self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<()> {
        let InvokeActorTask {
            compiled,
            bindings,
            epoch_ended,
            runtime,
            name,
            arguments,

            cancellation,
            binding,
            invocation,
            ingress,
            mutation_scope,
            poison_tx,
            pending_reply,
        } = self;
        let send_invoke = |reply_msg: InvokeReply| {
            if let Some(PendingForegroundReply::Invoke { reply, .. }) = pending_reply
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = reply.send(reply_msg);
            }
        };
        let boundary =
            super::super::EvidenceBoundary::new(&compiled.evidence_component, Some(&invocation));
        if cancellation.is_cancelled() || epoch_ended.is_cancelled() {
            send_invoke(InvokeReply {
                result: Err(Error::Cancelled),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        }
        if let Err(err) = invocation
            .ensure_admitted(Some(&compiled.admission_identity))
            .map_err(super::super::admission_error)
        {
            send_invoke(InvokeReply {
                result: Err(err),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_millis(compiled.limits.timeout_ms);
        let ticker = match EpochTicker::start(compiled.engine.clone()) {
            Ok(ticker) => ticker,
            Err(err) => {
                send_invoke(InvokeReply {
                    result: Err(err),
                    meta: ActorOutcomeMeta::default(),
                });
                return Ok(());
            }
        };

        let prep = accessor.with(|mut access| {
            let invoke_args_val: serde_json::Value =
                serde_json::from_str(&arguments).unwrap_or(serde_json::Value::Null);
            prepare_foreground_store(
                &compiled,
                access.as_context_mut(),
                cancellation.clone(),
                epoch_ended.clone(),
                deadline,
                Some(runtime.clone()),
                binding,
                Some(invocation.clone()),
                Some((name.clone(), invoke_args_val)),
            )?;
            let state = access.data_mut();
            state.references = ingress;
            state.mutation_scope = mutation_scope;
            Ok::<_, Error>(())
        });
        if let Err(err) = prep {
            drop(ticker);
            drop(invocation);
            let meta = accessor.with(|mut access| {
                let failure_evidence = FailureEvidence::from_error(&err);
                let poisoned = failure_evidence.is_some() || matches!(&err, Error::Wasm(_));
                access.data_mut().idle_background = true;
                clear_foreground_state(access.data_mut());
                ActorOutcomeMeta {
                    init_ready: false,
                    poisoned,
                    failure_evidence,
                    recovery_cleanup: None,
                }
            });
            if meta.poisoned {
                let _ = poison_tx.send(true);
            }
            send_invoke(InvokeReply {
                result: Err(err),
                meta,
            });
            return Ok(());
        }

        let framed_invoke = bindings.framed.is_some();
        let call_res = if let Some(function) = bindings.framed {
            let result = super::super::framed::invoke(
                function,
                accessor,
                name,
                arguments,
                compiled.limits.memory_bytes,
            )
            .await;
            let (content, known_write_committed) = accessor.with(|mut access| {
                let state = access.data_mut();
                (state.framed_content.take(), state.known_write_committed)
            });
            result
                .map_err(|error| compiled.execution_failure(&boundary, error, Phase::Invoke))
                .and_then(|result| {
                    content
                        .ok_or_else(|| Error::wasm("framed invocation lost its content scope"))?
                        .finish(result)
                        .map_err(|error| {
                            super::super::framed::output_error(error, known_write_committed)
                        })
                })
        } else {
            bindings
                .call_invoke(accessor, name, arguments)
                .await
                .map_err(|error| compiled.execution_failure(&boundary, error, Phase::Invoke))
        };
        drop(ticker);

        let reply_msg = accessor.with(|mut access| {
            let lifted: Result<
                (
                    super::super::NativeToolOutput,
                    Option<references::StagedReferences>,
                ),
                Error,
            > = call_res.and_then(|outcome| match outcome {
                Ok(abi::ToolOutput::StreamJob(job)) => {
                    let native = stream_job::attach_stream_job(
                        &mut access,
                        job,
                        &invocation,
                        epoch_ended.clone(),
                    )?;
                    let staged = access
                        .data_mut()
                        .references
                        .as_mut()
                        .and_then(references::Ingress::take);
                    Ok((native, staged))
                }
                other => {
                    let state = access.data_mut();
                    let prepared = output::lift(state, other, framed_invoke).map_err(|error| {
                        if framed_invoke {
                            super::super::framed::output_error(error, state.known_write_committed)
                        } else {
                            error
                        }
                    })?;
                    let success = match &prepared.outcome {
                        super::super::NativeToolOutput::Final(out) => out.failure.is_none(),
                        super::super::NativeToolOutput::Buffered(_) => true,
                    };
                    let staged = if success {
                        access
                            .data_mut()
                            .references
                            .as_mut()
                            .and_then(references::Ingress::take)
                    } else {
                        None
                    };
                    Ok((prepared.outcome, staged))
                }
            });
            let guest_failed = matches!(
                &lifted,
                Ok((super::super::NativeToolOutput::Final(out), _)) if out.failure.is_some()
            );
            let (settled, meta) = settle_foreground_store(
                &compiled,
                access.as_context_mut(),
                &boundary,
                &cancellation,
                &epoch_ended,
                lifted,
                guest_failed,
            );
            access.data_mut().idle_background = true;
            clear_foreground_state(access.data_mut());
            InvokeReply {
                result: settled,
                meta,
            }
        });
        drop(invocation);
        if reply_msg.meta.poisoned {
            let _ = poison_tx.send(true);
        }
        send_invoke(reply_msg);
        Ok(())
    }
}

pub(super) struct LifecycleActorTask {
    pub(super) compiled: Arc<Compiled>,
    pub(super) bindings: Arc<GuestBindings>,
    pub(super) epoch_ended: CancellationToken,
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) event: super::super::lifecycle_hooks::LifecycleEvent,
    pub(super) cancellation: CancellationToken,
    pub(super) binding: Option<SessionBinding>,
    pub(super) invocation: ToolContext,
    pub(super) ingress: Option<references::Ingress>,
    pub(super) staged_wake: Option<Arc<Mutex<Option<crate::runtime::lifecycle::StagedWakeIntent>>>>,
    pub(super) turn_facts: Option<Box<crate::runtime::lifecycle::TurnCompletionFacts>>,
    pub(super) timeout_ms: u64,
    pub(super) poison_tx: watch::Sender<bool>,
    pub(super) pending_reply: Arc<Mutex<Option<PendingForegroundReply>>>,
}

impl AccessorTask<RuntimeState> for LifecycleActorTask {
    async fn run(self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<()> {
        let send_lifecycle = |reply_msg: LifecycleReply| {
            if let Some(PendingForegroundReply::Lifecycle { reply, .. }) = self
                .pending_reply
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = reply.send(reply_msg);
            }
        };
        let boundary = super::super::EvidenceBoundary::new(
            &self.compiled.evidence_component,
            Some(&self.invocation),
        );
        if self.cancellation.is_cancelled() || self.epoch_ended.is_cancelled() {
            send_lifecycle(LifecycleReply {
                result: Err(Error::Cancelled),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        }
        let Some(func) = self.bindings.lifecycle else {
            send_lifecycle(LifecycleReply {
                result: Err(Error::Wasm(
                    format!(
                        "component does not export a compatible {}",
                        microcrab_agent_wit::LIFECYCLE_INTERFACE,
                    )
                    .into(),
                )),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        };
        let effective_timeout_ms = if self.timeout_ms == 0 {
            self.compiled.limits.timeout_ms
        } else {
            self.timeout_ms
        };
        let deadline = Instant::now() + Duration::from_millis(effective_timeout_ms);
        let ticker = match EpochTicker::start(self.compiled.engine.clone()) {
            Ok(ticker) => ticker,
            Err(err) => {
                send_lifecycle(LifecycleReply {
                    result: Err(err),
                    meta: ActorOutcomeMeta::default(),
                });
                return Ok(());
            }
        };

        let prep = accessor.with(|mut access| {
            prepare_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                self.cancellation.clone(),
                self.epoch_ended.clone(),
                deadline,
                Some(self.runtime.clone()),
                self.binding,
                Some(self.invocation),
                Some((String::new(), serde_json::json!({}))),
            )?;
            let state = access.data_mut();
            state.references = self.ingress;
            state.staged_wake = self.staged_wake;
            state.turn_completion_facts = self.turn_facts.map(|facts| *facts);
            if matches!(
                self.event,
                super::super::lifecycle_hooks::LifecycleEvent::BeforeTurnComplete(_)
            ) {
                state.script_profile = super::super::script::ScriptProfile::TurnCompletion;
            }
            Ok::<_, Error>(())
        });
        if let Err(err) = prep {
            drop(ticker);
            let meta = accessor.with(|mut access| {
                let failure_evidence = FailureEvidence::from_error(&err);
                let poisoned = failure_evidence.is_some() || matches!(&err, Error::Wasm(_));
                access.data_mut().idle_background = true;
                clear_foreground_state(access.data_mut());
                ActorOutcomeMeta {
                    init_ready: false,
                    poisoned,
                    failure_evidence,
                    recovery_cleanup: None,
                }
            });
            if meta.poisoned {
                let _ = self.poison_tx.send(true);
            }
            send_lifecycle(LifecycleReply {
                result: Err(err),
                meta,
            });
            return Ok(());
        }

        let event_kind = self.event.kind();
        let call_res =
            super::super::lifecycle_hooks::call_on_event(func, accessor, self.event).await;
        drop(ticker);

        let reply = accessor.with(|mut access| {
            let mapped = call_res
                .map_err(|err| {
                    self.compiled
                        .execution_failure(&boundary, err, Phase::Lifecycle)
                })
                .and_then(|res| match res {
                    Ok(outcome) => {
                        let validated =
                            super::super::lifecycle_hooks::validate_outcome(event_kind, outcome)?;
                        let staged = access
                            .data_mut()
                            .references
                            .as_mut()
                            .and_then(references::Ingress::take);
                        Ok((validated, staged))
                    }
                    Err(failure) => match super::super::lifecycle_hooks::map_guest_failure(failure)
                    {
                        Err(err) => Err(err),
                        Ok(_) => unreachable!("map_guest_failure always returns Err"),
                    },
                });
            let (settled, meta) = settle_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                &boundary,
                &self.cancellation,
                &self.epoch_ended,
                mapped,
                false,
            );
            access.data_mut().idle_background = true;
            clear_foreground_state(access.data_mut());
            LifecycleReply {
                result: settled,
                meta,
            }
        });
        if reply.meta.poisoned {
            let _ = self.poison_tx.send(true);
        }
        send_lifecycle(reply);
        Ok(())
    }
}

pub(super) enum PendingForegroundReply {
    Init {
        boundary: super::super::EvidenceBoundary,
        cancellation: CancellationToken,
        reply: oneshot::Sender<InitReply>,
    },
    Invoke {
        boundary: super::super::EvidenceBoundary,
        cancellation: CancellationToken,
        reply: oneshot::Sender<InvokeReply>,
    },
    Lifecycle {
        boundary: super::super::EvidenceBoundary,
        cancellation: CancellationToken,
        reply: oneshot::Sender<LifecycleReply>,
    },
    Round {
        boundary: super::super::EvidenceBoundary,
        cancellation: CancellationToken,
        reply: oneshot::Sender<RoundReply>,
    },
    Collaboration {
        boundary: super::super::EvidenceBoundary,
        cancellation: CancellationToken,
        reply: oneshot::Sender<CollaborationReply>,
    },
    SlashExecute {
        boundary: super::super::EvidenceBoundary,
        cancellation: CancellationToken,
        reply: oneshot::Sender<SlashReply>,
    },
}

pub(super) struct SlashActorTask {
    pub(super) compiled: Arc<Compiled>,
    pub(super) bindings: Arc<GuestBindings>,
    pub(super) epoch_ended: CancellationToken,
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) request: crate::runtime::slash::SlashRequest,
    pub(super) batch_facts: Option<crate::runtime::slash::SlashBatchFacts>,
    pub(super) host_info: Arc<Result<String, String>>,
    pub(super) cancellation: CancellationToken,
    pub(super) binding: Option<SessionBinding>,
    pub(super) poison_tx: watch::Sender<bool>,
    pub(super) pending_reply: Arc<Mutex<Option<PendingForegroundReply>>>,
}

impl AccessorTask<RuntimeState> for SlashActorTask {
    async fn run(self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<()> {
        let send_slash = |reply_msg: SlashReply| {
            if let Some(PendingForegroundReply::SlashExecute { reply, .. }) = self
                .pending_reply
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = reply.send(reply_msg);
            }
        };
        let boundary = super::super::EvidenceBoundary::new(&self.compiled.evidence_component, None);
        if self.cancellation.is_cancelled() || self.epoch_ended.is_cancelled() {
            send_slash(SlashReply {
                result: Err(Error::Cancelled),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        }
        let Some(ref funcs) = self.bindings.slash else {
            send_slash(SlashReply {
                result: Err(Error::config("active Agent does not export slash commands")),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        };
        let deadline = Instant::now() + Duration::from_millis(self.compiled.limits.timeout_ms);
        let ticker = match EpochTicker::start(self.compiled.engine.clone()) {
            Ok(ticker) => ticker,
            Err(err) => {
                send_slash(SlashReply {
                    result: Err(err),
                    meta: ActorOutcomeMeta::default(),
                });
                return Ok(());
            }
        };
        let prep = accessor.with(|mut access| {
            prepare_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                self.cancellation.clone(),
                self.epoch_ended.clone(),
                deadline,
                Some(self.runtime.clone()),
                self.binding,
                None,
                None,
            )?;
            let state = access.data_mut();
            state.host_info_json = self.host_info;
            state.script_profile = super::super::script::ScriptProfile::Slash;
            state.slash_read_only = self.request.session_busy;
            state.slash_batch_facts = self.batch_facts;
            state.operation_calls_remaining = 0;
            Ok::<_, Error>(())
        });
        if let Err(err) = prep {
            drop(ticker);
            let meta = accessor.with(|mut access| {
                let failure_evidence = FailureEvidence::from_error(&err);
                let poisoned = failure_evidence.is_some() || matches!(&err, Error::Wasm(_));
                access.data_mut().idle_background = true;
                clear_foreground_state(access.data_mut());
                ActorOutcomeMeta {
                    init_ready: false,
                    poisoned,
                    failure_evidence,
                    recovery_cleanup: None,
                }
            });
            if meta.poisoned {
                let _ = self.poison_tx.send(true);
            }
            send_slash(SlashReply {
                result: Err(err),
                meta,
            });
            return Ok(());
        }

        let call_res =
            super::super::slash_hooks::call_execute_slash(funcs, accessor, self.request).await;
        drop(ticker);

        let reply = accessor.with(|mut access| {
            let mapped = call_res
                .map_err(|err| {
                    self.compiled
                        .execution_failure(&boundary, err, Phase::Slash)
                })
                .and_then(|res| match res {
                    Ok(exec) => Ok(exec.into()),
                    Err(msg) => Err(Error::Wasm(
                        msg.chars().take(512).collect::<String>().into(),
                    )),
                });
            let (settled, meta) = settle_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                &boundary,
                &self.cancellation,
                &self.epoch_ended,
                mapped,
                false,
            );
            access.data_mut().idle_background = true;
            clear_foreground_state(access.data_mut());
            SlashReply {
                result: settled,
                meta,
            }
        });
        if reply.meta.poisoned {
            let _ = self.poison_tx.send(true);
        }
        send_slash(reply);
        Ok(())
    }
}

pub(super) struct RoundActorTask {
    pub(super) compiled: Arc<Compiled>,
    pub(super) bindings: Arc<GuestBindings>,
    pub(super) epoch_ended: CancellationToken,
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) event: super::super::round_hooks::RoundHookEvent,
    pub(super) snapshot: crate::runtime::round_snapshot::RoundSnapshotHandle,
    pub(super) staged_vars: Arc<Mutex<crate::runtime::round_snapshot::StagedRoundVars>>,
    pub(super) cancellation: CancellationToken,
    pub(super) binding: Option<SessionBinding>,
    pub(super) invocation: ToolContext,
    pub(super) timeout_ms: u64,
    pub(super) poison_tx: watch::Sender<bool>,
    pub(super) pending_reply: Arc<Mutex<Option<PendingForegroundReply>>>,
}

impl AccessorTask<RuntimeState> for RoundActorTask {
    async fn run(self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<()> {
        let send_round = |reply_msg: RoundReply| {
            if let Some(PendingForegroundReply::Round { reply, .. }) = self
                .pending_reply
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = reply.send(reply_msg);
            }
        };
        let boundary = super::super::EvidenceBoundary::new(
            &self.compiled.evidence_component,
            Some(&self.invocation),
        );
        if self.cancellation.is_cancelled() || self.epoch_ended.is_cancelled() {
            send_round(RoundReply {
                result: Err(Error::Cancelled),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        }
        let Some(func) = self.bindings.round else {
            send_round(RoundReply {
                result: Err(Error::Wasm(
                    format!(
                        "component does not export a compatible {}",
                        microcrab_agent_wit::ROUND_INTERFACE,
                    )
                    .into(),
                )),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        };
        let effective_timeout_ms = if self.timeout_ms == 0 {
            self.compiled.limits.timeout_ms
        } else {
            self.timeout_ms
        };
        let deadline = Instant::now() + Duration::from_millis(effective_timeout_ms);
        let ticker = match EpochTicker::start(self.compiled.engine.clone()) {
            Ok(ticker) => ticker,
            Err(err) => {
                send_round(RoundReply {
                    result: Err(err),
                    meta: ActorOutcomeMeta::default(),
                });
                return Ok(());
            }
        };

        let prep = accessor.with(|mut access| {
            prepare_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                self.cancellation.clone(),
                self.epoch_ended.clone(),
                deadline,
                Some(self.runtime.clone()),
                self.binding,
                Some(self.invocation),
                Some((String::new(), serde_json::json!({}))),
            )?;
            let state = access.data_mut();
            state.round_snapshot = Some(self.snapshot);
            state.staged_round_vars = Some(self.staged_vars);
            Ok::<_, Error>(())
        });
        if let Err(err) = prep {
            drop(ticker);
            let meta = accessor.with(|mut access| {
                let failure_evidence = FailureEvidence::from_error(&err);
                let poisoned = failure_evidence.is_some() || matches!(&err, Error::Wasm(_));
                access.data_mut().idle_background = true;
                clear_foreground_state(access.data_mut());
                ActorOutcomeMeta {
                    init_ready: false,
                    poisoned,
                    failure_evidence,
                    recovery_cleanup: None,
                }
            });
            if meta.poisoned {
                let _ = self.poison_tx.send(true);
            }
            send_round(RoundReply {
                result: Err(err),
                meta,
            });
            return Ok(());
        }

        let call_res = super::super::round_hooks::call_on_round(func, accessor, self.event).await;
        drop(ticker);

        let reply = accessor.with(|mut access| {
            let mapped = call_res
                .map_err(|err| {
                    self.compiled
                        .execution_failure(&boundary, err, Phase::Round)
                })
                .and_then(|res| match res {
                    Ok(()) => Ok(()),
                    Err(failure) => Err(super::super::round_hooks::map_guest_failure(failure)),
                });
            let (settled, meta) = settle_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                &boundary,
                &self.cancellation,
                &self.epoch_ended,
                mapped,
                false,
            );
            access.data_mut().idle_background = true;
            clear_foreground_state(access.data_mut());
            RoundReply {
                result: settled,
                meta,
            }
        });
        if reply.meta.poisoned {
            let _ = self.poison_tx.send(true);
        }
        send_round(reply);
        Ok(())
    }
}

pub(super) struct CollaborationActorTask {
    pub(super) compiled: Arc<Compiled>,
    pub(super) bindings: Arc<GuestBindings>,
    pub(super) epoch_ended: CancellationToken,
    pub(super) runtime: tokio::runtime::Handle,
    pub(super) event: super::super::collaboration_hooks::CollaborationEvent,
    pub(super) cancellation: CancellationToken,
    pub(super) binding: Option<SessionBinding>,
    pub(super) invocation: ToolContext,
    pub(super) timeout_ms: u64,
    pub(super) poison_tx: watch::Sender<bool>,
    pub(super) pending_reply: Arc<Mutex<Option<PendingForegroundReply>>>,
}

impl AccessorTask<RuntimeState> for CollaborationActorTask {
    async fn run(self, accessor: &Accessor<RuntimeState>) -> wasmtime::Result<()> {
        let send_collab = |reply_msg: CollaborationReply| {
            if let Some(PendingForegroundReply::Collaboration { reply, .. }) = self
                .pending_reply
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = reply.send(reply_msg);
            }
        };
        let boundary = super::super::EvidenceBoundary::new(
            &self.compiled.evidence_component,
            Some(&self.invocation),
        );
        if self.cancellation.is_cancelled() || self.epoch_ended.is_cancelled() {
            send_collab(CollaborationReply {
                result: Err(Error::Cancelled),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        }
        let Some(func) = self.bindings.collaboration else {
            send_collab(CollaborationReply {
                result: Err(Error::Wasm(
                    format!(
                        "component does not export a compatible {}",
                        microcrab_agent_wit::COLLABORATION_INTERFACE,
                    )
                    .into(),
                )),
                meta: ActorOutcomeMeta::default(),
            });
            return Ok(());
        };
        let effective_timeout_ms = if self.timeout_ms == 0 {
            self.compiled.limits.timeout_ms
        } else {
            self.timeout_ms
        };
        let deadline = Instant::now() + Duration::from_millis(effective_timeout_ms);
        let ticker = match EpochTicker::start(self.compiled.engine.clone()) {
            Ok(ticker) => ticker,
            Err(err) => {
                send_collab(CollaborationReply {
                    result: Err(err),
                    meta: ActorOutcomeMeta::default(),
                });
                return Ok(());
            }
        };

        let prep = accessor.with(|mut access| {
            prepare_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                self.cancellation.clone(),
                self.epoch_ended.clone(),
                deadline,
                Some(self.runtime.clone()),
                self.binding,
                Some(self.invocation),
                Some((String::new(), serde_json::json!({}))),
            )?;
            Ok::<_, Error>(())
        });
        if let Err(err) = prep {
            drop(ticker);
            let meta = accessor.with(|mut access| {
                let failure_evidence = FailureEvidence::from_error(&err);
                let poisoned = failure_evidence.is_some() || matches!(&err, Error::Wasm(_));
                access.data_mut().idle_background = true;
                clear_foreground_state(access.data_mut());
                ActorOutcomeMeta {
                    init_ready: false,
                    poisoned,
                    failure_evidence,
                    recovery_cleanup: None,
                }
            });
            if meta.poisoned {
                let _ = self.poison_tx.send(true);
            }
            send_collab(CollaborationReply {
                result: Err(err),
                meta,
            });
            return Ok(());
        }

        let call_res =
            super::super::collaboration_hooks::call_on_collaboration(func, accessor, self.event)
                .await;
        drop(ticker);

        let reply = accessor.with(|mut access| {
            let mapped = call_res
                .map_err(|err| {
                    self.compiled
                        .execution_failure(&boundary, err, Phase::Lifecycle)
                })
                .and_then(|res| match res {
                    Ok(()) => Ok(()),
                    Err(failure) => Err(super::super::collaboration_hooks::map_guest_failure(
                        failure,
                    )),
                });
            let (settled, meta) = settle_foreground_store(
                &self.compiled,
                access.as_context_mut(),
                &boundary,
                &self.cancellation,
                &self.epoch_ended,
                mapped,
                false,
            );
            access.data_mut().idle_background = true;
            clear_foreground_state(access.data_mut());
            CollaborationReply {
                result: settled,
                meta,
            }
        });
        if reply.meta.poisoned {
            let _ = self.poison_tx.send(true);
        }
        send_collab(reply);
        Ok(())
    }
}
