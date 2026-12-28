//! Long-lived single-`Store` `Store::run_concurrent` actor per retained `Slot`.
//! Serializes foreground guest calls via `Slot`'s `Worker` lock while allowing
//! background `StreamJob` callbacks and concurrent subsequent invocations to share
//! the same retained WASM instance and `Store`.

mod tasks;
use super::{
    Compiled, EpochTicker, FailureEvidence, GuestBindings, MutationScope, Phase, RecoveryCleanup,
    RuntimeState, SessionBinding, ToolContext, clear_foreground_state,
    microcrab::session::types as abi, output, prepare_foreground_store, references,
    settle_foreground_store, stream_job,
};
use crate::Error;
use futures_util::task::noop_waker_ref;
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Context,
    time::{Duration, Instant},
};
use tasks::*;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use wasmtime::{
    AsContextMut, Engine,
    component::{Accessor, AccessorTask, JoinHandle},
};

#[derive(Default)]
pub(super) struct ActorOutcomeMeta {
    pub init_ready: bool,
    pub poisoned: bool,
    pub failure_evidence: Option<FailureEvidence>,
    pub recovery_cleanup: Option<RecoveryCleanup>,
}

pub(super) struct InitReply {
    pub result: Result<Option<references::StagedReferences>, Error>,
    pub meta: ActorOutcomeMeta,
}

pub(super) struct InvokeReply {
    pub result: Result<
        (
            super::NativeToolOutput,
            Option<references::StagedReferences>,
        ),
        Error,
    >,
    pub meta: ActorOutcomeMeta,
}

pub(super) struct LifecycleReply {
    pub result: Result<
        (
            super::lifecycle_hooks::LifecycleOutcome,
            Option<references::StagedReferences>,
        ),
        Error,
    >,
    pub meta: ActorOutcomeMeta,
}

pub(super) struct RoundReply {
    pub result: Result<(), Error>,
    pub meta: ActorOutcomeMeta,
}

pub(super) struct CollaborationReply {
    pub result: Result<(), Error>,
    pub meta: ActorOutcomeMeta,
}

pub(super) struct SlashReply {
    pub result: Result<crate::runtime::slash::SlashTurnDirective, Error>,
    pub meta: ActorOutcomeMeta,
}

pub(super) enum ActorCommand {
    Init {
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        ingress: Option<references::Ingress>,
        runtime: tokio::runtime::Handle,
        reply: oneshot::Sender<InitReply>,
    },
    Invoke {
        name: String,
        arguments: String,

        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        ingress: Option<references::Ingress>,
        mutation_scope: Option<MutationScope>,
        runtime: tokio::runtime::Handle,
        reply: oneshot::Sender<InvokeReply>,
    },
    Lifecycle {
        event: super::lifecycle_hooks::LifecycleEvent,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        ingress: Option<references::Ingress>,
        staged_wake: Option<Arc<Mutex<Option<crate::runtime::lifecycle::StagedWakeIntent>>>>,
        turn_facts: Option<Box<crate::runtime::lifecycle::TurnCompletionFacts>>,
        timeout_ms: u64,
        runtime: tokio::runtime::Handle,
        reply: oneshot::Sender<LifecycleReply>,
    },
    Round {
        event: super::round_hooks::RoundHookEvent,
        snapshot: crate::runtime::round_snapshot::RoundSnapshotHandle,
        staged_vars: Arc<Mutex<crate::runtime::round_snapshot::StagedRoundVars>>,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        timeout_ms: u64,
        runtime: tokio::runtime::Handle,
        reply: oneshot::Sender<RoundReply>,
    },
    Collaboration {
        event: super::collaboration_hooks::CollaborationEvent,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        timeout_ms: u64,
        runtime: tokio::runtime::Handle,
        reply: oneshot::Sender<CollaborationReply>,
    },
    SlashExecute {
        request: crate::runtime::slash::SlashRequest,
        batch_facts: Option<crate::runtime::slash::SlashBatchFacts>,
        host_info: Arc<Result<String, String>>,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        runtime: tokio::runtime::Handle,
        reply: oneshot::Sender<SlashReply>,
    },
}

pub(super) struct StoreActorHandle {
    cmd_tx: mpsc::UnboundedSender<ActorCommand>,
    engine: Engine,
}

impl StoreActorHandle {
    pub(super) fn spawn(
        compiled: Arc<Compiled>,
        epoch_ended: CancellationToken,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let engine = compiled.engine.clone();
        let actor_runtime = runtime.clone();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        std::mem::drop(tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                actor_runtime.block_on(run_actor_loop(
                    compiled,
                    epoch_ended,
                    actor_runtime.clone(),
                    cmd_rx,
                ));
            });
        }));
        Self { cmd_tx, engine }
    }

    pub(super) fn interrupt(&self) {
        self.engine.increment_epoch();
    }

    pub(super) async fn init(
        &self,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        ingress: Option<references::Ingress>,
        runtime: tokio::runtime::Handle,
    ) -> Result<InitReply, Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Init {
                cancellation,
                binding,
                invocation,
                ingress,
                runtime,
                reply: tx,
            })
            .map_err(|_| {
                Error::lifecycle("initialization worker stopped; effects may be unknown")
            })?;
        rx.await
            .map_err(|_| Error::lifecycle("initialization worker failed; effects may be unknown"))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Dispatches full admitted foreground invoke scope into the retained StoreActor"
    )]
    pub(super) async fn invoke(
        &self,
        name: String,
        arguments: String,

        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        ingress: Option<references::Ingress>,
        mutation_scope: Option<MutationScope>,
        runtime: tokio::runtime::Handle,
    ) -> Result<InvokeReply, Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Invoke {
                name,
                arguments,

                cancellation,
                binding,
                invocation,
                ingress,
                mutation_scope,
                runtime,
                reply: tx,
            })
            .map_err(|_| Error::wasm("WASM store actor closed"))?;
        rx.await.map_err(|_| Error::wasm("WASM worker failed"))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Lifecycle dispatch forwards foreground scope, staged wake, and optional TurnCompletionFacts into StoreActor"
    )]
    pub(super) async fn lifecycle(
        &self,
        event: super::lifecycle_hooks::LifecycleEvent,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        ingress: Option<references::Ingress>,
        staged_wake: Option<Arc<Mutex<Option<crate::runtime::lifecycle::StagedWakeIntent>>>>,
        turn_facts: Option<crate::runtime::lifecycle::TurnCompletionFacts>,
        timeout_ms: u64,
        runtime: tokio::runtime::Handle,
    ) -> Result<LifecycleReply, Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Lifecycle {
                event,
                cancellation,
                binding,
                invocation,
                ingress,
                staged_wake,
                turn_facts: turn_facts.map(Box::new),
                timeout_ms,
                runtime,
                reply: tx,
            })
            .map_err(|_| Error::wasm("WASM store actor closed"))?;
        rx.await
            .map_err(|_| Error::wasm("WASM lifecycle worker failed"))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Dispatches round hook event with admitted foreground snapshot scope into the retained StoreActor"
    )]
    pub(super) async fn round(
        &self,
        event: super::round_hooks::RoundHookEvent,
        snapshot: crate::runtime::round_snapshot::RoundSnapshotHandle,
        staged_vars: Arc<Mutex<crate::runtime::round_snapshot::StagedRoundVars>>,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        timeout_ms: u64,
        runtime: tokio::runtime::Handle,
    ) -> Result<RoundReply, Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Round {
                event,
                snapshot,
                staged_vars,
                cancellation,
                binding,
                invocation,
                timeout_ms,
                runtime,
                reply: tx,
            })
            .map_err(|_| Error::wasm("WASM store actor closed"))?;
        rx.await
            .map_err(|_| Error::wasm("WASM round hook worker failed"))
    }

    pub(super) async fn collaboration(
        &self,
        event: super::collaboration_hooks::CollaborationEvent,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        invocation: ToolContext,
        timeout_ms: u64,
        runtime: tokio::runtime::Handle,
    ) -> Result<CollaborationReply, Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Collaboration {
                event,
                cancellation,
                binding,
                invocation,
                timeout_ms,
                runtime,
                reply: tx,
            })
            .map_err(|_| Error::wasm("WASM store actor closed"))?;
        rx.await
            .map_err(|_| Error::wasm("WASM collaboration hook worker failed"))
    }

    pub(super) async fn slash_execute(
        &self,
        request: crate::runtime::slash::SlashRequest,
        batch_facts: Option<crate::runtime::slash::SlashBatchFacts>,
        host_info: Arc<Result<String, String>>,
        cancellation: CancellationToken,
        binding: Option<SessionBinding>,
        runtime: tokio::runtime::Handle,
    ) -> Result<SlashReply, Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::SlashExecute {
                request,
                batch_facts,
                host_info,
                cancellation,
                binding,
                runtime,
                reply: tx,
            })
            .map_err(|_| Error::wasm("WASM store actor closed"))?;
        rx.await
            .map_err(|_| Error::wasm("WASM slash worker failed"))
    }
}

impl Drop for StoreActorHandle {
    fn drop(&mut self) {
        self.engine.increment_epoch();
    }
}

async fn run_actor_loop(
    compiled: Arc<Compiled>,
    epoch_ended: CancellationToken,
    runtime: tokio::runtime::Handle,
    mut cmd_rx: mpsc::UnboundedReceiver<ActorCommand>,
) {
    let first = tokio::select! {
        biased;
        _ = epoch_ended.cancelled() => None,
        cmd = cmd_rx.recv() => cmd,
    };
    let Some(first_cmd) = first else {
        return;
    };

    let (first_cancel, boundary, host_info) = match &first_cmd {
        ActorCommand::Init {
            cancellation,
            invocation,
            ..
        }
        | ActorCommand::Invoke {
            cancellation,
            invocation,
            ..
        }
        | ActorCommand::Lifecycle {
            cancellation,
            invocation,
            ..
        }
        | ActorCommand::Round {
            cancellation,
            invocation,
            ..
        }
        | ActorCommand::Collaboration {
            cancellation,
            invocation,
            ..
        } => (
            cancellation.clone(),
            super::EvidenceBoundary::new(&compiled.evidence_component, Some(invocation)),
            invocation.state.wasm_instances().host_info(&compiled),
        ),
        ActorCommand::SlashExecute {
            cancellation,
            host_info,
            ..
        } => (
            cancellation.clone(),
            super::EvidenceBoundary::new(&compiled.evidence_component, None),
            host_info.clone(),
        ),
    };
    let deadline = Instant::now() + Duration::from_millis(compiled.limits.timeout_ms);
    let inst_ticker = EpochTicker::start(compiled.engine.clone());
    let mut instance = match inst_ticker {
        Ok(_ticker) => match compiled
            .instantiate_async(
                host_info,
                first_cancel,
                epoch_ended.clone(),
                deadline,
                Some(&runtime),
                &boundary,
            )
            .await
        {
            Ok(instance) => instance,
            Err(err) => {
                let failure_evidence = FailureEvidence::from_error(&err);
                let meta = ActorOutcomeMeta {
                    init_ready: false,
                    poisoned: true,
                    failure_evidence,
                    recovery_cleanup: None,
                };
                match first_cmd {
                    ActorCommand::Init { reply, .. } => {
                        let _ = reply.send(InitReply {
                            result: Err(err),
                            meta,
                        });
                    }
                    ActorCommand::Invoke { reply, .. } => {
                        let _ = reply.send(InvokeReply {
                            result: Err(err),
                            meta,
                        });
                    }
                    ActorCommand::Lifecycle { reply, .. } => {
                        let _ = reply.send(LifecycleReply {
                            result: Err(err),
                            meta,
                        });
                    }
                    ActorCommand::Round { reply, .. } => {
                        let _ = reply.send(RoundReply {
                            result: Err(err),
                            meta,
                        });
                    }
                    ActorCommand::Collaboration { reply, .. } => {
                        let _ = reply.send(CollaborationReply {
                            result: Err(err),
                            meta,
                        });
                    }
                    ActorCommand::SlashExecute { reply, .. } => {
                        let _ = reply.send(SlashReply {
                            result: Err(err),
                            meta,
                        });
                    }
                }
                return;
            }
        },
        Err(err) => {
            let meta = ActorOutcomeMeta {
                init_ready: false,
                poisoned: true,
                failure_evidence: FailureEvidence::from_error(&err),
                recovery_cleanup: None,
            };
            match first_cmd {
                ActorCommand::Init { reply, .. } => {
                    let _ = reply.send(InitReply {
                        result: Err(err),
                        meta,
                    });
                }
                ActorCommand::Invoke { reply, .. } => {
                    let _ = reply.send(InvokeReply {
                        result: Err(err),
                        meta,
                    });
                }
                ActorCommand::Lifecycle { reply, .. } => {
                    let _ = reply.send(LifecycleReply {
                        result: Err(err),
                        meta,
                    });
                }
                ActorCommand::Round { reply, .. } => {
                    let _ = reply.send(RoundReply {
                        result: Err(err),
                        meta,
                    });
                }
                ActorCommand::Collaboration { reply, .. } => {
                    let _ = reply.send(CollaborationReply {
                        result: Err(err),
                        meta,
                    });
                }
                ActorCommand::SlashExecute { reply, .. } => {
                    let _ = reply.send(SlashReply {
                        result: Err(err),
                        meta,
                    });
                }
            }
            return;
        }
    };

    let bindings = Arc::new(instance.bindings);
    let (poison_tx, mut poison_rx) = watch::channel(false);
    let pending_reply: Arc<Mutex<Option<PendingForegroundReply>>> = Arc::new(Mutex::new(None));
    let pending_concurrent = Arc::clone(&pending_reply);
    let actor_compiled = Arc::clone(&compiled);
    let actor_epoch_ended = epoch_ended.clone();

    if let Err(err) = instance
        .store
        .run_concurrent(async move |accessor| {
            let mut joins: Vec<JoinHandle> = Vec::new();
            let dispatch_cmd = |cmd: ActorCommand, joins: &mut Vec<JoinHandle>| match cmd {
                ActorCommand::Init {
                    cancellation,
                    binding,
                    invocation,
                    ingress,
                    runtime,
                    reply,
                } => {
                    let bnd = super::EvidenceBoundary::new(
                        &actor_compiled.evidence_component,
                        Some(&invocation),
                    );
                    *pending_concurrent.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(PendingForegroundReply::Init {
                            boundary: bnd,
                            cancellation: cancellation.clone(),
                            reply,
                        });
                    if let Ok(j) = accessor.spawn(InitActorTask {
                        compiled: actor_compiled.clone(),
                        bindings: bindings.clone(),
                        epoch_ended: actor_epoch_ended.clone(),
                        runtime,
                        cancellation,
                        binding,
                        invocation,
                        ingress,
                        poison_tx: poison_tx.clone(),
                        pending_reply: Arc::clone(&pending_concurrent),
                    }) {
                        joins.push(j);
                    } else if let Some(PendingForegroundReply::Init { reply, .. }) =
                        pending_concurrent
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                    {
                        let _ = reply.send(InitReply {
                            result: Err(Error::wasm("WASM worker spawn failed")),
                            meta: ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence: None,
                                recovery_cleanup: None,
                            },
                        });
                    }
                }
                ActorCommand::Invoke {
                    name,
                    arguments,

                    cancellation,
                    binding,
                    invocation,
                    ingress,
                    mutation_scope,
                    runtime,
                    reply,
                } => {
                    let bnd = super::EvidenceBoundary::new(
                        &actor_compiled.evidence_component,
                        Some(&invocation),
                    );
                    *pending_concurrent.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(PendingForegroundReply::Invoke {
                            boundary: bnd,
                            cancellation: cancellation.clone(),
                            reply,
                        });
                    if let Ok(j) = accessor.spawn(InvokeActorTask {
                        compiled: actor_compiled.clone(),
                        bindings: bindings.clone(),
                        epoch_ended: actor_epoch_ended.clone(),
                        runtime,
                        name,
                        arguments,

                        cancellation,
                        binding,
                        invocation,
                        ingress,
                        mutation_scope,
                        poison_tx: poison_tx.clone(),
                        pending_reply: Arc::clone(&pending_concurrent),
                    }) {
                        joins.push(j);
                    } else if let Some(PendingForegroundReply::Invoke { reply, .. }) =
                        pending_concurrent
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                    {
                        let _ = reply.send(InvokeReply {
                            result: Err(Error::wasm("WASM worker spawn failed")),
                            meta: ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence: None,
                                recovery_cleanup: None,
                            },
                        });
                    }
                }
                ActorCommand::Lifecycle {
                    event,
                    cancellation,
                    binding,
                    invocation,
                    ingress,
                    staged_wake,
                    turn_facts,
                    timeout_ms,
                    runtime,
                    reply,
                } => {
                    let bnd = super::EvidenceBoundary::new(
                        &actor_compiled.evidence_component,
                        Some(&invocation),
                    );
                    *pending_concurrent.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(PendingForegroundReply::Lifecycle {
                            boundary: bnd,
                            cancellation: cancellation.clone(),
                            reply,
                        });
                    if let Ok(j) = accessor.spawn(LifecycleActorTask {
                        compiled: actor_compiled.clone(),
                        bindings: bindings.clone(),
                        epoch_ended: actor_epoch_ended.clone(),
                        runtime,
                        event,
                        cancellation,
                        binding,
                        invocation,
                        ingress,
                        staged_wake,
                        turn_facts,
                        timeout_ms,
                        poison_tx: poison_tx.clone(),
                        pending_reply: Arc::clone(&pending_concurrent),
                    }) {
                        joins.push(j);
                    } else if let Some(PendingForegroundReply::Lifecycle { reply, .. }) =
                        pending_concurrent
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                    {
                        let _ = reply.send(LifecycleReply {
                            result: Err(Error::wasm("WASM lifecycle worker spawn failed")),
                            meta: ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence: None,
                                recovery_cleanup: None,
                            },
                        });
                    }
                }
                ActorCommand::Round {
                    event,
                    snapshot,
                    staged_vars,
                    cancellation,
                    binding,
                    invocation,
                    timeout_ms,
                    runtime,
                    reply,
                } => {
                    let bnd = super::EvidenceBoundary::new(
                        &actor_compiled.evidence_component,
                        Some(&invocation),
                    );
                    *pending_concurrent.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(PendingForegroundReply::Round {
                            boundary: bnd,
                            cancellation: cancellation.clone(),
                            reply,
                        });
                    if let Ok(j) = accessor.spawn(RoundActorTask {
                        compiled: actor_compiled.clone(),
                        bindings: bindings.clone(),
                        epoch_ended: actor_epoch_ended.clone(),
                        runtime,
                        event,
                        snapshot,
                        staged_vars,
                        cancellation,
                        binding,
                        invocation,
                        timeout_ms,
                        poison_tx: poison_tx.clone(),
                        pending_reply: Arc::clone(&pending_concurrent),
                    }) {
                        joins.push(j);
                    } else if let Some(PendingForegroundReply::Round { reply, .. }) =
                        pending_concurrent
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                    {
                        let _ = reply.send(RoundReply {
                            result: Err(Error::wasm("WASM round hook worker spawn failed")),
                            meta: ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence: None,
                                recovery_cleanup: None,
                            },
                        });
                    }
                }
                ActorCommand::Collaboration {
                    event,
                    cancellation,
                    binding,
                    invocation,
                    timeout_ms,
                    runtime,
                    reply,
                } => {
                    let bnd = super::EvidenceBoundary::new(
                        &actor_compiled.evidence_component,
                        Some(&invocation),
                    );
                    *pending_concurrent.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(PendingForegroundReply::Collaboration {
                            boundary: bnd,
                            cancellation: cancellation.clone(),
                            reply,
                        });
                    if let Ok(j) = accessor.spawn(CollaborationActorTask {
                        compiled: actor_compiled.clone(),
                        bindings: bindings.clone(),
                        epoch_ended: actor_epoch_ended.clone(),
                        runtime,
                        event,
                        cancellation,
                        binding,
                        invocation,
                        timeout_ms,
                        poison_tx: poison_tx.clone(),
                        pending_reply: Arc::clone(&pending_concurrent),
                    }) {
                        joins.push(j);
                    } else if let Some(PendingForegroundReply::Collaboration { reply, .. }) =
                        pending_concurrent
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                    {
                        let _ = reply.send(CollaborationReply {
                            result: Err(Error::wasm("WASM collaboration hook worker spawn failed")),
                            meta: ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence: None,
                                recovery_cleanup: None,
                            },
                        });
                    }
                }
                ActorCommand::SlashExecute {
                    request,
                    batch_facts,
                    host_info,
                    cancellation,
                    binding,
                    runtime,
                    reply,
                } => {
                    let bnd =
                        super::EvidenceBoundary::new(&actor_compiled.evidence_component, None);
                    *pending_concurrent.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(PendingForegroundReply::SlashExecute {
                            boundary: bnd,
                            cancellation: cancellation.clone(),
                            reply,
                        });
                    if let Ok(j) = accessor.spawn(SlashActorTask {
                        compiled: actor_compiled.clone(),
                        bindings: bindings.clone(),
                        epoch_ended: actor_epoch_ended.clone(),
                        runtime,
                        request,
                        batch_facts,
                        host_info,
                        cancellation,
                        binding,
                        poison_tx: poison_tx.clone(),
                        pending_reply: Arc::clone(&pending_concurrent),
                    }) {
                        joins.push(j);
                    } else if let Some(PendingForegroundReply::SlashExecute { reply, .. }) =
                        pending_concurrent
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                    {
                        let _ = reply.send(SlashReply {
                            result: Err(Error::wasm("WASM slash worker spawn failed")),
                            meta: ActorOutcomeMeta {
                                init_ready: false,
                                poisoned: true,
                                failure_evidence: None,
                                recovery_cleanup: None,
                            },
                        });
                    }
                }
            };

            dispatch_cmd(first_cmd, &mut joins);

            loop {
                joins.retain_mut(|j| {
                    let mut cx = Context::from_waker(noop_waker_ref());
                    Pin::new(j).poll(&mut cx).is_pending()
                });
                tokio::select! {
                    biased;
                    _ = actor_epoch_ended.cancelled() => {
                        break;
                    }
                    changed = poison_rx.changed() => {
                        if changed.is_err() || *poison_rx.borrow() {
                            break;
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else {
                            break;
                        };
                        dispatch_cmd(cmd, &mut joins);
                    }
                }
            }

            accessor.with(|mut access| {
                let state = access.data_mut();
                for cancel in state.active_stream_cancels.drain(..) {
                    cancel.cancel();
                }
                for scope in state.net_sockets.values() {
                    scope.cancel.cancel();
                }
            });
            actor_compiled.engine.increment_epoch();
            for j in joins {
                j.abort();
            }
        })
        .await
    {
        tracing::error!("StoreActor run_concurrent exited with error: {err:?}");
        let (has_mutation, recovery_cleanup) = {
            let state = instance.store.data_mut();
            for cancel in state.active_stream_cancels.drain(..) {
                cancel.cancel();
            }
            for scope in state.net_sockets.values() {
                scope.cancel.cancel();
            }
            let has_mutation = state.has_mutation_outcome();
            let cleanup = if state
                .tool_context
                .as_ref()
                .is_some_and(|ctx| ctx.subject.is_tool())
            {
                super::RecoveryCleanup::capture(state)
            } else {
                None
            };
            clear_foreground_state(state);
            (has_mutation, cleanup)
        };
        if let Some(pending) = pending_reply
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let stop_cancelled = err.chain().any(|c| {
                matches!(
                    c.downcast_ref::<crate::observation::wasm::Stop>(),
                    Some(crate::observation::wasm::Stop::Cancelled)
                )
            });
            match pending {
                PendingForegroundReply::Init {
                    boundary,
                    cancellation,
                    reply,
                } => {
                    let mapped = if epoch_ended.is_cancelled()
                        || cancellation.is_cancelled()
                        || stop_cancelled
                    {
                        Err(Error::Cancelled)
                    } else {
                        Err(compiled.execution_failure(&boundary, err, Phase::Init))
                    };
                    let failure_evidence =
                        mapped.as_ref().err().and_then(FailureEvidence::from_error);
                    let _ = reply.send(InitReply {
                        result: mapped,
                        meta: ActorOutcomeMeta {
                            init_ready: false,
                            poisoned: true,
                            failure_evidence,
                            recovery_cleanup: None,
                        },
                    });
                }
                PendingForegroundReply::Invoke {
                    boundary,
                    cancellation,
                    reply,
                } => {
                    let mapped = if epoch_ended.is_cancelled()
                        || ((cancellation.is_cancelled() || stop_cancelled) && !has_mutation)
                    {
                        Err(Error::Cancelled)
                    } else {
                        Err(compiled.execution_failure(&boundary, err, Phase::Invoke))
                    };
                    let failure_evidence =
                        mapped.as_ref().err().and_then(FailureEvidence::from_error);
                    let _ = reply.send(InvokeReply {
                        result: mapped,
                        meta: ActorOutcomeMeta {
                            init_ready: false,
                            poisoned: true,
                            failure_evidence,
                            recovery_cleanup,
                        },
                    });
                }
                PendingForegroundReply::Lifecycle {
                    boundary,
                    cancellation,
                    reply,
                } => {
                    let mapped = if epoch_ended.is_cancelled()
                        || cancellation.is_cancelled()
                        || stop_cancelled
                    {
                        Err(Error::Cancelled)
                    } else {
                        Err(compiled.execution_failure(&boundary, err, Phase::Lifecycle))
                    };
                    let failure_evidence =
                        mapped.as_ref().err().and_then(FailureEvidence::from_error);
                    let _ = reply.send(LifecycleReply {
                        result: mapped,
                        meta: ActorOutcomeMeta {
                            init_ready: false,
                            poisoned: true,
                            failure_evidence,
                            recovery_cleanup: None,
                        },
                    });
                }
                PendingForegroundReply::Round {
                    boundary,
                    cancellation,
                    reply,
                } => {
                    let mapped = if epoch_ended.is_cancelled()
                        || cancellation.is_cancelled()
                        || stop_cancelled
                    {
                        Err(Error::Cancelled)
                    } else {
                        Err(compiled.execution_failure(&boundary, err, Phase::Round))
                    };
                    let failure_evidence =
                        mapped.as_ref().err().and_then(FailureEvidence::from_error);
                    let _ = reply.send(RoundReply {
                        result: mapped,
                        meta: ActorOutcomeMeta {
                            init_ready: false,
                            poisoned: true,
                            failure_evidence,
                            recovery_cleanup: None,
                        },
                    });
                }
                PendingForegroundReply::Collaboration {
                    boundary,
                    cancellation,
                    reply,
                } => {
                    let mapped = if epoch_ended.is_cancelled()
                        || cancellation.is_cancelled()
                        || stop_cancelled
                    {
                        Err(Error::Cancelled)
                    } else {
                        Err(compiled.execution_failure(&boundary, err, Phase::Lifecycle))
                    };
                    let failure_evidence =
                        mapped.as_ref().err().and_then(FailureEvidence::from_error);
                    let _ = reply.send(CollaborationReply {
                        result: mapped,
                        meta: ActorOutcomeMeta {
                            init_ready: false,
                            poisoned: true,
                            failure_evidence,
                            recovery_cleanup: None,
                        },
                    });
                }
                PendingForegroundReply::SlashExecute {
                    boundary,
                    cancellation,
                    reply,
                } => {
                    let mapped = if epoch_ended.is_cancelled()
                        || cancellation.is_cancelled()
                        || stop_cancelled
                    {
                        Err(Error::Cancelled)
                    } else {
                        Err(compiled.execution_failure(&boundary, err, Phase::Slash))
                    };
                    let failure_evidence =
                        mapped.as_ref().err().and_then(FailureEvidence::from_error);
                    let _ = reply.send(SlashReply {
                        result: mapped,
                        meta: ActorOutcomeMeta {
                            init_ready: false,
                            poisoned: true,
                            failure_evidence,
                            recovery_cleanup: None,
                        },
                    });
                }
            }
        }
    }
}
