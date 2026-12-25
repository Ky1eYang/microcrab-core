//! Session-level dispatch for optional Agent lifecycle hooks (`microcrab:agent/lifecycle`).
use super::SessionInner;
use crate::Error;
pub(crate) use crate::runtime::lifecycle::{
    CompactSummaryEvent, EnterEpochEvent, LifecycleEvent, LifecycleEventKind, LifecycleOutcome,
    ModeChangedEvent, SessionCloseEvent, SessionRestoredEvent,
};
use tokio_util::sync::CancellationToken;

pub(super) struct PreparedEpochHook {
    pub(super) original: crate::State,
    pub(super) candidate: crate::State,
    _fence: crate::state::endpoint::VariableFence,
}

#[derive(Default)]
pub(super) struct CollaborationQueue {
    seen: std::collections::VecDeque<String>,
    sealed: bool,
    sender: Option<
        tokio::sync::mpsc::UnboundedSender<crate::runtime::collaboration::CollaborationEvent>,
    >,
    worker: Option<tokio::task::JoinHandle<()>>,
}

const MAX_COLLABORATION_DEDUP: usize = 512;

impl SessionInner {
    pub(crate) fn has_collaboration_subscriber(
        &self,
        kind: crate::runtime::collaboration::CollaborationEventKind,
    ) -> bool {
        #[cfg(feature = "wasm")]
        {
            self.runtime.agent_binding().is_some_and(|binding| {
                binding
                    .agents()
                    .iter()
                    .any(|agent| agent.collaboration_events.contains(&kind))
            })
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = kind;
            false
        }
    }

    pub(crate) fn enqueue_collaboration_event(
        self: &std::sync::Arc<Self>,
        event: crate::runtime::collaboration::CollaborationEvent,
    ) {
        if self.faulted.load(std::sync::atomic::Ordering::Acquire)
            || !self.has_collaboration_subscriber(event.kind())
        {
            return;
        }
        let mut queue = self
            .collaboration_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if queue.sealed {
            return;
        }
        let op_id = event.operation_id().to_owned();
        if queue.seen.iter().any(|existing| existing == &op_id) {
            return;
        }
        if queue.seen.len() >= MAX_COLLABORATION_DEDUP {
            queue.seen.pop_front();
        }
        queue.seen.push_back(op_id);
        let needs_worker = queue
            .sender
            .as_ref()
            .is_none_or(tokio::sync::mpsc::UnboundedSender::is_closed);
        if needs_worker {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let weak = self.self_weak.clone();
            let handle = tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    inner.dispatch_collaboration_event(ev).await;
                }
            });
            queue.sender = Some(tx);
            queue.worker = Some(handle);
        }
        if let Some(tx) = &queue.sender {
            let _ = tx.send(event);
        }
    }

    pub(super) async fn drain_collaboration_events(&self) {
        let worker = {
            let mut queue = self
                .collaboration_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            queue.sealed = true;
            queue.sender = None;
            queue.worker.take()
        };
        let Some(worker) = worker else {
            return;
        };
        let timeout_ms = self.state().limits.lifecycle_timeout_ms;
        if tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), worker)
            .await
            .is_err()
        {
            tracing::warn!("timed out draining queued Agent collaboration events before close");
        }
    }

    async fn dispatch_collaboration_event(
        &self,
        event: crate::runtime::collaboration::CollaborationEvent,
    ) {
        #[cfg(not(feature = "wasm"))]
        {
            let _ = event;
        }
        #[cfg(feature = "wasm")]
        {
            use crate::policy::InvocationSubject;
            use crate::runtime::execution::{ExecutionSnapshot, FinalOutput};
            use std::sync::atomic::{AtomicU64, Ordering};

            static COLLAB_SEQ: AtomicU64 = AtomicU64::new(1);

            if self.faulted.load(Ordering::Acquire) {
                return;
            }
            let Some(lifecycle) = self.runtime.agent_binding() else {
                return;
            };
            let Ok(snapshot) = self.runtime.permission_controller().snapshot() else {
                return;
            };
            let kind = event.kind();
            if !lifecycle.subscribes_to_collaboration(&snapshot.config.agent, kind) {
                return;
            }

            let session_id = self.state.processes().session_id().to_owned();
            let timeout_ms = self.state().limits.lifecycle_timeout_ms;
            let seq = COLLAB_SEQ.fetch_add(1, Ordering::Relaxed);
            let event_label = format!("collaboration:{}", kind.as_str());
            let subject = InvocationSubject::AgentLifecycle {
                component: lifecycle.component().into(),
                event: event_label.clone(),
            };
            let call_id = format!("agent-collab:{seq}:{}", lifecycle.component());
            let mut row = ExecutionSnapshot::new(
                session_id.clone(),
                call_id.clone(),
                String::new(),
                snapshot.config.agent.clone(),
                Some(snapshot.config.mode.clone()),
            );
            row.subject = subject.clone();
            let executions = self.state.executions();
            let cancel = CancellationToken::new();
            let Ok(execution_id) = executions.admit_detached(row, cancel.clone()) else {
                return;
            };

            let mut invocation = crate::runtime::tool::ToolContext::new(
                self.state.clone(),
                self.state.processes(),
                cancel.child_token(),
                call_id,
                String::new(),
                session_id.clone(),
                snapshot.config.agent.clone(),
                Some(snapshot.config.mode.clone()),
            );
            invocation.subject = subject;
            invocation.execution_id = Some(execution_id);

            if let Err(err) = self.runtime.admit_lifecycle(lifecycle, &mut invocation) {
                let runtime_err = err.into_runtime_error();
                executions.finish_error(execution_id, &runtime_err).await;
                tracing::warn!(
                    event = kind.as_str(),
                    reason = %runtime_err.diagnostic_reason(),
                    "Agent collaboration admission failed"
                );
                return;
            }

            let op_detail = event.operation_id().to_owned();
            let mut callback_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                self.auditor.as_ref(),
                microcrab_auditor::LifecycleSpanKind::LifecycleCallback,
                || crate::observation::lifecycle::SpanMeta {
                    cause: Some(microcrab_auditor::SpanCause {
                        kind: microcrab_auditor::SpanCauseKind::Lifecycle,
                        parent_span_id: None,
                        detail: Some(op_detail),
                    }),
                    session_id: Some(session_id.clone()),
                    subagent_id: self.lifecycle_subagent_id(),
                    epoch: Some(self.state().epoch_id),
                    turn: self.state().turn_id,
                    call_id: Some(invocation.call_id.clone()),
                    hook_name: Some(event_label),
                    ..Default::default()
                },
            );
            let dispatch_result = lifecycle
                .dispatch_collaboration(invocation, event, timeout_ms)
                .await;
            callback_guard.finish_result(&dispatch_result);
            match dispatch_result {
                Ok(()) => {
                    let _ = executions
                        .complete_detached(
                            execution_id,
                            FinalOutput {
                                content: "Agent collaboration notification settled".into(),
                                failure: None,
                                attachments: Vec::new(),
                            },
                        )
                        .await;
                }
                Err(err) => {
                    executions.finish_error(execution_id, &err).await;
                    let reason: String = err.diagnostic_reason().chars().take(256).collect();
                    tracing::warn!(
                        event = kind.as_str(),
                        %reason,
                        "Agent collaboration notification failed"
                    );
                }
            }
        }
    }
}

impl SessionInner {
    /// Cheap preflight before building event payloads. Dispatch still verifies the
    /// selected Agent and its permission snapshot at the actual invocation boundary.
    pub(super) fn has_lifecycle_subscriber(&self, kind: LifecycleEventKind) -> bool {
        #[cfg(feature = "wasm")]
        {
            self.runtime.agent_binding().is_some_and(|binding| {
                binding
                    .agents()
                    .iter()
                    .any(|agent| agent.lifecycle_events.contains(&kind))
            })
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = kind;
            false
        }
    }

    /// An observer cannot turn a committed transition into a retryable failure.
    pub(super) async fn notify_lifecycle_event(
        &self,
        event: LifecycleEvent,
        cancel: &CancellationToken,
    ) {
        let kind = event.kind();
        if let Err(error) = self.dispatch_lifecycle_event(event, cancel, None).await {
            let reason: String = error.diagnostic_reason().chars().take(256).collect();
            tracing::warn!(event = kind.as_str(), %reason, "Agent lifecycle notification failed");
        }
    }

    pub(crate) async fn dispatch_lifecycle_event(
        &self,
        event: LifecycleEvent,
        cancel: &CancellationToken,
        timeout_override_ms: Option<u64>,
    ) -> Result<LifecycleOutcome, Error> {
        if let LifecycleEvent::BeforeEnterEpoch(event) = event {
            if let Some(hook) = self
                .prepare_epoch_hook(event, cancel, timeout_override_ms)
                .await?
            {
                self.publish_epoch_hook(hook, cancel).await?;
            }
            return Ok(LifecycleOutcome::Ack);
        }
        self.dispatch_lifecycle_on(&self.state, event, cancel, timeout_override_ms)
            .await
    }

    pub(super) async fn prepare_epoch_hook(
        &self,
        event: EnterEpochEvent,
        cancel: &CancellationToken,
        timeout_override_ms: Option<u64>,
    ) -> Result<Option<PreparedEpochHook>, Error> {
        if !self.has_lifecycle_subscriber(LifecycleEventKind::BeforeEnterEpoch) {
            return Ok(None);
        }
        let (original, candidate, endpoint) = self
            .state
            .lifecycle_candidate(self.closed.clone(), self.faulted.clone());
        self.dispatch_lifecycle_on(
            &candidate,
            LifecycleEvent::BeforeEnterEpoch(event),
            cancel,
            timeout_override_ms,
        )
        .await?;
        let fence = endpoint.fence().await?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.state.validate_preparation(&original)?;
        Ok(Some(PreparedEpochHook {
            original,
            candidate,
            _fence: fence,
        }))
    }

    pub(super) async fn publish_epoch_hook(
        &self,
        hook: PreparedEpochHook,
        cancel: &CancellationToken,
    ) -> Result<(), Error> {
        let _live_fence = self.endpoint.fence().await?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.state
            .commit_epoch_hook(&hook.original, &hook.candidate)
    }

    pub(super) async fn dispatch_lifecycle_on(
        &self,
        state: &crate::State,
        event: LifecycleEvent,
        cancel: &CancellationToken,
        timeout_override_ms: Option<u64>,
    ) -> Result<LifecycleOutcome, Error> {
        self.dispatch_lifecycle_on_with_wake_and_facts(
            state,
            event,
            cancel,
            timeout_override_ms,
            None,
            None,
        )
        .await
    }

    pub(super) async fn dispatch_lifecycle_on_with_wake_and_facts(
        &self,
        state: &crate::State,
        event: LifecycleEvent,
        cancel: &CancellationToken,
        timeout_override_ms: Option<u64>,
        staged_wake: Option<
            std::sync::Arc<std::sync::Mutex<Option<crate::runtime::lifecycle::StagedWakeIntent>>>,
        >,
        turn_facts: Option<crate::runtime::lifecycle::TurnCompletionFacts>,
    ) -> Result<LifecycleOutcome, Error> {
        #[cfg(not(feature = "wasm"))]
        {
            let _ = (staged_wake, turn_facts);
        }
        #[cfg(not(feature = "wasm"))]
        {
            let _ = (state, event, cancel, timeout_override_ms);
            Ok(LifecycleOutcome::Ack)
        }
        #[cfg(feature = "wasm")]
        {
            use crate::policy::InvocationSubject;
            use crate::runtime::execution::{ExecutionSnapshot, FinalOutput};
            use std::sync::atomic::{AtomicU64, Ordering};

            static LIFECYCLE_SEQ: AtomicU64 = AtomicU64::new(1);

            let Some(lifecycle) = self.runtime.agent_binding() else {
                return Ok(LifecycleOutcome::Ack);
            };
            let snapshot = self
                .runtime
                .permission_controller()
                .snapshot()
                .map_err(|error| {
                    Error::config_with_private(error.public_reason(), error.to_string())
                })?;
            let kind = event.kind();
            if !lifecycle.subscribes_to(&snapshot.config.agent, kind)
                || (kind == LifecycleEventKind::BeforeSessionClose
                    && !self.agent_initialization_complete())
            {
                return Ok(LifecycleOutcome::Ack);
            }
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }

            let session_id = self.state.processes().session_id().to_owned();
            let timeout_ms =
                timeout_override_ms.unwrap_or_else(|| self.state().limits.lifecycle_timeout_ms);
            let seq = LIFECYCLE_SEQ.fetch_add(1, Ordering::Relaxed);
            let subject = InvocationSubject::AgentLifecycle {
                component: lifecycle.component().into(),
                event: kind.as_str().into(),
            };
            let call_id = format!("agent-lifecycle:{seq}:{}", lifecycle.component());
            let mut row = ExecutionSnapshot::new(
                session_id.clone(),
                call_id.clone(),
                String::new(),
                snapshot.config.agent.clone(),
                Some(snapshot.config.mode.clone()),
            );
            row.subject = subject.clone();
            let executions = self.state.executions();
            let execution_id = executions.admit_detached(row, cancel.clone())?;

            let mut invocation = crate::runtime::tool::ToolContext::new(
                state.clone(),
                self.state.processes(),
                cancel.child_token(),
                call_id,
                String::new(),
                session_id.clone(),
                snapshot.config.agent.clone(),
                Some(snapshot.config.mode.clone()),
            );
            invocation.subject = subject;
            invocation.execution_id = Some(execution_id);

            if let Err(err) = self.runtime.admit_lifecycle(lifecycle, &mut invocation) {
                let runtime_err = err.into_runtime_error();
                executions.finish_error(execution_id, &runtime_err).await;
                return Err(runtime_err);
            }

            let mut callback_guard = crate::observation::lifecycle::LifecycleSpanGuard::start(
                self.auditor.as_ref(),
                microcrab_auditor::LifecycleSpanKind::LifecycleCallback,
                || crate::observation::lifecycle::SpanMeta {
                    session_id: Some(session_id.clone()),
                    subagent_id: self.lifecycle_subagent_id(),
                    epoch: Some(state.snapshot().epoch_id),
                    turn: state.snapshot().turn_id,
                    call_id: Some(invocation.call_id.clone()),
                    hook_name: Some(kind.as_str().into()),
                    ..Default::default()
                },
            );
            let dispatch_result = lifecycle
                .dispatch_event_with_wake_and_facts(
                    invocation,
                    event,
                    staged_wake.clone(),
                    turn_facts,
                    timeout_ms,
                )
                .await;
            if matches!(
                &dispatch_result,
                Err(Error::Cancelled | Error::ExecutionInterrupted | Error::Closed)
            ) || cancel.is_cancelled()
            {
                callback_guard.request_cancel(Some("cancelled"));
            }
            callback_guard.finish_result(&dispatch_result);
            match dispatch_result {
                Ok(outcome) => {
                    executions
                        .complete_detached(
                            execution_id,
                            FinalOutput {
                                content: "Agent lifecycle hook settled".into(),
                                failure: None,
                                attachments: Vec::new(),
                            },
                        )
                        .await?;
                    Ok(outcome)
                }
                Err(err) => {
                    if let Some(slot) = &staged_wake {
                        *slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    }
                    executions.finish_error(execution_id, &err).await;
                    Err(err)
                }
            }
        }
    }
}
