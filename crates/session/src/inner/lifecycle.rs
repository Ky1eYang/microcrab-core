//! Session-level dispatch for optional Agent lifecycle hooks (`microcrab:agent/lifecycle@0.11.2`).
use super::SessionInner;
use crate::Error;
pub(crate) use crate::runtime::lifecycle::{
    CompactSummaryEvent, EnterEpochEvent, LifecycleEvent, LifecycleEventKind, LifecycleOutcome,
    ModeChangedEvent, SessionCloseEvent, SessionRestoredEvent, TurnEndedEvent,
};
use tokio_util::sync::CancellationToken;

impl SessionInner {
    pub(crate) async fn dispatch_lifecycle_event(
        &self,
        event: LifecycleEvent,
        cancel: &CancellationToken,
        timeout_override_ms: Option<u64>,
    ) -> Result<LifecycleOutcome, Error> {
        #[cfg(not(feature = "wasm"))]
        {
            let _ = (event, cancel, timeout_override_ms);
            Ok(LifecycleOutcome::Ack)
        }
        #[cfg(feature = "wasm")]
        {
            use crate::policy::InvocationSubject;
            use crate::runtime::execution::{ExecutionSnapshot, FinalOutput};
            use std::sync::atomic::{AtomicU64, Ordering};

            static LIFECYCLE_SEQ: AtomicU64 = AtomicU64::new(1);

            let snapshot = self
                .runtime
                .permission_controller()
                .snapshot()
                .map_err(|error| {
                    Error::config_with_private(error.public_reason(), error.to_string())
                })?;
            let kind = event.kind();
            let subscribed: Vec<_> = self
                .runtime
                .wasm_lifecycles()
                .into_iter()
                .filter(|lifecycle| lifecycle.subscribes_to(&snapshot.config.agent, kind))
                .collect();
            if subscribed.is_empty() {
                return Ok(LifecycleOutcome::Ack);
            }
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }

            let session_id = self.state.processes().session_id().to_owned();
            let timeout_ms =
                timeout_override_ms.unwrap_or_else(|| self.state().limits.lifecycle_timeout_ms);
            let mut final_outcome = LifecycleOutcome::Ack;
            let mut current_event = event;

            for lifecycle in subscribed {
                if kind == LifecycleEventKind::BeforeSessionClose
                    && !lifecycle.is_initialized_for_close(&self.state)
                {
                    continue;
                }
                if cancel.is_cancelled() {
                    return Err(Error::Cancelled);
                }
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

                if let Err(err) = self.runtime.admit_lifecycle(&lifecycle, &mut invocation) {
                    let runtime_err = err.into_runtime_error();
                    executions.finish_error(execution_id, &runtime_err).await;
                    return Err(runtime_err);
                }

                match lifecycle
                    .dispatch_event(invocation, current_event.clone(), timeout_ms)
                    .await
                {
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
                        if let LifecycleOutcome::Compact(ref decision) = outcome {
                            if let Some(ref rewritten) = decision.summary {
                                if let LifecycleEvent::AfterCompactSummary(ref mut ev) =
                                    current_event
                                {
                                    ev.summary = rewritten.clone();
                                }
                                final_outcome = outcome;
                            } else if matches!(final_outcome, LifecycleOutcome::Ack) {
                                final_outcome = outcome;
                            }
                        }
                    }
                    Err(err) => {
                        executions.finish_error(execution_id, &err).await;
                        return Err(err);
                    }
                }
            }

            Ok(final_outcome)
        }
    }
}
