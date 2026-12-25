//! Turn-completion facts projection and wake-evaluation recording.
use super::*;

impl SessionInner {
    pub(super) fn turn_completion_facts_for(
        &self,
        epoch_id: u64,
        turn_id: u64,
        rounds: usize,
        fallback_text: &str,
    ) -> crate::runtime::lifecycle::TurnCompletionFacts {
        use crate::runtime::execution::ExecutionStatus;
        use crate::runtime::lifecycle::{MAX_TURN_TOOL_EXECUTIONS, TurnToolExecutionFact};
        use microcrab_generate_transport::ContentItem;
        use std::collections::BTreeMap;

        fn status_str(status: ExecutionStatus) -> &'static str {
            match status {
                ExecutionStatus::Running => "running",
                ExecutionStatus::Waiting => "waiting",
                ExecutionStatus::Cancelling => "cancelling",
                ExecutionStatus::Succeeded => "succeeded",
                ExecutionStatus::Failed => "failed",
                ExecutionStatus::Cancelled => "cancelled",
                ExecutionStatus::Interrupted => "interrupted",
            }
        }

        fn parse_job_args(args: &serde_json::Value) -> (Option<String>, Option<u64>) {
            let action = args
                .get("action")
                .and_then(serde_json::Value::as_str)
                .and_then(crate::runtime::execution::job::canonical)
                .map(str::to_owned);
            let target_id = args
                .get("id")
                .and_then(serde_json::Value::as_str)
                .and_then(|raw| raw.rsplit_once('/'))
                .and_then(|(_, num)| num.parse::<u64>().ok())
                .filter(|id| *id > 0);
            (action, target_id)
        }

        let (cursor_epoch, cursor_len) = *self
            .turn_context_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tool_calls_executed = self.turn_tool_calls_executed.load(Ordering::Acquire);
        let (last_assistant_text, turn_calls, turn_result_ids) = {
            let context = self.context.lock().unwrap_or_else(|e| e.into_inner());
            let (ctx_epoch, items) = context.admitted_items();
            let start = if ctx_epoch == cursor_epoch {
                cursor_len.min(items.len())
            } else {
                crate::inner::recovery::fallback_turn_start_item_index(items)
            };
            let mut last_text = String::new();
            let mut calls = Vec::new();
            let mut result_ids = std::collections::BTreeSet::new();
            for item in &items[start..] {
                match item {
                    ContentItem::Assistant {
                        content,
                        tool_calls,
                        ..
                    } => {
                        if !content.is_empty() {
                            last_text = content.clone();
                        }
                        for call in tool_calls {
                            calls.push((
                                call.id.clone(),
                                call.name.clone(),
                                call.arguments.clone(),
                            ));
                        }
                    }
                    ContentItem::Tool { call_id, .. } => {
                        result_ids.insert(call_id.clone());
                    }
                    _ => {}
                }
            }
            if last_text.is_empty() && !fallback_text.is_empty() {
                last_text = fallback_text.to_owned();
            }
            (last_text, calls, result_ids)
        };
        let executions_snapshot = self.state.executions().snapshot();
        let mut by_call_id = BTreeMap::new();
        let mut by_exec_id = BTreeMap::new();
        let mut active_background_executions = Vec::new();
        for row in executions_snapshot {
            if row.subject.is_tool() {
                if row.status.is_pending() {
                    active_background_executions.push(row.execution_id.0);
                }
                by_call_id.insert(row.call_id.clone(), row.clone());
                by_exec_id.insert(row.execution_id.0, row);
            }
        }
        let mut collected = Vec::with_capacity(turn_calls.len());
        for (call_id, tool_name, arguments) in turn_calls {
            let row = by_call_id.get(&call_id);
            let execution_id = row.map_or(0, |r| r.execution_id.0);
            let status = row.map_or_else(
                || {
                    if turn_result_ids.contains(&call_id) {
                        "settled".to_owned()
                    } else {
                        "unknown".to_owned()
                    }
                },
                |r| status_str(r.status).to_owned(),
            );
            let is_error = row.is_some_and(|r| {
                r.failure.is_some()
                    || matches!(
                        r.status,
                        ExecutionStatus::Failed
                            | ExecutionStatus::Cancelled
                            | ExecutionStatus::Interrupted
                    )
            });
            let (job_action, job_execution_id, job_terminal_state) = if tool_name == "job" {
                let (action, target_id) = parse_job_args(&arguments);
                let terminal = target_id
                    .and_then(|id| by_exec_id.get(&id))
                    .map(|r| status_str(r.status).to_owned());
                (action, target_id, terminal)
            } else {
                (None, None, None)
            };
            collected.push(TurnToolExecutionFact {
                execution_id,
                call_id,
                tool: tool_name,
                status,
                is_error,
                job_action,
                job_execution_id,
                job_terminal_state,
            });
        }
        let tool_executions_truncated = collected.len() > MAX_TURN_TOOL_EXECUTIONS;
        let tool_executions = if tool_executions_truncated {
            collected.split_off(collected.len() - MAX_TURN_TOOL_EXECUTIONS)
        } else {
            collected
        };
        let snap = self.state();
        let tracker = self
            .admitted_inputs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let last_wake_disposition = self.last_wake_evaluation.borrow().clone();
        let same_epoch = tracker.epoch_id == epoch_id;
        crate::runtime::lifecycle::TurnCompletionFacts {
            epoch_id,
            turn_id,
            rounds: u32::try_from(rounds).unwrap_or(u32::MAX),
            tool_calls_executed,
            last_assistant_text,
            consecutive_agent_wakes: u32::try_from(snap.consecutive_agent_wakes)
                .unwrap_or(u32::MAX),
            max_consecutive_agent_wakes: u32::try_from(snap.limits.max_consecutive_agent_wakes)
                .unwrap_or(u32::MAX),
            leading_origin: if same_epoch {
                tracker.leading_origin
            } else {
                "user".to_owned()
            },
            wake_parent: if same_epoch {
                tracker.wake_parent
            } else {
                None
            },
            slash_invocations: if same_epoch {
                tracker.slash_invocations
            } else {
                Vec::new()
            },
            direct_inputs: if same_epoch {
                tracker.direct_inputs.into_iter().collect()
            } else {
                Vec::new()
            },
            direct_inputs_complete: !same_epoch || tracker.direct_inputs_complete,
            evicted_through_watermark: if same_epoch {
                tracker.evicted_through_watermark
            } else {
                None
            },
            latest_direct_input_watermark: if same_epoch {
                tracker.latest_direct_input_watermark
            } else {
                None
            },
            last_wake_disposition,
            tool_executions,
            tool_executions_truncated,
            active_background_executions,
        }
    }

    pub(super) fn record_wake_evaluation(
        &self,
        facts: &crate::runtime::lifecycle::TurnCompletionFacts,
        requested: bool,
        enqueued: bool,
        veto: Option<crate::runtime::lifecycle::WakeVetoReason>,
        reason: Option<String>,
        operation_id: Option<&str>,
    ) {
        if facts.tool_calls_executed > 0 {
            self.wake_stuck_tracker
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset();
        }
        if let (Some(veto_reason), Some(op_id)) = (veto, operation_id) {
            crate::observation::lifecycle::emit_wake_vetoed(
                self.auditor.as_ref(),
                self.state.processes().session_id(),
                self.lifecycle_subagent_id().as_deref(),
                facts.epoch_id,
                facts.turn_id,
                op_id,
                veto_reason.as_str(),
            );
        }
        self.last_wake_evaluation.send_replace(Some(
            crate::runtime::lifecycle::TurnWakeEvaluated {
                epoch_id: facts.epoch_id,
                turn_id: facts.turn_id,
                requested,
                enqueued,
                veto,
                reason,
                consecutive_agent_wakes: facts.consecutive_agent_wakes,
                tool_calls_executed: facts.tool_calls_executed,
            },
        ));
    }
}
