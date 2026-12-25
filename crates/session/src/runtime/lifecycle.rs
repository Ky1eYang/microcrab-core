//! Shared Agent lifecycle event and outcome DTOs (`microcrab:agent/lifecycle`).
pub(crate) use microcrab_agent_types::{CompactTrigger, EpochReason, LifecycleEventKind};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactSummaryEvent {
    pub(crate) trigger: CompactTrigger,
    pub(crate) summary: String,
    pub(crate) instructions: Option<String>,
    pub(crate) hint_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnterEpochEvent {
    pub(crate) epoch_id: u64,
    pub(crate) reason: EpochReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionRestoredEvent {
    pub(crate) epoch_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionCloseEvent {
    pub(crate) epoch_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TurnOrigin {
    User,
    Framework,
    Agent,
    External,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TurnStartedEvent {
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) origin: TurnOrigin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TurnCompletionEvent {
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
}

pub const MAX_DIRECT_INPUT_FACTS: usize = 8;
pub const MAX_TURN_TOOL_EXECUTIONS: usize = 32;

/// Bounded read-only summary of one admitted tool invocation settled or still pending in a Turn.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TurnToolExecutionFact {
    pub execution_id: u64,
    pub call_id: String,
    pub tool: String,
    pub status: String,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_execution_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_terminal_state: Option<String>,
}

/// Parent Turn and operation identity for an admitted `AgentWake` turn.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TurnWakeParentFact {
    pub origin_epoch_id: u64,
    pub origin_turn_id: u64,
    pub operation_id: String,
}

/// Admitted Slash command invocation summary attached to a Turn without raw trailing body text.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AdmittedSlashInvocationFact {
    pub index: u32,
    pub command: String,
    pub raw_args: String,
    pub args_byte_len: usize,
    pub truncated: bool,
}

/// Monotonic per-epoch position of an admitted direct user input in `Context.items`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InputWatermarkFact {
    pub epoch_id: u64,
    #[serde(default)]
    pub baseline_generation: u64,
    pub item_index: u64,
}

/// Bounded read-only summary of one admitted direct user instruction (excluding framework, agent, external, and compaction items).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectUserInputFact {
    pub epoch_id: u64,
    #[serde(default)]
    pub baseline_generation: u64,
    pub turn_id: Option<u64>,
    pub item_index: u64,
    pub submission_operation_id: Option<String>,
    pub kind: String,
    pub source: String,
    pub text: String,
    pub text_byte_len: usize,
    pub truncated: bool,
    pub image_count: u32,
    pub non_text_parts: u32,
}

/// Authoritative runtime turn summary exposed read-only via `state::turn_facts()`
/// during `ScriptProfile::TurnCompletion` without breaking `@0.13.x` WIT payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TurnCompletionFacts {
    pub epoch_id: u64,
    pub turn_id: u64,
    pub rounds: u32,
    pub tool_calls_executed: u32,
    pub last_assistant_text: String,
    pub consecutive_agent_wakes: u32,
    pub max_consecutive_agent_wakes: u32,
    #[serde(default)]
    pub leading_origin: String,
    #[serde(default)]
    pub wake_parent: Option<TurnWakeParentFact>,
    #[serde(default)]
    pub slash_invocations: Vec<AdmittedSlashInvocationFact>,
    #[serde(default)]
    pub direct_inputs: Vec<DirectUserInputFact>,
    #[serde(default)]
    pub direct_inputs_complete: bool,
    #[serde(default)]
    pub evicted_through_watermark: Option<InputWatermarkFact>,
    #[serde(default)]
    pub latest_direct_input_watermark: Option<InputWatermarkFact>,
    #[serde(default)]
    pub last_wake_disposition: Option<TurnWakeEvaluated>,
    #[serde(default)]
    pub tool_executions: Vec<TurnToolExecutionFact>,
    #[serde(default)]
    pub tool_executions_truncated: bool,
    #[serde(default)]
    pub active_background_executions: Vec<u64>,
}

/// Bounded epoch-scoped tracker of admitted Turn origins and direct user inputs.
#[derive(Clone, Debug)]
pub(crate) struct AdmittedTurnInputTracker {
    pub(crate) epoch_id: u64,
    pub(crate) baseline_generation: u64,
    pub(crate) current_turn_id: Option<u64>,
    pub(crate) leading_origin: String,
    pub(crate) wake_parent: Option<TurnWakeParentFact>,
    pub(crate) slash_invocations: Vec<AdmittedSlashInvocationFact>,
    pub(crate) direct_inputs: std::collections::VecDeque<DirectUserInputFact>,
    pub(crate) direct_inputs_complete: bool,
    pub(crate) evicted_through_watermark: Option<InputWatermarkFact>,
    pub(crate) latest_direct_input_watermark: Option<InputWatermarkFact>,
}

impl Default for AdmittedTurnInputTracker {
    fn default() -> Self {
        Self {
            epoch_id: 0,
            baseline_generation: 0,
            current_turn_id: None,
            leading_origin: "user".to_owned(),
            wake_parent: None,
            slash_invocations: Vec::new(),
            direct_inputs: std::collections::VecDeque::new(),
            direct_inputs_complete: true,
            evicted_through_watermark: None,
            latest_direct_input_watermark: None,
        }
    }
}

impl AdmittedTurnInputTracker {
    pub(crate) fn reset_for_epoch(&mut self, epoch_id: u64) {
        self.epoch_id = epoch_id;
        self.baseline_generation = 0;
        self.current_turn_id = None;
        self.leading_origin = "user".to_owned();
        self.wake_parent = None;
        self.slash_invocations.clear();
        self.direct_inputs.clear();
        self.direct_inputs_complete = true;
        self.evicted_through_watermark = None;
        self.latest_direct_input_watermark = None;
    }

    pub(crate) fn on_baseline_compacted(&mut self, epoch_id: u64, baseline_generation: u64) {
        if epoch_id != self.epoch_id {
            self.reset_for_epoch(epoch_id);
        }
        self.baseline_generation = baseline_generation;
        self.direct_inputs.clear();
        self.direct_inputs_complete = true;
        self.evicted_through_watermark = None;
        self.latest_direct_input_watermark = None;
    }

    pub(crate) fn push_direct_input(&mut self, fact: DirectUserInputFact) {
        if fact.epoch_id != self.epoch_id {
            self.reset_for_epoch(fact.epoch_id);
        } else if fact.baseline_generation != self.baseline_generation {
            self.on_baseline_compacted(fact.epoch_id, fact.baseline_generation);
        }
        self.latest_direct_input_watermark = Some(InputWatermarkFact {
            epoch_id: fact.epoch_id,
            baseline_generation: fact.baseline_generation,
            item_index: fact.item_index,
        });
        if self.direct_inputs.len() >= MAX_DIRECT_INPUT_FACTS {
            if let Some(evicted) = self.direct_inputs.pop_front() {
                self.evicted_through_watermark = Some(InputWatermarkFact {
                    epoch_id: evicted.epoch_id,
                    baseline_generation: evicted.baseline_generation,
                    item_index: evicted.item_index,
                });
            }
            self.direct_inputs_complete = false;
        }
        self.direct_inputs.push_back(fact);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Records Turn admission origin, wake parent, slash invocations, and optional direct user body"
    )]
    pub(crate) fn record_turn_initial(
        &mut self,
        epoch_id: u64,
        baseline_generation: u64,
        turn_id: u64,
        leading_origin: &str,
        wake_parent: Option<TurnWakeParentFact>,
        pending_slash: Option<&crate::runtime::slash::PendingSlashSettlement>,
        submission_operation_id: Option<String>,
        items: &[microcrab_generate_transport::ContentItem],
    ) {
        use crate::runtime::slash::{
            MAX_SLASH_ARG_FACT_BYTES, summarize_input_parts, truncate_utf8_bytes,
        };
        use microcrab_generate_transport::ContentItem;

        if epoch_id != self.epoch_id {
            self.reset_for_epoch(epoch_id);
        } else if baseline_generation != self.baseline_generation {
            self.on_baseline_compacted(epoch_id, baseline_generation);
        }
        self.current_turn_id = Some(turn_id);
        self.leading_origin = leading_origin.to_owned();
        self.wake_parent = wake_parent;
        self.slash_invocations = pending_slash
            .map(|ps| {
                ps.invocations
                    .iter()
                    .enumerate()
                    .map(|(index, inv)| {
                        let (raw_args, args_byte_len, truncated) =
                            truncate_utf8_bytes(&inv.raw_args, MAX_SLASH_ARG_FACT_BYTES);
                        AdmittedSlashInvocationFact {
                            index: u32::try_from(index).unwrap_or(u32::MAX),
                            command: inv.command.clone(),
                            raw_args,
                            args_byte_len,
                            truncated,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        if leading_origin == "user"
            && let Some((
                item_index,
                ContentItem::User {
                    parts,
                    source: None,
                    ..
                },
            )) = items.iter().enumerate().next_back()
        {
            self.latest_direct_input_watermark = Some(InputWatermarkFact {
                epoch_id,
                baseline_generation,
                item_index: item_index as u64,
            });
            if let Some(ps) = pending_slash {
                let gen_count = ps.generated_part_count.min(parts.len());
                let body_parts = &parts[gen_count..];
                if !body_parts.is_empty() {
                    let (text, text_byte_len, truncated, image_count, non_text_parts) =
                        summarize_input_parts(body_parts);
                    self.push_direct_input(DirectUserInputFact {
                        epoch_id,
                        baseline_generation,
                        turn_id: Some(turn_id),
                        item_index: item_index as u64,
                        submission_operation_id: ps
                            .submission_operation_id
                            .clone()
                            .or(submission_operation_id),
                        kind: "slash_body".to_owned(),
                        source: "user".to_owned(),
                        text,
                        text_byte_len,
                        truncated,
                        image_count,
                        non_text_parts,
                    });
                }
            } else {
                let (text, text_byte_len, truncated, image_count, non_text_parts) =
                    summarize_input_parts(parts);
                self.push_direct_input(DirectUserInputFact {
                    epoch_id,
                    baseline_generation,
                    turn_id: Some(turn_id),
                    item_index: item_index as u64,
                    submission_operation_id,
                    kind: "turn_initial".to_owned(),
                    source: "user".to_owned(),
                    text,
                    text_byte_len,
                    truncated,
                    image_count,
                    non_text_parts,
                });
            }
        }
    }

    pub(crate) fn record_direct_slash_recorded(
        &mut self,
        epoch_id: u64,
        baseline_generation: u64,
        turn_id: u64,
        invocations: &[crate::runtime::slash::SlashInvocation],
        items: &[microcrab_generate_transport::ContentItem],
    ) {
        use crate::runtime::slash::{MAX_SLASH_ARG_FACT_BYTES, truncate_utf8_bytes};
        use microcrab_generate_transport::ContentItem;

        if epoch_id != self.epoch_id {
            self.reset_for_epoch(epoch_id);
        } else if baseline_generation != self.baseline_generation {
            self.on_baseline_compacted(epoch_id, baseline_generation);
        }
        self.current_turn_id = Some(turn_id);
        self.leading_origin = "user".to_owned();
        self.wake_parent = None;
        self.slash_invocations = invocations
            .iter()
            .enumerate()
            .map(|(index, inv)| {
                let (raw_args, args_byte_len, truncated) =
                    truncate_utf8_bytes(&inv.raw_args, MAX_SLASH_ARG_FACT_BYTES);
                AdmittedSlashInvocationFact {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                    command: inv.command.clone(),
                    raw_args,
                    args_byte_len,
                    truncated,
                }
            })
            .collect();
        if let Some((item_index, ContentItem::User { source: None, .. })) = items
            .iter()
            .enumerate()
            .rfind(|(_, item)| matches!(item, ContentItem::User { .. }))
        {
            self.latest_direct_input_watermark = Some(InputWatermarkFact {
                epoch_id,
                baseline_generation,
                item_index: item_index as u64,
            });
        }
    }

    pub(crate) fn record_mid_turn_steers(
        &mut self,
        epoch_id: u64,
        baseline_generation: u64,
        turn_id: Option<u64>,
        items: &[microcrab_generate_transport::ContentItem],
        entries: &[(usize, Option<String>)],
    ) {
        use crate::runtime::slash::summarize_input_parts;
        use microcrab_generate_transport::ContentItem;

        if epoch_id != self.epoch_id {
            self.reset_for_epoch(epoch_id);
        } else if baseline_generation != self.baseline_generation {
            self.on_baseline_compacted(epoch_id, baseline_generation);
        }
        for (item_index, submission_operation_id) in entries {
            if let Some(ContentItem::User {
                parts,
                source: None,
                ..
            }) = items.get(*item_index)
            {
                let (text, text_byte_len, truncated, image_count, non_text_parts) =
                    summarize_input_parts(parts);
                self.push_direct_input(DirectUserInputFact {
                    epoch_id,
                    baseline_generation,
                    turn_id,
                    item_index: *item_index as u64,
                    submission_operation_id: submission_operation_id.clone(),
                    kind: "mid_turn".to_owned(),
                    source: "user".to_owned(),
                    text,
                    text_byte_len,
                    truncated,
                    image_count,
                    non_text_parts,
                });
            }
        }
    }

    pub(crate) fn rebuild_from_context(
        &mut self,
        context: &crate::context::Context,
        current_turn_id: Option<u64>,
        continuation: Option<&crate::runtime::journal::RoundContinuation>,
        slash_item_prefixes: &[crate::state::SlashItemPrefix],
    ) {
        use crate::runtime::slash::{
            MAX_SLASH_ARG_FACT_BYTES, summarize_input_parts, truncate_utf8_bytes,
        };
        use microcrab_generate_transport::ContentItem;

        let baseline_generation = context.baseline_generation();
        let (epoch, items) = context.admitted_items();
        self.reset_for_epoch(epoch);
        self.baseline_generation = baseline_generation;
        self.current_turn_id = current_turn_id;
        self.leading_origin = "user".to_owned();

        let pending_slash = continuation.and_then(|c| c.pending_slash.as_ref());
        if let Some(ps) = pending_slash {
            self.slash_invocations = ps
                .invocations
                .iter()
                .enumerate()
                .map(|(index, inv)| {
                    let (raw_args, args_byte_len, truncated) =
                        truncate_utf8_bytes(&inv.raw_args, MAX_SLASH_ARG_FACT_BYTES);
                    AdmittedSlashInvocationFact {
                        index: u32::try_from(index).unwrap_or(u32::MAX),
                        command: inv.command.clone(),
                        raw_args,
                        args_byte_len,
                        truncated,
                    }
                })
                .collect();
        }

        let compaction_idx = if context.compaction().is_some() {
            items
                .iter()
                .position(|item| matches!(item, ContentItem::User { envelope: None, .. }))
        } else {
            None
        };
        let slash_turn_user_idx = continuation
            .filter(|c| c.pending_slash.is_some())
            .map(|c| {
                c.turn_start_item_index
                    .map(|idx| idx.min(items.len()))
                    .unwrap_or_else(|| {
                        items
                            .iter()
                            .rposition(|item| matches!(item, ContentItem::User { .. }))
                            .map_or(items.len(), |idx| idx.saturating_add(1).min(items.len()))
                    })
            })
            .and_then(|start| start.checked_sub(1));

        for (idx, item) in items.iter().enumerate() {
            if Some(idx) == compaction_idx {
                continue;
            }
            let ContentItem::User {
                parts,
                source: None,
                ..
            } = item
            else {
                continue;
            };
            self.latest_direct_input_watermark = Some(InputWatermarkFact {
                epoch_id: epoch,
                baseline_generation,
                item_index: idx as u64,
            });
            let slash_slice = if Some(idx) == slash_turn_user_idx
                && let Some(ps) = pending_slash
            {
                Some((
                    ps.generated_part_count,
                    current_turn_id,
                    ps.submission_operation_id.clone(),
                ))
            } else {
                slash_item_prefixes
                    .iter()
                    .find(|prefix| {
                        prefix.epoch_id == epoch
                            && prefix.baseline_generation == baseline_generation
                            && prefix.item_index == idx as u64
                    })
                    .map(|prefix| (prefix.generated_part_count, prefix.turn_id, None))
            };
            if let Some((generated_part_count, slash_turn_id, submission_operation_id)) =
                slash_slice
            {
                let gen_count = generated_part_count.min(parts.len());
                let body_parts = &parts[gen_count..];
                if !body_parts.is_empty() {
                    let (text, text_byte_len, truncated, image_count, non_text_parts) =
                        summarize_input_parts(body_parts);
                    self.push_direct_input(DirectUserInputFact {
                        epoch_id: epoch,
                        baseline_generation,
                        turn_id: slash_turn_id,
                        item_index: idx as u64,
                        submission_operation_id,
                        kind: "slash_body".to_owned(),
                        source: "user".to_owned(),
                        text,
                        text_byte_len,
                        truncated,
                        image_count,
                        non_text_parts,
                    });
                }
                continue;
            }
            let (text, text_byte_len, truncated, image_count, non_text_parts) =
                summarize_input_parts(parts);
            self.push_direct_input(DirectUserInputFact {
                epoch_id: epoch,
                baseline_generation,
                turn_id: None,
                item_index: idx as u64,
                submission_operation_id: None,
                kind: "recovered_user".to_owned(),
                source: "user".to_owned(),
                text,
                text_byte_len,
                truncated,
                image_count,
                non_text_parts,
            });
        }
    }
}

/// Ordered post-settlement veto reason blocking an agent self-wake request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeVetoReason {
    Cancelled,
    InboxPreempted,
    MaxWakeupsReached,
    BudgetExceeded,
    StuckDetected,
}

impl WakeVetoReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::InboxPreempted => "inbox_preempted",
            Self::MaxWakeupsReached => "max_wakeups_reached",
            Self::BudgetExceeded => "budget_exceeded",
            Self::StuckDetected => "stuck_detected",
        }
    }
}

/// Observable outcome of post-settlement wake evaluation and veto ordering for one turn.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TurnWakeEvaluated {
    pub epoch_id: u64,
    pub turn_id: u64,
    pub requested: bool,
    pub enqueued: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veto: Option<WakeVetoReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub consecutive_agent_wakes: u32,
    pub tool_calls_executed: u32,
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(crate) struct WakeStuckTracker {
    pub(crate) last_fingerprint: Option<(String, [u8; 32], u64)>,
    pub(crate) zero_tool_turns: u32,
}

impl WakeStuckTracker {
    pub(crate) fn reset(&mut self) {
        self.last_fingerprint = None;
        self.zero_tool_turns = 0;
    }

    pub(crate) fn observe_turn(
        &mut self,
        tool_calls_executed: u32,
        reason_key: &str,
        assistant_text: &str,
        variables_revision: u64,
    ) -> bool {
        use sha2::{Digest, Sha256};
        if tool_calls_executed > 0 {
            self.reset();
            return false;
        }
        let digest: [u8; 32] = Sha256::digest(assistant_text.trim().as_bytes()).into();
        let current = (reason_key.to_owned(), digest, variables_revision);
        if self.last_fingerprint.as_ref() == Some(&current) {
            self.zero_tool_turns = self.zero_tool_turns.saturating_add(1);
        } else {
            self.last_fingerprint = Some(current);
            self.zero_tool_turns = 1;
        }
        self.zero_tool_turns >= 2
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StagedWakeIntent {
    pub(crate) session_id: String,
    pub(crate) binding_identity: String,
    pub(crate) agent_id: String,
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) prompt: String,
    pub(crate) reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TurnSettlement {
    Completed,
    Cancelled,
    Failed,
    BudgetEnded,
}

impl TurnSettlement {
    pub(crate) fn settled(
        result: Result<super::TurnStopReason, &crate::Error>,
        has_continuation: bool,
    ) -> Option<Self> {
        use super::TurnStopReason;
        if has_continuation {
            return None;
        }
        Some(match result {
            Ok(TurnStopReason::ModelCompleted | TurnStopReason::DirectSlash) => Self::Completed,
            Ok(TurnStopReason::RoundLimit) => Self::BudgetEnded,
            Err(crate::Error::Cancelled) => Self::Cancelled,
            Ok(
                TurnStopReason::RepeatedInvalidToolArguments | TurnStopReason::DirectSlashRejected,
            )
            | Err(_) => Self::Failed,
        })
    }
}

#[cfg(test)]
#[test]
fn turn_settlement_distinguishes_stops_from_retryable_requests() {
    use super::TurnStopReason;
    use crate::Error;
    for (result, expected) in [
        (
            Ok(TurnStopReason::ModelCompleted),
            TurnSettlement::Completed,
        ),
        (Ok(TurnStopReason::DirectSlash), TurnSettlement::Completed),
        (Ok(TurnStopReason::RoundLimit), TurnSettlement::BudgetEnded),
        (
            Ok(TurnStopReason::RepeatedInvalidToolArguments),
            TurnSettlement::Failed,
        ),
        (
            Ok(TurnStopReason::DirectSlashRejected),
            TurnSettlement::Failed,
        ),
        (Err(&Error::Cancelled), TurnSettlement::Cancelled),
        (Err(&Error::Transport), TurnSettlement::Failed),
    ] {
        assert_eq!(TurnSettlement::settled(result, true), None);
        assert_eq!(TurnSettlement::settled(result, false), Some(expected));
    }
}

#[cfg(test)]
#[test]
fn rebuild_from_context_preserves_slash_prefixes_across_cancelled_and_fallback_recovery() {
    use crate::runtime::journal::RoundContinuation;
    use crate::runtime::slash::{PendingSlashSettlement, SlashInvocation};
    use crate::state::SlashItemPrefix;
    use microcrab_protocol::InputPart;

    let mut ctx = crate::context::Context::new("SYS".into(), vec![], 65536).unwrap();
    let empty_state = serde_json::json!({});
    ctx.admit_user(
        crate::SessionInput {
            parts: vec![InputPart::Text {
                text: "Start persistent Coding goal [g_1].".into(),
            }],
            variables: Default::default(),
        },
        &empty_state,
    )
    .unwrap();
    let idx1 = ctx.items().len() as u64 - 1;

    ctx.admit_user(
        crate::SessionInput {
            parts: vec![
                InputPart::Text {
                    text: "Start persistent Coding goal [g_2].".into(),
                },
                InputPart::Text {
                    text: "Add explicit test requirement".into(),
                },
            ],
            variables: Default::default(),
        },
        &empty_state,
    )
    .unwrap();
    let idx2 = ctx.items().len() as u64 - 1;

    let prefixes = vec![
        SlashItemPrefix {
            epoch_id: ctx.epoch(),
            baseline_generation: ctx.baseline_generation(),
            item_index: idx1,
            generated_part_count: 1,
            review_commands: String::new(),
            turn_id: Some(1),
        },
        SlashItemPrefix {
            epoch_id: ctx.epoch(),
            baseline_generation: ctx.baseline_generation(),
            item_index: idx2,
            generated_part_count: 1,
            review_commands: "/cmd inspect".into(),
            turn_id: Some(2),
        },
    ];

    let mut tracker = AdmittedTurnInputTracker::default();
    tracker.rebuild_from_context(&ctx, None, None, &prefixes);
    assert_eq!(tracker.direct_inputs.len(), 1);
    assert_eq!(tracker.direct_inputs[0].kind, "slash_body");
    assert_eq!(
        tracker.direct_inputs[0].text,
        "Add explicit test requirement"
    );
    assert_eq!(tracker.direct_inputs[0].turn_id, Some(2));

    let continuation = RoundContinuation {
        next_round: 1,
        unattended_rounds: 0,
        usage: Default::default(),
        request_prepared: false,
        state_observation_pending: false,
        pending_slash: Some(PendingSlashSettlement {
            invocations: vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "x".into(),
            }],
            control_outputs: Vec::new(),
            generated_part_count: 1,
            submission_operation_id: Some("op-2".into()),
        }),
        turn_tool_calls_executed: 0,
        turn_start_item_index: None,
    };
    let mut fallback_tracker = AdmittedTurnInputTracker::default();
    fallback_tracker.rebuild_from_context(&ctx, Some(2), Some(&continuation), &prefixes[..1]);
    assert_eq!(fallback_tracker.direct_inputs.len(), 1);
    assert_eq!(fallback_tracker.direct_inputs[0].kind, "slash_body");
    assert_eq!(
        fallback_tracker.direct_inputs[0].text,
        "Add explicit test requirement"
    );
    assert_eq!(
        fallback_tracker.direct_inputs[0]
            .submission_operation_id
            .as_deref(),
        Some("op-2")
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TurnEndedEvent {
    pub(crate) epoch_id: u64,
    pub(crate) turn_id: u64,
    pub(crate) outcome: TurnSettlement,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModeChangedEvent {
    pub(crate) from_mode: Option<String>,
    pub(crate) to_mode: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleEvent {
    AfterCompactSummary(CompactSummaryEvent),
    BeforeEnterEpoch(EnterEpochEvent),
    OnSessionRestored(SessionRestoredEvent),
    BeforeSessionClose(SessionCloseEvent),
    OnTurnEnded(TurnEndedEvent),
    OnModeChanged(ModeChangedEvent),
    BeforeTurnComplete(TurnCompletionEvent),
    OnTurnStarted(TurnStartedEvent),
}

impl LifecycleEvent {
    pub(crate) fn kind(&self) -> LifecycleEventKind {
        match self {
            Self::AfterCompactSummary(_) => LifecycleEventKind::AfterCompactSummary,
            Self::BeforeEnterEpoch(_) => LifecycleEventKind::BeforeEnterEpoch,
            Self::OnSessionRestored(_) => LifecycleEventKind::OnSessionRestored,
            Self::BeforeSessionClose(_) => LifecycleEventKind::BeforeSessionClose,
            Self::OnTurnEnded(_) => LifecycleEventKind::OnTurnEnded,
            Self::OnModeChanged(_) => LifecycleEventKind::OnModeChanged,
            Self::BeforeTurnComplete(_) => LifecycleEventKind::BeforeTurnComplete,
            Self::OnTurnStarted(_) => LifecycleEventKind::OnTurnStarted,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactDecision {
    pub(crate) summary: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleOutcome {
    Ack,
    Compact(CompactDecision),
}
