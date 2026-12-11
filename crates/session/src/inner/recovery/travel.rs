//! Joint conversation + guest-verified file mutation travel and compensation.
use super::*;
use crate::runtime::journal::{
    AgentMutationRecord, MutationDirection, TravelFailureRecord,
};
#[cfg(feature = "wasm")]
use crate::runtime::journal::{
    EvidenceRef, HostEffectReceipt, HostEffectStatus, PendingMutationStatus, PendingTravelCommit,
    valid_sha256,
};
#[cfg(feature = "wasm")]
use crate::runtime::wasm::{
    AgentLifecycle, MutationOwner, MutationScope,
    mutation_travel::{TravelEvidenceRef, TravelInvocation, TravelRequest},
};
#[cfg(feature = "wasm")]
use microcrab_host_api::{CachePointRequest, Host, MAX_CACHE_POINT_BYTES, OpContext, tool_api::CachePointApi};
#[cfg(feature = "wasm")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "wasm")]
use std::path::PathBuf;

/// Validated joint navigation request spanning conversation state and file mutations.
#[derive(Clone, Debug)]
pub struct TravelPlan {
    pub operation_id: String,
    pub recover: Recover,
    pub direction: MutationDirection,
    pub expected_head: String,
    pub target_head: String,
    pub mutations: Vec<AgentMutationRecord>,
    pub crosses_barrier: bool,
}

/// Outcome returned by `Session::recover_with_travel`.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TravelOutcome {
    Committed,
    RejectedPreEffect { reason: String },
    RejectedCompensated { reason: String },
    FailedUnverified(TravelFailureRecord),
}

impl TravelPlan {
    fn validate(&self) -> Result<(), Error> {
        if self.operation_id.is_empty()
            || self.operation_id.len() > 256
            || self.expected_head.is_empty()
            || self.expected_head.len() > 256
            || self.target_head.is_empty()
            || self.target_head.len() > 256
        {
            return Err(Error::config("invalid travel plan header fields"));
        }
        for mutation in &self.mutations {
            mutation.validate()?;
        }
        Ok(())
    }
}

fn rejected(reason: impl Into<String>) -> TravelOutcome {
    TravelOutcome::RejectedPreEffect {
        reason: reason.into(),
    }
}

impl SessionInner {
    pub(crate) async fn recover_with_travel(
        self: &Arc<Self>,
        plan: TravelPlan,
        tools: Option<Vec<Arc<dyn crate::runtime::tool::Tool>>>,
    ) -> Result<TravelOutcome, Error> {
        plan.validate()?;
        let inputs = self
            .validate_recover_inputs(&plan.recover, tools.clone())
            .await?;
        let model_changed = inputs.model_changed;
        let operation = self.reserve_replacement().await?;
        let inner = self.clone();
        tokio::spawn(async move {
            let _operation = operation;
            inner.ensure_open()?;
            inner.state.executions().quiesce_for_restore().await?;
            inner
                .processes
                .quiesce_session_for_restore(inner.state.processes().session_id())
                .await?;
            let token = CancellationToken::new();
            inner.register_replacement_token(&token)?;
            let _active = TurnGuard {
                inner: inner.clone(),
                clear: false,
            };
            let _cancel = CancelOnDrop(token.clone());
            inner.ensure_open()?;
            let communication = inner.communication.transaction.lock().await;
            let fence = inner.endpoint.fence().await?;
            inner.state.executions().release_for_restore().await?;

            #[cfg(not(feature = "wasm"))]
            {
                if !plan.mutations.is_empty() || plan.crosses_barrier {
                    return Ok(rejected(
                        "WASM runtime is unavailable for verified file mutation travel",
                    ));
                }
                inner
                    .apply_recovery_locked(plan.recover, inputs, tools)
                    .await?;
                drop(fence);
                drop(communication);
                inner.finish_recovery_unlocked(model_changed, &token).await?;
                return Ok(TravelOutcome::Committed);
            }

            #[cfg(feature = "wasm")]
            {
                let outcome = inner
                    .execute_travel_locked(&plan, tools.as_deref(), &token)
                    .await?;
                match outcome {
                    TravelStepPlanResult::SkipCommit(outcome) => Ok(*outcome),
                    TravelStepPlanResult::ReadyToCommit { pending_clear } => {
                        inner
                            .apply_recovery_locked(plan.recover, inputs, tools)
                            .await?;
                        if pending_clear
                            && let Some(owner) = inner.state.mutation_owner()
                            && owner.supports_mutations()
                        {
                            let mut guard = owner.lock_ledger().await?;
                            guard.ledger_mut().last_travel = None;
                            guard.commit().await?;
                        }
                        drop(fence);
                        drop(communication);
                        inner.finish_recovery_unlocked(model_changed, &token).await?;
                        Ok(TravelOutcome::Committed)
                    }
                }
            }
        })
        .await
        .map_err(|_| Error::tool("travel recovery worker failed; inspect workspace state"))?
    }
}

#[cfg(feature = "wasm")]
enum TravelStepPlanResult {
    SkipCommit(Box<TravelOutcome>),
    ReadyToCommit { pending_clear: bool },
}

#[cfg(feature = "wasm")]
impl TravelStepPlanResult {
    fn skip(outcome: TravelOutcome) -> Self {
        Self::SkipCommit(Box::new(outcome))
    }
}

#[cfg(feature = "wasm")]
struct TravelStepEnv<'a> {
    owner: &'a Arc<MutationOwner>,
    host: &'a Arc<dyn Host>,
    host_authority: &'a str,
    direction: MutationDirection,
    cancel: &'a CancellationToken,
}

#[cfg(feature = "wasm")]
enum StepResult {
    Verified {
        checkpoint: crate::runtime::wasm::mutation_scope::SubmittedCheckpoint,
    },
    Failed {
        code: String,
        message: String,
        receipts: Vec<HostEffectReceipt>,
        uncertain_or_partial: bool,
        had_committed: bool,
    },
}

#[cfg(feature = "wasm")]
fn bounded_str(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(feature = "wasm")]
fn opposite_direction(dir: MutationDirection) -> MutationDirection {
    match dir {
        MutationDirection::Undo => MutationDirection::Redo,
        MutationDirection::Redo => MutationDirection::Undo,
    }
}

#[cfg(feature = "wasm")]
fn collect_receipt_effects(
    receipts: &[HostEffectReceipt],
    known: &mut Vec<HostEffectReceipt>,
    uncertain: &mut Vec<HostEffectReceipt>,
) {
    for receipt in receipts {
        match receipt.status {
            HostEffectStatus::Committed => known.push(receipt.clone()),
            HostEffectStatus::PartialMove | HostEffectStatus::Uncertain => {
                uncertain.push(receipt.clone());
            }
            HostEffectStatus::Failed => {}
        }
    }
}

#[cfg(feature = "wasm")]
async fn host_matches_state(
    host: &Arc<dyn Host>,
    session_id: &str,
    trace_id: &str,
    paths: &[String],
    expected: &BTreeMap<String, Option<String>>,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    let op = OpContext {
        trace_id: trace_id.to_owned(),
        principal: session_id.to_owned(),
        cancel: cancel.clone(),
        deadline: None,
    };
    for path in paths {
        let point = CachePointApi::cache_point(
            host.as_ref(),
            &op,
            CachePointRequest {
                path: PathBuf::from(path),
                max_bytes: MAX_CACHE_POINT_BYTES,
            },
        )
        .await
        .map_err(Error::from_host_error)?;
        let expected_version = expected.get(path).and_then(|v| v.as_deref());
        if point.version.as_deref() != expected_version {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(feature = "wasm")]
impl SessionInner {
    fn collect_lifecycles(
        &self,
        tools: Option<&[Arc<dyn crate::runtime::tool::Tool>]>,
    ) -> Vec<AgentLifecycle> {
        let mut out = self.runtime.wasm_lifecycles();
        if let Some(extra) = tools {
            for tool in extra {
                if let Some(lc) = tool.wasm_lifecycle()
                    && !out.iter().any(|existing| existing.component() == lc.component())
                {
                    out.push(lc);
                }
            }
        }
        out
    }

    async fn run_travel_step(
        &self,
        env: &TravelStepEnv<'_>,
        lifecycle: &AgentLifecycle,
        record: &AgentMutationRecord,
        base_state: BTreeMap<String, Option<String>>,
        base_state_ref: Option<EvidenceRef>,
    ) -> Result<StepResult, Error> {
        let allowed_paths: BTreeSet<String> = record.affected_paths.iter().cloned().collect();
        let allowed_evidence: BTreeSet<String> =
            record.evidence.iter().map(|e| e.sha256.clone()).collect();
        let scope = MutationScope::for_travel(
            env.owner.clone(),
            env.host.clone(),
            record.invocation.clone(),
            record.component.clone(),
            env.host_authority.to_owned(),
            env.direction,
            allowed_paths,
            allowed_evidence,
            base_state,
            base_state_ref,
        );
        let request = TravelRequest {
            direction: env.direction.into(),
            invocation: TravelInvocation {
                epoch_id: record.invocation.epoch_id,
                turn_id: record.invocation.turn_id,
                round_id: record.invocation.round_id,
                call_id: record.invocation.call_id.clone(),
                tool_name: record.invocation.tool_name.clone(),
            },
            arguments_json: record.arguments_json.clone(),
            result_json: record.result_json.clone(),
            before_sha256: record.before_sha256.clone(),
            after_sha256: record.after_sha256.clone(),
            evidence: record
                .evidence
                .iter()
                .map(|e| TravelEvidenceRef {
                    sha256: e.sha256.clone(),
                    length: e.length,
                })
                .collect(),
        };
        let (expected_before, expected_after, expected_batch_before, expected_batch_after) =
            match env.direction {
                MutationDirection::Undo => (
                    &record.after_sha256,
                    &record.before_sha256,
                    &record.batch_after_root,
                    &record.batch_before_root,
                ),
                MutationDirection::Redo => (
                    &record.before_sha256,
                    &record.after_sha256,
                    &record.batch_before_root,
                    &record.batch_after_root,
                ),
            };
        let step = lifecycle
            .travel_mutation(&self.state, scope.clone(), request, env.cancel.child_token())
            .await;
        match step {
            Err(err) => {
                let (_, _, receipts, _) = scope.take_travel_outcome();
                let uncertain_or_partial = receipts.iter().any(|r| {
                    matches!(
                        r.status,
                        HostEffectStatus::Uncertain | HostEffectStatus::PartialMove
                    )
                });
                let had_committed = receipts
                    .iter()
                    .any(|r| matches!(r.status, HostEffectStatus::Committed));
                Ok(StepResult::Failed {
                    code: "travel_runtime_error".into(),
                    message: err.to_string(),
                    receipts,
                    uncertain_or_partial,
                    had_committed,
                })
            }
            Ok(outcome) => {
                let receipts = outcome.host_receipts;
                let has_bad_receipt = receipts.iter().any(|r| {
                    matches!(
                        r.status,
                        HostEffectStatus::Uncertain
                            | HostEffectStatus::PartialMove
                            | HostEffectStatus::Failed
                    )
                });
                let uncertain_or_partial = receipts.iter().any(|r| {
                    matches!(
                        r.status,
                        HostEffectStatus::Uncertain | HostEffectStatus::PartialMove
                    )
                });
                let had_committed = receipts
                    .iter()
                    .any(|r| matches!(r.status, HostEffectStatus::Committed));
                if let Err(failure) = outcome.wit_result {
                    return Ok(StepResult::Failed {
                        code: bounded_str(&failure.code, 128),
                        message: bounded_str(&failure.message, 4096),
                        receipts,
                        uncertain_or_partial: uncertain_or_partial || had_committed,
                        had_committed,
                    });
                }
                if has_bad_receipt {
                    return Ok(StepResult::Failed {
                        code: "host_effect_unverified".into(),
                        message: "Host reported an incomplete or uncertain file effect during travel"
                            .into(),
                        receipts,
                        uncertain_or_partial: true,
                        had_committed,
                    });
                }
                let (Some(_intent), Some(cp)) = (outcome.intent, outcome.checkpoint) else {
                    return Ok(StepResult::Failed {
                        code: "missing_travel_checkpoint".into(),
                        message:
                            "Agent travel returned success without registering intent and checkpoint"
                                .into(),
                        receipts,
                        uncertain_or_partial: had_committed,
                        had_committed,
                    });
                };
                if cp.before_sha256 != *expected_before
                    || cp.after_sha256 != *expected_after
                    || cp.batch_before_root != *expected_batch_before
                    || cp.batch_after_root != *expected_batch_after
                {
                    return Ok(StepResult::Failed {
                        code: "travel_hash_mismatch".into(),
                        message: "Agent travel checkpoint hash did not match recorded state transition"
                            .into(),
                        receipts,
                        uncertain_or_partial: had_committed,
                        had_committed,
                    });
                }
                Ok(StepResult::Verified { checkpoint: cp })
            }
        }
    }

    async fn execute_travel_locked(
        &self,
        plan: &TravelPlan,
        tools: Option<&[Arc<dyn crate::runtime::tool::Tool>]>,
        cancel: &CancellationToken,
    ) -> Result<TravelStepPlanResult, Error> {
        let Some(owner) = self.state.mutation_owner() else {
            return if plan.mutations.is_empty() && !plan.crosses_barrier {
                Ok(TravelStepPlanResult::ReadyToCommit {
                    pending_clear: false,
                })
            } else {
                Ok(TravelStepPlanResult::skip(rejected(
                    "Session mutation owner is unavailable for file travel",
                )))
            };
        };
        if !owner.supports_mutations() {
            return if plan.mutations.is_empty() && !plan.crosses_barrier {
                Ok(TravelStepPlanResult::ReadyToCommit {
                    pending_clear: false,
                })
            } else {
                Ok(TravelStepPlanResult::skip(rejected(
                    "Session Journal does not support file mutation travel",
                )))
            };
        }

        let mut already_staged_target_state = false;
        let (seed, mut current_state_ref) = {
            let mut guard = owner.lock_ledger().await?;
            // 1. Reconcile any leftover pending commit ambiguity read-only.
            if let Some(pending) = guard.ledger().last_travel.clone() {
                if plan.expected_head == pending.target_head {
                    guard.ledger_mut().last_travel = None;
                    guard.commit().await?;
                } else if pending.expected_head == plan.expected_head
                    && pending.target_head == plan.target_head
                    && let Some(host) = &self.host
                {
                    let target_map = owner
                        .read_controlled_state(pending.controlled_state_after.as_ref())
                        .await?;
                    let all_paths: Vec<String> = target_map.keys().cloned().collect();
                    let matches_target = host_matches_state(
                        host,
                        owner.session(),
                        &pending.operation_id,
                        &all_paths,
                        &target_map,
                        cancel,
                    )
                    .await
                    .unwrap_or(false);
                    if matches_target
                        && guard.ledger().controlled_state_ref == pending.controlled_state_after
                    {
                        already_staged_target_state = true;
                    } else {
                        return Ok(TravelStepPlanResult::skip(rejected(
                            "a prior history travel commit ended ambiguously; workspace files do not match expected endpoint",
                        )));
                    }
                } else {
                    return Ok(TravelStepPlanResult::skip(rejected(
                        "a prior history travel commit has unresolved state",
                    )));
                }
            }
            if let Some(failure) = &guard.ledger().travel_failure {
                return Ok(TravelStepPlanResult::skip(rejected(format!(
                    "history travel is locked after an unverified failure ({}: {})",
                    failure.failure_code, failure.failure_message
                ))));
            }
            if plan.crosses_barrier {
                return Ok(TravelStepPlanResult::skip(rejected(
                    "history travel cannot cross an unverified file mutation barrier",
                )));
            }
            if let Some(pending) = guard.ledger().in_flight.clone() {
                let clearable = matches!(pending.status, PendingMutationStatus::Intent)
                    && pending.receipts.is_empty()
                    && if let Some(host) = &self.host {
                        let base_map = owner
                            .read_controlled_state(guard.ledger().controlled_state_ref.as_ref())
                            .await?;
                        host_matches_state(
                            host,
                            owner.session(),
                            &pending.invocation.call_id,
                            &pending.affected_paths,
                            &base_map,
                            cancel,
                        )
                        .await
                        .unwrap_or(false)
                    } else {
                        false
                    };
                if clearable {
                    guard.ledger_mut().in_flight = None;
                    guard.commit().await?;
                } else {
                    return Ok(TravelStepPlanResult::skip(rejected(
                        "an interrupted file mutation has unresolved effects on disk",
                    )));
                }
            }
            (
                guard.ledger().seed.clone(),
                guard.ledger().controlled_state_ref.clone(),
            )
        };

        if already_staged_target_state {
            return Ok(TravelStepPlanResult::ReadyToCommit {
                pending_clear: true,
            });
        }
        if plan.mutations.is_empty() {
            return Ok(TravelStepPlanResult::ReadyToCommit {
                pending_clear: false,
            });
        }

        // 2. Zero-write pre-effect checks.
        let Some(seed) = seed else {
            return Ok(TravelStepPlanResult::skip(rejected(
                "mutation seed is missing from durable Session ledger",
            )));
        };
        if let Some(state_seed) = self.state().agent_seed
            && state_seed != seed
        {
            return Ok(TravelStepPlanResult::skip(rejected(
                "Session state mutation seed does not match durable ledger seed",
            )));
        }
        let Some(host) = self.host.clone() else {
            return Ok(TravelStepPlanResult::skip(rejected(
                "Host workspace is detached",
            )));
        };
        let Some(host_authority) = host.file_version_authority() else {
            return Ok(TravelStepPlanResult::skip(rejected(
                "current Host workspace does not authenticate file versions",
            )));
        };
        let lifecycles = self.collect_lifecycles(tools);
        let mut step_lifecycles = Vec::with_capacity(plan.mutations.len());
        for (idx, record) in plan.mutations.iter().enumerate() {
            if record.host_authority != host_authority {
                return Ok(TravelStepPlanResult::skip(rejected(
                    "file mutations belong to a different Host workspace authority",
                )));
            }
            let Some(lifecycle) = lifecycles
                .iter()
                .find(|lc| lc.component() == record.component && lc.supports_mutation_travel())
                .cloned()
            else {
                return Ok(TravelStepPlanResult::skip(rejected(
                    "pinned Agent component does not support mutation travel",
                )));
            };
            if let Err(err) = owner
                .journal()
                .verify_evidence(owner.session(), &record.evidence)
                .await
            {
                return Ok(TravelStepPlanResult::skip(rejected(format!(
                    "mutation evidence verification failed: {err}"
                ))));
            }
            if idx > 0 && plan.mutations[idx - 1].after_sha256 != record.before_sha256 {
                return Ok(TravelStepPlanResult::skip(rejected(
                    "recorded mutation chain hash continuity check failed",
                )));
            }
            step_lifecycles.push(lifecycle);
        }

        // Build directional sequence.
        let ordered: Vec<(AgentMutationRecord, AgentLifecycle)> = match plan.direction {
            MutationDirection::Undo => plan
                .mutations
                .iter()
                .cloned()
                .zip(step_lifecycles)
                .rev()
                .collect(),
            MutationDirection::Redo => plan
                .mutations
                .iter()
                .cloned()
                .zip(step_lifecycles)
                .collect(),
        };

        let initial_state_ref = current_state_ref.clone();
        let initial_state_digest = match plan.direction {
            MutationDirection::Undo => ordered[0].0.after_sha256.clone(),
            MutationDirection::Redo => ordered[0].0.before_sha256.clone(),
        };
        let mut current_state = owner
            .read_controlled_state(current_state_ref.as_ref())
            .await?;
        let mut committed: Vec<(AgentMutationRecord, AgentLifecycle)> = Vec::new();
        let forward_env = TravelStepEnv {
            owner: &owner,
            host: &host,
            host_authority: &host_authority,
            direction: plan.direction,
            cancel,
        };

        for (step_index, (record, lifecycle)) in ordered.iter().enumerate() {
            match self
                .run_travel_step(
                    &forward_env,
                    lifecycle,
                    record,
                    current_state.clone(),
                    current_state_ref.clone(),
                )
                .await?
            {
                StepResult::Verified { checkpoint } => {
                    current_state_ref = Some(checkpoint.controlled_state_after.clone());
                    current_state = owner
                        .read_controlled_state(current_state_ref.as_ref())
                        .await?;
                    {
                        let mut guard = owner.lock_ledger().await?;
                        let ledger = guard.ledger_mut();
                        ledger.controlled_state_ref = current_state_ref.clone();
                        ledger.in_flight = None;
                        guard.commit().await?;
                    }
                    committed.push((record.clone(), lifecycle.clone()));
                }
                StepResult::Failed {
                    code,
                    message,
                    receipts,
                    uncertain_or_partial,
                    had_committed,
                } => {
                    if committed.is_empty() && !uncertain_or_partial && !had_committed {
                        let mut guard = owner.lock_ledger().await?;
                        if guard
                            .ledger()
                            .in_flight
                            .as_ref()
                            .is_some_and(|p| !matches!(p.status, PendingMutationStatus::Ambiguous { .. }))
                        {
                            guard.ledger_mut().in_flight = None;
                            guard.commit().await?;
                        }
                        return Ok(TravelStepPlanResult::SkipCommit(Box::new(rejected(message))));
                    }

                    // Compensation phase.
                    let mut known_effects = Vec::new();
                    let mut uncertain_effects = Vec::new();
                    collect_receipt_effects(&receipts, &mut known_effects, &mut uncertain_effects);

                    let comp_dir = opposite_direction(plan.direction);
                    let mut compensation_ok = !uncertain_or_partial;
                    if compensation_ok && had_committed {
                        // Failing step already wrote cleanly before failing terminal check: compensate it first.
                        committed.push((record.clone(), lifecycle.clone()));
                    }
                    if compensation_ok {
                        let comp_env = TravelStepEnv {
                            owner: &owner,
                            host: &host,
                            host_authority: &host_authority,
                            direction: comp_dir,
                            cancel,
                        };
                        let mut final_restored_digest = None;
                        for (comp_record, comp_lifecycle) in committed.iter().rev() {
                            match self
                                .run_travel_step(
                                    &comp_env,
                                    comp_lifecycle,
                                    comp_record,
                                    current_state.clone(),
                                    current_state_ref.clone(),
                                )
                                .await?
                            {
                                StepResult::Verified { checkpoint } => {
                                    current_state_ref =
                                        Some(checkpoint.controlled_state_after.clone());
                                    current_state = owner
                                        .read_controlled_state(current_state_ref.as_ref())
                                        .await?;
                                    final_restored_digest = Some(checkpoint.after_sha256);
                                }
                                StepResult::Failed {
                                    receipts: comp_receipts,
                                    ..
                                } => {
                                    collect_receipt_effects(
                                        &comp_receipts,
                                        &mut known_effects,
                                        &mut uncertain_effects,
                                    );
                                    compensation_ok = false;
                                    break;
                                }
                            }
                        }
                        if compensation_ok
                            && final_restored_digest.as_deref() == Some(initial_state_digest.as_str())
                        {
                            let mut guard = owner.lock_ledger().await?;
                            let ledger = guard.ledger_mut();
                            ledger.controlled_state_ref = initial_state_ref;
                            ledger.in_flight = None;
                            guard.commit().await?;
                            return Ok(TravelStepPlanResult::skip(
                                TravelOutcome::RejectedCompensated { reason: message },
                            ));
                        }
                    }

                    // Compensation failed or was uncertain -> lock unverified failure on ledger.
                    let failure_record = TravelFailureRecord {
                        operation_id: bounded_str(&plan.operation_id, 128),
                        direction: plan.direction,
                        expected_head: plan.expected_head.clone(),
                        target_head: plan.target_head.clone(),
                        failed_invocation: record.invocation.clone(),
                        last_verified_step: step_index.checked_sub(1),
                        known_effects,
                        uncertain_effects,
                        failure_code: if code.is_empty() {
                            "travel_compensation_failed".into()
                        } else {
                            bounded_str(&code, 128)
                        },
                        failure_message: bounded_str(&message, 4096),
                    };
                    if !valid_sha256(&failure_record.expected_head)
                        || !valid_sha256(&failure_record.target_head)
                    {
                        return Err(Error::config(
                            "travel failure requires canonical 64-hex head digests",
                        ));
                    }
                    failure_record.validate()?;
                    {
                        let mut guard = owner.lock_ledger().await?;
                        let ledger = guard.ledger_mut();
                        ledger.controlled_state_ref = current_state_ref;
                        ledger.in_flight = None;
                        ledger.travel_failure = Some(failure_record.clone());
                        guard.commit().await?;
                    }
                    return Ok(TravelStepPlanResult::skip(
                        TravelOutcome::FailedUnverified(failure_record),
                    ));
                }
            }
        }

        // All file steps succeeded cleanly: persist last_travel before atomic Journal head move.
        {
            let mut guard = owner.lock_ledger().await?;
            guard.ledger_mut().last_travel = Some(PendingTravelCommit {
                operation_id: plan.operation_id.clone(),
                direction: plan.direction,
                expected_head: plan.expected_head.clone(),
                target_head: plan.target_head.clone(),
                controlled_state_after: current_state_ref,
            });
            guard.commit().await?;
        }
        Ok(TravelStepPlanResult::ReadyToCommit {
            pending_clear: true,
        })
    }
}
