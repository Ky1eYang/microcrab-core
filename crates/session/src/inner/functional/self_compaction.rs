//! Settled Round-boundary self-compaction requested by an Agent guest tool via Rhai.
use super::super::*;
use crate::context::Context;
use crate::runtime::handler::RoundRecorder;
use crate::runtime::journal::RoundContinuation;
use crate::runtime::subagents;
use microcrab_agent_types::{CompactTrigger, EpochReason};

enum PreCommitOutcome {
    PendingEpoch(Box<Context>),
    MidTurnEpoch { summary: String, next_epoch: u64 },
}

impl SessionInner {
    pub(crate) async fn self_compact_settled(
        &self,
        pending: crate::inner::PendingSelfCompact,
        context: &mut Context,
        continuation: Option<RoundContinuation>,
        final_round: bool,
        output_tokens: u32,
        cancellation: &CancellationToken,
    ) -> Result<(), Error> {
        let outcome = match self
            .self_compact_pre_commit(
                pending,
                context,
                final_round,
                output_tokens,
                cancellation,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                self.compact_boundary_aborted.store(true, Ordering::SeqCst);
                return Err(err);
            }
        };
        match outcome {
            PreCommitOutcome::PendingEpoch(replacement) => {
                let replacement = *replacement;
                self.persist(&replacement, None).await?;
                *context = replacement;
                self.self_compacted_this_turn.store(true, Ordering::Release);
                self.observe_context(context)?;
            }
            PreCommitOutcome::MidTurnEpoch {
                summary,
                next_epoch,
            } => {
                let mut transition = FaultOnDrop {
                    faulted: &self.faulted,
                    armed: true,
                };
                self.boundary(Boundary::EpochEnded, cancellation)
                    .await?;
                self.journal
                    .retire_file_versions(self.state.processes().session_id())
                    .await?;
                self.state.update(|state| {
                    state.epoch_id = next_epoch;
                    state.slash_item_prefixes.clear();
                    // The old certificate belongs to the settled historical
                    // epoch and cannot validate under the new coordinates.
                    state.dialogue_turn = None;
                    state.dialogue_turn_live = false;
                });
                let mut replacement = context.clone();
                replacement.compact_with_trigger(
                    summary,
                    &self.state.model_variables()?,
                    CompactTrigger::SelfTriggered,
                )?;
                replacement.materialize_epoch()?;
                *self.context.lock().unwrap_or_else(|e| e.into_inner()) = replacement.clone();
                self.sync_context_usage(&replacement)?;
                self.boundary(Boundary::EpochStarted, cancellation)
                    .await?;
                self.persist_compacted(&replacement, continuation).await?;
                self.admitted_inputs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .on_baseline_compacted(replacement.epoch(), replacement.baseline_generation());
                *self
                    .navigation
                    .epoch
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(replacement.epoch());
                *context = replacement;
                self.self_compacted_this_turn.store(true, Ordering::Release);
                self.observe_context(context)?;
                transition.armed = false;
            }
        }
        Ok(())
    }

    async fn self_compact_pre_commit(
        &self,
        pending: crate::inner::PendingSelfCompact,
        context: &Context,
        final_round: bool,
        output_tokens: u32,
        cancellation: &CancellationToken,
    ) -> Result<PreCommitOutcome, Error> {
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.ensure_open()?;
        if context.pending_epoch() {
            return Err(Error::config(
                "cannot self-compact while an Epoch transition is already pending",
            ));
        }
        let issued = context.content(output_tokens)?;
        if final_round {
            self.persist(context, None).await?;
            self.observe_context(context)?;
        }
        let helper_issuer = self.functional_issuer(issued);
        let instructions_for_model = pending.instructions.as_deref().unwrap_or_default();

        // Stage 1: Functional OneShot summarization inheriting the exact settled Round context.
        let response = subagents::compact::run(
            self.one_shots.as_ref(),
            self.main_at(helper_issuer.epoch),
            self.auditor.inner.clone(),
            Arc::new(self.state.clone()),
            &helper_issuer,
            instructions_for_model,
            cancellation,
        )
        .await?;
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.ensure_open()?;

        // Stage 2: Subscribed `after-compact-summary` lifecycle hook (atomic abort on error).
        let mut summary = response.content;
        let outcome = self
            .dispatch_lifecycle_event(
                crate::inner::lifecycle::LifecycleEvent::AfterCompactSummary(
                    crate::inner::lifecycle::CompactSummaryEvent {
                        trigger: CompactTrigger::SelfTriggered,
                        summary: summary.clone(),
                        instructions: pending.instructions,
                        hint_json: pending.hint_json,
                    },
                ),
                cancellation,
                None,
            )
            .await?;
        if let crate::inner::lifecycle::LifecycleOutcome::Compact(decision) = outcome
            && let Some(rewritten) = decision.summary
        {
            summary = rewritten;
        }
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.ensure_open()?;
        if summary.trim().is_empty() {
            return Err(Error::config(
                "compaction needs a summary and object state",
            ));
        }

        // Stage 3 pre-commit validation & Epoch preparation.
        if final_round {
            let mut replacement = context.clone();
            replacement.compact_with_trigger(
                summary,
                &self.state.model_variables()?,
                CompactTrigger::SelfTriggered,
            )?;
            Ok(PreCommitOutcome::PendingEpoch(Box::new(replacement)))
        } else {
            let next_epoch = context.epoch().checked_add(1).ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "context epoch overflow")
            })?;
            self.state
                .refresh_references_async(cancellation.clone())
                .await?;
            if cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            self.ensure_open()?;
            self.dispatch_lifecycle_event(
                crate::inner::lifecycle::LifecycleEvent::BeforeEnterEpoch(
                    crate::inner::lifecycle::EnterEpochEvent {
                        epoch_id: next_epoch,
                        reason: EpochReason::Compact,
                    },
                ),
                cancellation,
                None,
            )
            .await?;
            if cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            self.ensure_open()?;
            Ok(PreCommitOutcome::MidTurnEpoch {
                summary,
                next_epoch,
            })
        }
    }
}
