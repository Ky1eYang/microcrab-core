//! External dialogue effects belong to the exact Session's acknowledged Turn.
use super::*;
use crate::observation::diagnostics::EffectKnowledge;
use crate::runtime::execution::ExecutionStatus;
use crate::runtime::tool::{
    DialogueReplyInvocation, DialogueReplyOwner, DialogueReplyReceipt, DialogueReplyRequest,
};
use crate::state::communication::{
    AgentId,
    reply::{
        DialogueAdmissionKey, DialogueReplyBinding, DialogueReplyMutation, DialogueReplyStore,
        DialogueTerminalReason, DurableDialogueReply, ReplyWrite,
    },
    turn::DialogueTurnWitness,
};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[async_trait::async_trait]
impl DialogueReplyOwner for SessionInner {
    async fn commit_dialogue_reply(
        &self,
        proof: DialogueReplyInvocation,
        request: DialogueReplyRequest,
        authority: Box<dyn Send>,
    ) -> Result<DialogueReplyReceipt, Error> {
        let owner = self.self_weak.upgrade().ok_or(Error::Closed)?;
        // Lock order is embedding authority -> Core reply fence -> storage CAS.
        // No waiter owns a started write or releases its authority on cancellation.
        tokio::spawn(async move {
            let _authority = authority;
            owner.append_external_dialogue(proof, request).await
        })
        .await
        .map_err(|_| {
            self.faulted.store(true, Ordering::Release);
            uncertain(Error::lifecycle(
                "external dialogue write owner stopped unexpectedly",
            ))
        })?
    }
}

impl SessionInner {
    pub(crate) async fn observe_external_dialogue_reply(
        &self,
        key: &DialogueAdmissionKey,
    ) -> Result<Option<DurableDialogueReply>, Error> {
        let store = self.communication.dialogue_reply_store.lock().await;
        let Some((store, identity)) = store.as_deref().zip(self.communication_identity()) else {
            return Ok(None);
        };
        let record = store.load(&identity.agent_id, key).await?;
        if let Some(record) = &record {
            record.validate_exact(&identity.agent_id, key)?;
        }
        Ok(record)
    }

    fn verify_reply_invocation_parts(
        &self,
        proof: &DialogueReplyInvocation,
        snapshot: &SessionState,
        agent: &AgentId,
        epoch: u64,
        turn: &crate::state::communication::turn::AdmittedDialogueTurn,
        allow_cross_turn: bool,
    ) -> Result<u64, Error> {
        self.ensure_model_open()?;
        let invocation = proof.context();
        let identity = snapshot.communication.as_ref().map(|value| &value.identity);
        let current_turn = invocation
            .turn_id
            .filter(|current| Some(*current) == snapshot.turn_id)
            .ok_or_else(|| Error::denied("external dialogue reply requires an active Turn"))?;
        let turn_matches = current_turn == turn.number()
            || (allow_cross_turn && current_turn > turn.number());
        if self.kind != crate::SessionKind::Interactive
            || identity.is_none_or(|identity| {
                identity.depth != 0
                    || identity.interaction != SessionInteraction::Persistent
                    || &identity.agent_id != agent
            })
            || proof.agent() != agent
            || proof.epoch() != epoch
            || proof.turn() != turn
            || !turn_matches
            || !self.state.same_owner(&invocation.state)
            || invocation.session_id != self.state.processes().session_id()
            || !invocation.subject.is_tool()
            || !self
                .runtime
                .dialogue_reply_is_registered(&invocation.tool, proof.registration_identity())
            || snapshot.epoch_id != epoch
            || invocation.round_id.is_none()
            || invocation.round_id != snapshot.round_id
            || invocation.execution_progress.is_none()
        {
            return Err(Error::denied(
                "external dialogue reply invocation does not belong to this Turn",
            ));
        }
        let executions = self.state.executions();
        let execution = invocation
            .execution_id
            .and_then(|id| executions.get(id).ok());
        if execution.is_none_or(|row| {
            row.status != ExecutionStatus::Running
                || row.session_id != invocation.session_id
                || row.call_id != invocation.call_id
                || row.tool != invocation.tool
                || row.agent != invocation.agent
                || row.mode != invocation.mode
                || row.subject != invocation.subject
        }) {
            return Err(Error::denied(
                "external dialogue reply execution is not live",
            ));
        }
        Ok(current_turn)
    }

    fn resolve_reply_binding(
        &self,
        proof: &DialogueReplyInvocation,
        snapshot: &SessionState,
        dialogue_id: &str,
    ) -> Result<(DialogueReplyBinding, bool), Error> {
        if let Some(witness) = self
            .state
            .live_dialogue_turn()
            .filter(DialogueTurnWitness::expects_reply_store)
        {
            let (agent, epoch, turn, admissions) = witness.exact_parts();
            let mut candidates = admissions
                .iter()
                .filter(|row| row.dialogue_alias() == Some(dialogue_id));
            if let Some(admission) = candidates.next() {
                if candidates.next().is_some() {
                    return Err(Error::denied(
                        "dialogue id was not uniquely admitted in this Turn",
                    ));
                }
                self.verify_reply_invocation_parts(proof, snapshot, agent, epoch, turn, false)?;
                let binding =
                    DialogueReplyBinding::from_admission(agent.clone(), admission, turn.clone())?
                        .ok_or_else(|| {
                            Error::protocol("external dialogue admission lacks an exact binding")
                        })?;
                return Ok((binding, false));
            }
        }
        let entry = snapshot
            .active_external_dialogues
            .iter()
            .find(|entry| entry.alias == dialogue_id && entry.admitted_epoch == snapshot.epoch_id)
            .ok_or_else(|| {
                Error::tool("dialogue_unknown: dialogue_id was not admitted in this Session")
            })?;
        if entry.finalized {
            return Err(Error::tool(
                "dialogue_finalized: this external dialogue has already been closed",
            ));
        }
        let current_turn = self.verify_reply_invocation_parts(
            proof,
            snapshot,
            entry.binding.agent_id(),
            entry.admitted_epoch,
            entry.binding.turn(),
            true,
        )?;
        let is_cross_turn = current_turn > entry.admitted_turn;
        if is_cross_turn && entry.cross_turn_replies >= 1 {
            return Err(Error::tool(
                "dialogue_cross_turn_limit: cross-turn follow-up limit reached for this dialogue_id; wait for a new inbound message",
            ));
        }
        Ok((entry.binding.clone(), is_cross_turn))
    }

    async fn append_external_dialogue(
        &self,
        proof: DialogueReplyInvocation,
        request: DialogueReplyRequest,
    ) -> Result<DialogueReplyReceipt, Error> {
        let store = self.communication.dialogue_reply_store.lock().await;
        self.ensure_model_open()?;
        let store = store
            .as_deref()
            .ok_or_else(|| Error::denied("external dialogue reply storage is unavailable"))?;
        let snapshot = self.state();
        let (binding, is_cross_turn) =
            self.resolve_reply_binding(&proof, &snapshot, &request.dialogue_id)?;
        proof.verify_request(&request)?;
        let record = load_exact(store, &binding)
            .await?
            .ok_or_else(|| Error::tool("external dialogue reply has not opened"))?;
        let is_final = request.is_final.unwrap_or(false);
        let mutation = DialogueReplyMutation::Append {
            binding: binding.clone(),
            expected_revision: record.revision(),
            effect_id: Uuid::new_v4(),
            message: request.message,
            is_final,
            at_ms: now_ms()?,
        };
        // The canonical transition checks finalization and the exact message and
        // revision before consuming the dispatch claim.
        let expected = mutation
            .clone()
            .apply(Some(&record))
            .map_err(before_append)?;
        let chunk =
            expected.record().chunks().last().ok_or_else(|| {
                Error::protocol("external dialogue append did not produce a chunk")
            })?;
        let receipt = proof
            .prepare_receipt(
                request.dialogue_id.clone(),
                chunk.index(),
                is_final,
                snapshot.limits.max_tool_output_bytes,
            )
            .map_err(before_append)?;
        let live_snapshot = self.state();
        let (live_binding, live_cross_turn) =
            self.resolve_reply_binding(&proof, &live_snapshot, &request.dialogue_id)?;
        if live_binding != binding || live_cross_turn != is_cross_turn {
            return Err(Error::StateObservationConflict);
        }
        // Validate current policy/interaction/cancellation and claim once at
        // the last possible point before entering the storage CAS.
        proof.begin_dispatch()?;
        let written = AssertUnwindSafe(async { store.apply(mutation).await })
            .catch_unwind()
            .await;
        let result = match written {
            Ok(Ok(ReplyWrite::Applied(written))) if &written == expected.record() => {
                if is_final && is_cross_turn && written.terminal().is_none() {
                    let settle_mutation = DialogueReplyMutation::Settle {
                        binding: binding.clone(),
                        expected_revision: written.revision(),
                        reason: DialogueTerminalReason::Completed,
                        at_ms: now_ms()?,
                    };
                    let _ = apply_exact(store, settle_mutation, Some(&written)).await?;
                }
                self.state.update(|snapshot| {
                    if let Some(entry) = snapshot
                        .active_external_dialogues
                        .iter_mut()
                        .find(|entry| {
                            entry.alias == request.dialogue_id
                                && entry.admitted_epoch == snapshot.epoch_id
                        })
                    {
                        if is_cross_turn {
                            entry.cross_turn_replies = entry.cross_turn_replies.saturating_add(1);
                        }
                        if is_final {
                            entry.finalized = true;
                        }
                    }
                });
                Ok(proof.acknowledge(receipt))
            }
            Ok(Ok(_)) => Err(uncertain(Error::protocol(
                "external dialogue write acknowledgment differs",
            ))),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(uncertain(Error::lifecycle(
                "external dialogue storage panicked",
            ))),
        };
        if let Err(error) = &result
            && error.tool_diagnostic().effects == EffectKnowledge::MayHaveOccurred
        {
            self.faulted.store(true, Ordering::Release);
        }
        result
    }

    /// Called only after the Context and carrier consumption have acknowledged.
    pub(in crate::inner) async fn open_external_dialogues(&self) -> Result<(), Error> {
        let store = self.communication.dialogue_reply_store.lock().await;
        let Some((store, witness)) = store.as_deref().zip(self.state.live_dialogue_turn()) else {
            return Ok(());
        };
        if !witness.expects_reply_store() {
            return Ok(());
        }
        for binding in bindings(&witness)? {
            open(store, binding).await?;
        }
        Ok(())
    }

    /// Deauthorize before settling. The exact persisted witness remains as
    /// recovery evidence, including when the terminal write is not acknowledged.
    pub(in crate::inner) async fn settle_live_external_dialogues(
        &self,
        reason: DialogueTerminalReason,
    ) -> Result<(), Error> {
        let store = self.communication.dialogue_reply_store.lock().await;
        let witness = self.state.live_dialogue_turn();
        self.state.update(|state| state.dialogue_turn_live = false);
        if let Some((store, witness)) = store.as_deref().zip(witness.as_ref()) {
            let finalized_aliases = settle(store, witness, reason, false).await?;
            if !finalized_aliases.is_empty() {
                let epoch = witness.exact_parts().1;
                self.state.update(|state| {
                    for entry in &mut state.active_external_dialogues {
                        if entry.admitted_epoch == epoch
                            && finalized_aliases.iter().any(|alias| alias == &entry.alias)
                        {
                            entry.finalized = true;
                        }
                    }
                });
            }
        }
        Ok(())
    }

    pub(crate) async fn settle_external_dialogue(
        &self,
        alias: &str,
        reason: DialogueTerminalReason,
    ) -> Result<(), Error> {
        let store = self.communication.dialogue_reply_store.lock().await;
        let snapshot = self.state();
        let Some(entry) = snapshot
            .active_external_dialogues
            .iter()
            .find(|entry| entry.alias == alias && entry.admitted_epoch == snapshot.epoch_id)
            .cloned()
        else {
            return Ok(());
        };
        if let Some(store) = store.as_deref()
            && let Some(record) = load_exact(store, &entry.binding).await?
            && record.terminal().is_none()
        {
            apply_exact(
                store,
                DialogueReplyMutation::Settle {
                    binding: entry.binding.clone(),
                    expected_revision: record.revision(),
                    reason,
                    at_ms: now_ms()?,
                },
                Some(&record),
            )
            .await?;
        }
        self.state.update(|state| {
            for row in &mut state.active_external_dialogues {
                if row.alias == alias && row.admitted_epoch == state.epoch_id {
                    row.finalized = true;
                }
            }
        });
        Ok(())
    }

    pub(in crate::inner) async fn reconcile_recovered_dialogues(
        &self,
        witness: Option<&DialogueTurnWitness>,
    ) -> Result<(), Error> {
        let store = self.communication.dialogue_reply_store.lock().await;
        if let Some(store) = store.as_deref() {
            if let Some(witness) = witness {
                // Recover never recreates a live Turn, emits a chunk, or overwrites a
                // terminal result. Historical evidence without reply ownership is inert.
                let _ = settle(store, witness, DialogueTerminalReason::Interrupted, true).await?;
            }
            let snapshot = self.state();
            let at_ms = now_ms()?;
            for entry in snapshot
                .active_external_dialogues
                .iter()
                .filter(|entry| !entry.finalized)
            {
                if let Some(record) = load_exact(store, &entry.binding).await?
                    && record.terminal().is_none()
                {
                    let _ = apply_exact(
                        store,
                        DialogueReplyMutation::Settle {
                            binding: entry.binding.clone(),
                            expected_revision: record.revision(),
                            reason: DialogueTerminalReason::Interrupted,
                            at_ms,
                        },
                        Some(&record),
                    )
                    .await?;
                }
            }
        }
        self.state.update(|state| {
            for entry in &mut state.active_external_dialogues {
                entry.finalized = true;
            }
        });
        Ok(())
    }

    pub(in crate::inner) async fn release_dialogue_reply_store(&self) {
        self.communication.dialogue_reply_store.lock().await.take();
    }
}

fn bindings(witness: &DialogueTurnWitness) -> Result<Vec<DialogueReplyBinding>, Error> {
    let (agent, _, turn, admissions) = witness.exact_parts();
    admissions
        .iter()
        .map(|admission| {
            DialogueReplyBinding::from_admission(agent.clone(), admission, turn.clone())?
                .ok_or_else(|| Error::protocol("external dialogue witness lacks an exact binding"))
        })
        .collect()
}

async fn load_exact(
    store: &dyn DialogueReplyStore,
    binding: &DialogueReplyBinding,
) -> Result<Option<DurableDialogueReply>, Error> {
    let record = store.load(binding.agent_id(), binding.admission()).await?;
    if let Some(record) = &record {
        record.validate_exact(binding.agent_id(), binding.admission())?;
        if record.binding() != binding {
            return Err(Error::StateObservationConflict);
        }
    }
    Ok(record)
}

async fn open(
    store: &dyn DialogueReplyStore,
    binding: DialogueReplyBinding,
) -> Result<DurableDialogueReply, Error> {
    if let Some(record) = load_exact(store, &binding).await? {
        return Ok(record);
    }
    apply_exact(store, DialogueReplyMutation::Open { binding }, None).await
}

async fn settle(
    store: &dyn DialogueReplyStore,
    witness: &DialogueTurnWitness,
    reason: DialogueTerminalReason,
    recovered: bool,
) -> Result<Vec<String>, Error> {
    if !witness.expects_reply_store() {
        return Ok(Vec::new());
    }
    let at_ms = now_ms()?;
    let mut failure = Ok(());
    let mut finalized = Vec::new();
    let (_, _, turn, admissions) = witness.exact_parts();
    for admission in admissions {
        let Some(binding) =
            DialogueReplyBinding::from_admission(witness.exact_parts().0.clone(), admission, turn.clone())?
        else {
            return Err(Error::protocol(
                "external dialogue witness lacks an exact binding",
            ));
        };
        let alias = admission.dialogue_alias().map(str::to_owned);
        // Each independent admitted dialogue gets a settlement attempt even if
        // another record fails. No operation is blindly retried.
        let result = async {
            let previous = if recovered {
                // The exact, idempotent Open also activates lazy writer adapters
                // and gives them a chance to reconcile a quarantined durable image.
                let write = store
                    .apply(DialogueReplyMutation::Open {
                        binding: binding.clone(),
                    })
                    .await?;
                let record = write.into_record();
                record.validate_exact(binding.agent_id(), binding.admission())?;
                if record.binding() != &binding {
                    return Err(uncertain(Error::protocol(
                        "external dialogue recovery acknowledgment differs",
                    )));
                }
                record
            } else {
                open(store, binding.clone()).await?
            };
            if previous.terminal().is_some() {
                if let Some(alias) = &alias {
                    finalized.push(alias.clone());
                }
                return Ok(());
            }
            let should_settle = recovered
                || reason != DialogueTerminalReason::Completed
                || previous.chunks().is_empty()
                || previous.chunks().last().is_some_and(|chunk| chunk.is_final());
            if should_settle {
                apply_exact(
                    store,
                    DialogueReplyMutation::Settle {
                        binding,
                        expected_revision: previous.revision(),
                        reason,
                        at_ms,
                    },
                    Some(&previous),
                )
                .await?;
                if let Some(alias) = &alias {
                    finalized.push(alias.clone());
                }
            }
            Ok(())
        }
        .await;
        failure = failure.and(result);
    }
    failure.map(|()| finalized)
}

async fn apply_exact(
    store: &dyn DialogueReplyStore,
    mutation: DialogueReplyMutation,
    previous: Option<&DurableDialogueReply>,
) -> Result<DurableDialogueReply, Error> {
    // Same canonical transition as the backend; bound the request and verify
    // the full acknowledgment rather than granting authority to opaque output.
    let expected = mutation.clone().apply(previous)?;
    let written = store.apply(mutation).await?;
    if written.record() != expected.record() {
        return Err(uncertain(Error::protocol(
            "external dialogue write acknowledgment differs",
        )));
    }
    Ok(written.into_record())
}

fn before_append(error: Error) -> Error {
    match error {
        Error::Limit(limit) => Error::Limit(limit.before_effects()),
        other => other,
    }
}

fn uncertain(error: Error) -> Error {
    let mut diagnostic = error.tool_diagnostic();
    diagnostic.effects = EffectKnowledge::MayHaveOccurred;
    diagnostic.retryable = Some(false);
    Error::diagnostic(diagnostic)
}

fn now_ms() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| Error::lifecycle("external dialogue timestamp is out of range"))
}
