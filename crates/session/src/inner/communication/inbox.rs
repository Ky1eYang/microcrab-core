//! Durable source-authenticated enqueue and exact operation observation.
use super::*;
use crate::admission::inbox::IdleCarrier;
use crate::state::communication::inbox::{
    AcceptedCarrier, DeliveryStatus, DurableInbox, ExternalCredentialIncarnation,
    ExternalDialogueReceipt, ExternalInputBinding, OperationReceipt, QueuedReceipt,
};
use crate::state::communication::{ExternalSpeaker, SessionInteraction, turn::DialogueTurnWitness};
use microcrab_generate_transport::{CarrierEnvelopeVersion, UserSource};
use microcrab_protocol::SessionInput;

struct PendingAdmission<'a> {
    receipt: &'a OperationReceipt,
    carrier: &'a AcceptedCarrier,
    incarnation: Option<&'a ExternalCredentialIncarnation>,
    binding: Option<&'a ExternalInputBinding>,
}

impl SessionInner {
    /// Stage exact carrier evidence under the communication fence in the same
    /// State preview that owns input admission. Neither preview nor rendering
    /// publishes the certificate ahead of the Context checkpoint.
    pub(crate) fn stage_carrier_run(
        &self,
        preview: &crate::State,
        run: &[IdleCarrier],
        turn_number: u64,
        reply_store: bool,
    ) -> Result<Vec<(SessionInput, UserSource, CarrierEnvelopeVersion)>, Error> {
        let mut speakers = std::collections::BTreeMap::new();
        let mut carriers = Vec::with_capacity(run.len());
        let mut consumed_ids = std::collections::HashSet::with_capacity(run.len());
        let mut positions = Vec::with_capacity(run.len());
        let witness = preview.with_snapshot(|snapshot| -> Result<_, Error> {
            let mut index = self
                .communication
                .receipt_index
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(owner) = &snapshot.communication {
                index.sync(&owner.inbox);
            }
            let mut admissions = Vec::new();
            for carrier in run {
                let (input, source) = carrier.input()?;
                let mut envelope = CarrierEnvelopeVersion::V1;
                if let IdleCarrier::Accepted(entry) = carrier {
                    let owner = snapshot.communication.as_ref().ok_or_else(|| {
                        Error::config("carrier admission has no communication owner")
                    })?;
                    let Some(&idx) = index.get(&entry.operation_id) else {
                        return Err(Error::config(
                            "selected carrier differs from its exact queued admission",
                        ));
                    };
                    let receipt = &owner.inbox.receipts[idx];
                    if !consumed_ids.insert(entry.operation_id.as_str())
                        || receipt.receipt.operation_id != entry.operation_id
                        || receipt.receipt.ordinal != entry.ordinal
                        || receipt.receipt.status != DeliveryStatus::Queued
                        || receipt.digest != DurableInbox::digest(entry)?
                    {
                        return Err(Error::config(
                            "selected carrier differs from its exact queued admission",
                        ));
                    }
                    positions.push(idx);
                    if let Some(alias) = receipt.dialogue_alias() {
                        envelope = CarrierEnvelopeVersion::ExternalDialogue {
                            alias: alias.into(),
                        };
                        if let Some(speaker) = &entry.speaker {
                            speakers.insert(entry.operation_id.clone(), speaker.identity.clone());
                        }
                    }
                    if receipt.has_external_admission() {
                        let mut consumed = receipt.clone();
                        consumed.receipt.status = DeliveryStatus::Consumed;
                        admissions.push(consumed);
                    }
                }
                carriers.push((input, source, envelope));
            }
            if admissions.is_empty() {
                return Ok(None);
            }
            let owner = snapshot
                .communication
                .as_ref()
                .ok_or_else(|| Error::config("carrier admission has no communication owner"))?;
            Ok(Some(DialogueTurnWitness::new(
                owner.identity.agent_id.clone(),
                snapshot.epoch_id,
                turn_number,
                admissions,
                reply_store && !speakers.is_empty(),
            )?))
        })?;
        let active_entries = witness
            .as_ref()
            .map(|w| w.active_dialogues(&speakers))
            .transpose()?
            .unwrap_or_default();
        // This preview is private to the admission. Apply the staged edits only
        // after validating the entire run, including all dialogue witnesses.
        preview.update(|snapshot| {
            if let Some(owner) = &mut snapshot.communication
                && !positions.is_empty()
            {
                owner.inbox.consume_positions(&positions, &consumed_ids);
            }
            snapshot.dialogue_turn = witness;
            for entry in active_entries {
                crate::state::communication::turn::ActiveExternalDialogue::upsert_into(
                    &mut snapshot.active_external_dialogues,
                    entry,
                );
            }
        });
        Ok(carriers)
    }
    pub(crate) fn remember_durable_carrier_consumption(
        &self,
        recover: &crate::runtime::journal::Recover,
    ) -> Result<(), Error> {
        let Some(communication) = &recover.state.communication else {
            return Ok(());
        };
        self.communication
            .durable_carrier_consumption
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remember(&communication.inbox)
    }
    fn apply_durable_carrier_consumption(&self, inbox: &mut DurableInbox) -> Result<bool, Error> {
        let known = self
            .communication
            .durable_carrier_consumption
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut changed = false;
        if !known.rows.is_empty() {
            let known_ids: std::collections::HashSet<&str> =
                known.rows.keys().map(String::as_str).collect();
            for row in &mut inbox.receipts {
                if let Some(consumed) = known.rows.get(&row.receipt.operation_id) {
                    if !consumed.same_admission(row) {
                        return Err(Error::config(
                            "durable carrier consumption witness mismatch",
                        ));
                    }
                    if row.receipt.status != DeliveryStatus::Consumed {
                        row.receipt.status = DeliveryStatus::Consumed;
                        changed = true;
                    }
                }
            }
            if changed {
                inbox
                    .pending
                    .retain(|entry| !known_ids.contains(entry.operation_id.as_str()));
            }
        }
        inbox.validate()?;
        Ok(changed)
    }
    async fn commit_carrier_delta(
        &self,
        identity: &crate::state::communication::AgentId,
        delta: crate::state::communication::inbox::InboxDelta,
        admission: Option<PendingAdmission<'_>>,
    ) -> Result<Option<OperationReceipt>, Error> {
        let next_revision = delta.next_revision;
        if let Err(error) = self
            .journal
            .commit_communication_delta(identity, delta)
            .await
        {
            let is_conflict = matches!(error, Error::StateObservationConflict);
            if let Some(PendingAdmission {
                receipt: expected,
                carrier,
                incarnation,
                binding,
            }) = admission
            {
                match self
                    .journal
                    .load_communication_op(identity, &expected.receipt.operation_id)
                    .await
                {
                    Ok(Some(existing)) if !existing.same_admission(expected) => {
                        // Another writer may have allocated a different UUID and
                        // ordinal for this exact request. Its committed admission
                        // wins. Only its writer may publish it to a dispatcher.
                        existing.validate_metadata()?;
                        if existing.receipt.operation_id == expected.receipt.operation_id
                            && incarnation.is_some()
                            && existing.matches_enqueue(
                                &expected.digest,
                                carrier.speaker.as_ref().map(|s| s.identity.as_str()),
                                incarnation,
                                binding,
                            )
                        {
                            return Ok(Some(existing));
                        }
                        return Err(Error::config(
                            "operation id already names a different communication admission",
                        ));
                    }
                    Ok(Some(existing)) => {
                        // A lost ACK can leave the sidecar ahead of the live queue.
                        // Under the same admission fence, publish the prepared row
                        // only if the durable state is exactly our next snapshot.
                        // Observation is read-only and never resubmits the delta.
                        if !is_conflict
                            && &existing == expected
                            && let Ok(Some(stored)) =
                                self.journal.load_communication(identity).await
                            && stored.revision == next_revision
                            && stored.next_ordinal == carrier.ordinal
                            && self.state.with_snapshot(|snapshot| {
                                let Some(owner) = &snapshot.communication else {
                                    return false;
                                };
                                &owner.identity.agent_id == identity
                                    && owner.inbox.revision.checked_add(1) == Some(next_revision)
                                    && stored.receipts.split_last()
                                        == Some((expected, owner.inbox.receipts.as_slice()))
                                    && stored.pending.split_last()
                                        == Some((carrier, owner.inbox.pending.as_slice()))
                            })
                        {
                            return Ok(None);
                        }
                        // A consumed or superseded admission must never re-enter
                        // dispatch. Require recovery before another live mutation.
                        self.faulted.store(true, Ordering::Release);
                        let mut diagnostic = error.tool_diagnostic();
                        diagnostic.effects =
                            crate::observation::diagnostics::EffectKnowledge::Committed;
                        diagnostic.retryable = Some(false);
                        return Err(Error::diagnostic(diagnostic));
                    }
                    Ok(None) if is_conflict => {
                        let mut diagnostic = error.tool_diagnostic();
                        diagnostic.effects =
                            crate::observation::diagnostics::EffectKnowledge::NotStarted;
                        diagnostic.retryable = Some(false);
                        return Err(Error::diagnostic(diagnostic));
                    }
                    _ => {}
                }
            }
            self.faulted.store(true, Ordering::Release);
            let mut diagnostic = error.tool_diagnostic();
            diagnostic.effects = crate::observation::diagnostics::EffectKnowledge::MayHaveOccurred;
            diagnostic.retryable = Some(false);
            return Err(Error::diagnostic(diagnostic));
        }
        Ok(None)
    }
    async fn commit_carrier_sidecar(
        &self,
        identity: &crate::state::communication::AgentId,
        inbox: DurableInbox,
    ) -> Result<(), Error> {
        if let Err(error) = self.journal.commit_communication(identity, inbox).await {
            self.faulted.store(true, Ordering::Release);
            let mut diagnostic = error.tool_diagnostic();
            diagnostic.effects = crate::observation::diagnostics::EffectKnowledge::MayHaveOccurred;
            diagnostic.retryable = Some(false);
            return Err(Error::diagnostic(diagnostic));
        }
        Ok(())
    }
    pub(crate) async fn flush_durable_carrier_consumption_locked(&self) -> Result<(), Error> {
        if self
            .communication
            .durable_carrier_consumption
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .rows
            .is_empty()
        {
            return Ok(());
        }
        let Some(communication) = self.communication_identity() else {
            return Ok(());
        };
        if !self.journal.supports_communication() {
            return Err(Error::config(
                "Journal cannot retain durable carrier consumption",
            ));
        }
        if let Some(mut durable) = self
            .journal
            .load_communication(&communication.agent_id)
            .await?
            && self.apply_durable_carrier_consumption(&mut durable)?
        {
            durable.revision = durable
                .revision
                .checked_add(1)
                .ok_or_else(|| Error::config("communication revision overflow"))?;
            self.commit_carrier_sidecar(&communication.agent_id, durable)
                .await?;
        }
        Ok(())
    }
    pub(crate) async fn replace_external_speakers(
        self: &Arc<Self>,
        speakers: Vec<ExternalSpeaker>,
    ) -> Result<(), Error> {
        self.ensure_model_open()?;
        self.restore_communication_inbox().await?;
        let _transaction = self.communication.transaction.lock().await;
        let identity = self
            .communication_identity()
            .ok_or_else(|| Error::denied("legacy Session has no external inbox"))?;
        if identity.interaction != SessionInteraction::Persistent {
            return Err(Error::denied("return Session has no inbox"));
        }
        crate::state::communication::CommunicationState::validate_external_speakers(&speakers)?;
        // Server-owned settings are the durable source of this live binding.
        self.state.update(|snapshot| {
            if let Some(communication) = &mut snapshot.communication {
                communication.external_speakers = speakers;
            }
        });
        Ok(())
    }
    pub(crate) async fn enqueue_external(
        self: &Arc<Self>,
        operation_id: String,
        identity: String,
        body: String,
    ) -> Result<QueuedReceipt, Error> {
        self.enqueue_carrier(AcceptedCarrier::external(operation_id, identity, body)?)
            .await
    }
    pub(crate) async fn replay_legacy_external(
        &self,
        operation_id: String,
        identity: String,
        body: String,
    ) -> Result<QueuedReceipt, Error> {
        use crate::state::communication::inbox::{validate_body, validate_operation};
        let carrier = AcceptedCarrier::external(operation_id, identity, body)?;
        validate_operation(&carrier.operation_id)?;
        validate_body(&carrier.body)?;
        let digest = DurableInbox::digest(&carrier)?;
        // Don't restore the inbox: that can publish reconciliation and install
        // queued carriers. Observe committed evidence without touching either.
        let _transaction = self.communication.transaction.lock().await;
        self.observe_operation_locked(&carrier.operation_id)
            .await?
            .filter(|row| row.matches_enqueue(&digest, None, None, None))
            .map(|row| row.receipt)
            .ok_or_else(|| Error::denied("no matching legacy external admission"))
    }
    pub(crate) async fn enqueue_authenticated_external(
        self: &Arc<Self>,
        operation_id: String,
        identity: String,
        body: String,
        incarnation: ExternalCredentialIncarnation,
        binding: Option<ExternalInputBinding>,
    ) -> Result<ExternalDialogueReceipt, Error> {
        let carrier = AcceptedCarrier::external(operation_id, identity.clone(), body)?;
        if let Some(input) = &binding {
            input.validate()?;
        }
        self.commit_carrier(carrier, Some(incarnation.clone()), binding)
            .await?
            .authenticated_external_receipt(&identity, &incarnation)
            .ok_or_else(|| Error::config("authenticated enqueue has no dialogue receipt"))
    }
    pub(crate) async fn enqueue_carrier(
        self: &Arc<Self>,
        carrier: AcceptedCarrier,
    ) -> Result<QueuedReceipt, Error> {
        Ok(self.commit_carrier(carrier, None, None).await?.receipt)
    }
    async fn commit_carrier(
        self: &Arc<Self>,
        mut carrier: AcceptedCarrier,
        incarnation: Option<ExternalCredentialIncarnation>,
        binding: Option<ExternalInputBinding>,
    ) -> Result<OperationReceipt, Error> {
        crate::state::communication::inbox::validate_operation(&carrier.operation_id)?;
        crate::state::communication::inbox::validate_body(&carrier.body)?;
        self.ensure_model_open()?;
        if !self.journal.supports_communication() {
            return Err(Error::config(
                "Journal does not support durable communication inboxes",
            ));
        }
        self.restore_communication_inbox().await?;
        let transaction = self.communication.transaction.clone().lock_owned().await;
        let inner = self.clone();
        // Accepted/unknown outcome must outlive an HTTP caller cancellation.
        tokio::spawn(async move {
            let _transaction = transaction;
            inner.ensure_model_open()?;
            let digest = DurableInbox::digest(&carrier)?;
            let prep = inner.state.with_snapshot(|snapshot| -> Result<_, Error> {
                let communication = snapshot
                    .communication
                    .as_ref()
                    .ok_or_else(|| Error::denied("legacy Session has no communication inbox"))?;
                if communication.identity.interaction != SessionInteraction::Persistent {
                    return Err(Error::denied("return Session has no communication inbox"));
                }
                if let Some(prior) =
                    inner.lookup_receipt_indexed(&communication.inbox, &carrier.operation_id)
                {
                    let identity = carrier
                        .speaker
                        .as_ref()
                        .map(|speaker| speaker.identity.as_str());
                    if !prior.matches_enqueue(
                        &digest,
                        identity,
                        incarnation.as_ref(),
                        binding.as_ref(),
                    ) {
                        return Err(Error::config(
                            "operation id already names a different communication admission",
                        ));
                    }
                    return Ok(Err(prior.clone()));
                }
                match &carrier.source {
                    UserSource::External { identity } => {
                        if !communication
                            .external_speakers
                            .iter()
                            .any(|row| &row.identity == identity)
                        {
                            return Err(Error::denied("external speaker is disabled or unbound"));
                        }
                    }
                    UserSource::Agent { agent_id, .. } => {
                        if carrier
                            .correspondent
                            .as_ref()
                            .is_none_or(|row| row.agent_id.as_str() != agent_id)
                            || !communication
                                .correspondents
                                .iter()
                                .any(|row| row.agent_id.as_str() == agent_id)
                        {
                            return Err(Error::denied(
                                "sender is not an authenticated live correspondent",
                            ));
                        }
                    }
                    UserSource::Framework => {
                        return Err(Error::config(
                            "framework notices cannot use external enqueue",
                        ));
                    }
                }
                Ok(Ok((
                    communication.identity.agent_id.clone(),
                    communication.inbox.revision,
                    communication.inbox.next_ordinal,
                )))
            })?;
            let (agent_id, prior_rev, prior_next_ordinal) = match prep {
                Err(existing) => return Ok(existing),
                Ok(meta) => meta,
            };
            carrier.ordinal = {
                inner
                    .inbox
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .id()?
            };
            let receipt = OperationReceipt::new(
                &inner
                    .communication
                    .receipt_index
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
                &carrier,
                digest,
                incarnation.as_ref(),
                binding.as_ref(),
            )?;
            let next_ordinal = prior_next_ordinal.max(carrier.ordinal);
            let next_revision = prior_rev
                .checked_add(1)
                .ok_or_else(|| Error::config("communication revision overflow"))?;
            let sender_agent_id = carrier
                .correspondent
                .as_ref()
                .map(|row| row.agent_id.to_string())
                .or_else(|| match &carrier.source {
                    UserSource::Agent { agent_id, .. } => Some(agent_id.clone()),
                    UserSource::External { .. } | UserSource::Framework => None,
                });
            let relation = carrier.correspondent.as_ref().map(|row| {
                match row.relation {
                    crate::state::communication::CorrespondentRelation::Parent => "parent",
                    crate::state::communication::CorrespondentRelation::Child => "child",
                    crate::state::communication::CorrespondentRelation::Peer => "peer",
                }
                .to_owned()
            });
            let ordinal = carrier.ordinal;
            let single_carrier_for_dispatcher = if inner.journal.supports_communication_delta() {
                let single = carrier.clone();
                let (admission, delta) = inner.state.with_snapshot(|snapshot| {
                    let owner = snapshot.communication.as_ref().ok_or_else(|| {
                        Error::denied("legacy Session has no communication inbox")
                    })?;
                    let index = inner
                        .communication
                        .receipt_index
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    owner
                        .inbox
                        .prepare_admission(&index, carrier, receipt.clone(), next_revision)
                })?;
                let pending = PendingAdmission {
                    receipt: &receipt,
                    carrier: &single,
                    incarnation: incarnation.as_ref(),
                    binding: binding.as_ref(),
                };
                if let Some(winner) = inner
                    .commit_carrier_delta(&agent_id, delta, Some(pending))
                    .await?
                {
                    return Ok(winner);
                }
                inner.state.update(|snapshot| {
                    if let Some(live) = &mut snapshot.communication {
                        let idx = live.inbox.receipts.len();
                        admission.publish(&mut live.inbox);
                        let mut index = inner
                            .communication
                            .receipt_index
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        index.record(&receipt, idx);
                    }
                });
                Some(single)
            } else {
                let mut inbox_clone = inner.state.with_snapshot(|snapshot| {
                    snapshot
                        .communication
                        .as_ref()
                        .map(|c| c.inbox.clone())
                        .ok_or_else(|| Error::denied("legacy Session has no communication inbox"))
                })?;
                inbox_clone.revision = next_revision;
                inbox_clone.next_ordinal = next_ordinal;
                inbox_clone.pending.push(carrier);
                inbox_clone.receipts.push(receipt.clone());
                inbox_clone.certify_restored_order()?;
                inner
                    .commit_carrier_sidecar(&agent_id, inbox_clone.clone())
                    .await?;
                let pending = inbox_clone.pending.clone();
                inner.state.update(|snapshot| {
                    if let Some(live) = &mut snapshot.communication {
                        live.inbox = inbox_clone;
                    }
                });
                inner
                    .inbox
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .install_carriers(pending, next_ordinal);
                None
            };
            if let Some(single) = single_carrier_for_dispatcher {
                inner
                    .inbox
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push_carrier(single, next_ordinal);
            }
            inner.start_inbox_dispatcher();
            inner.inbox.changed.notify_one();
            inner.publish_activity();
            inner.enqueue_collaboration_event(
                crate::runtime::collaboration::CollaborationEvent::MessageReceived(
                    crate::runtime::collaboration::MessageReceivedEvent {
                        operation_id: receipt.receipt.operation_id.clone(),
                        sender_agent_id,
                        relation,
                        ordinal,
                    },
                ),
            );
            Ok(receipt)
        })
        .await
        .map_err(|_| Error::tool("communication commit worker stopped unexpectedly"))?
    }
    pub(crate) async fn delivery_receipt(
        &self,
        operation_id: &str,
    ) -> Result<Option<QueuedReceipt>, Error> {
        Ok(self
            .observe_operation(operation_id)
            .await?
            .and_then(|row| row.legacy_receipt()))
    }
    pub(crate) async fn authenticated_external_receipt(
        &self,
        operation_id: &str,
        identity: &str,
        incarnation: &ExternalCredentialIncarnation,
    ) -> Result<Option<ExternalDialogueReceipt>, Error> {
        Ok(self
            .observe_operation(operation_id)
            .await?
            .and_then(|row| row.authenticated_external_receipt(identity, incarnation)))
    }
    async fn observe_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationReceipt>, Error> {
        crate::state::communication::inbox::validate_operation(operation_id)?;
        self.restore_communication_inbox().await?;
        let _transaction = self.communication.transaction.lock().await;
        self.observe_operation_locked(operation_id).await
    }
    async fn observe_operation_locked(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationReceipt>, Error> {
        let identity = self
            .communication_identity()
            .ok_or_else(|| Error::denied("legacy Session has no communication receipts"))?;
        let stored = self
            .journal
            .load_communication_op(&identity.agent_id, operation_id)
            .await?;
        let selected = self
            .communication
            .durable_carrier_consumption
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .rows
            .get(operation_id)
            .cloned();
        if let Some(row) = selected.as_ref()
            && stored
                .as_ref()
                .is_some_and(|stored| !stored.same_admission(row))
        {
            return Err(Error::config(
                "durable carrier consumption witness mismatch",
            ));
        }
        Ok(selected.or(stored))
    }
    pub(crate) async fn restore_communication_inbox(&self) -> Result<(), Error> {
        if self.communication.loaded.load(Ordering::Acquire) {
            return Ok(());
        }
        let _transaction = self.communication.transaction.lock().await;
        if self.communication.loaded.load(Ordering::Acquire) {
            return Ok(());
        }
        self.restore_communication_inbox_locked().await
    }
    pub(crate) async fn restore_communication_inbox_locked(&self) -> Result<(), Error> {
        let Some(mut communication) = self.state().communication else {
            return Ok(());
        };
        if !self.journal.supports_communication() {
            if !communication.inbox.pending.is_empty() {
                return Err(Error::config(
                    "Journal cannot restore accepted communication inbox",
                ));
            }
            return Ok(());
        }
        if let Some(mut durable) = self
            .journal
            .load_communication(&communication.identity.agent_id)
            .await?
        {
            durable.validate()?;
            if self.apply_durable_carrier_consumption(&mut durable)? {
                durable.revision = durable
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| Error::config("communication revision overflow"))?;
                self.commit_carrier_sidecar(&communication.identity.agent_id, durable.clone())
                    .await?;
            }
            communication.inbox = durable;
        }
        communication.inbox.certify_restored_order()?;
        self.inbox
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .install_carriers(
                communication.inbox.pending.clone(),
                communication.inbox.next_ordinal,
            );
        self.communication
            .receipt_index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rebuild(&communication.inbox);
        self.state
            .update(|snapshot| snapshot.communication = Some(communication));
        self.communication.loaded.store(true, Ordering::Release);
        Ok(())
    }
    /// O(1) lookup of an `OperationReceipt` by `operation_id` using the runtime index.
    pub(crate) fn lookup_receipt_indexed<'a>(
        &self,
        inbox: &'a DurableInbox,
        operation_id: &str,
    ) -> Option<&'a OperationReceipt> {
        let mut index = self
            .communication
            .receipt_index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        index.sync(inbox);
        let &pos = index.get(operation_id)?;
        inbox
            .receipts
            .get(pos)
            .filter(|row| row.receipt.operation_id == operation_id)
            .or_else(|| inbox.operation(operation_id))
    }
    pub(crate) async fn acknowledge_carrier_run_locked(
        &self,
        accepted: &[String],
    ) -> Result<(), Error> {
        if accepted.is_empty() {
            return Ok(());
        }

        let accepted_set: std::collections::HashSet<&str> =
            accepted.iter().map(String::as_str).collect();
        let (agent_id, prior_rev, next_ordinal, delta_changes, matched_positions) =
            self.state.with_snapshot(|snapshot| -> Result<_, Error> {
                let communication = snapshot.communication.as_ref().ok_or_else(|| {
                    Error::config("accepted carrier lost its communication owner")
                })?;
                let mut index = self
                    .communication
                    .receipt_index
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                index.sync(&communication.inbox);
                let mut positions: Vec<usize> = accepted
                    .iter()
                    .filter_map(|op_id| {
                        let &pos = index.get(op_id.as_str())?;
                        communication
                            .inbox
                            .receipts
                            .get(pos)
                            .filter(|row| row.receipt.operation_id == *op_id)
                            .map(|_| pos)
                    })
                    .collect();
                positions.sort_unstable();
                positions.dedup();
                if positions.len() != accepted_set.len() {
                    return Err(Error::config("accepted carrier has no durable receipt"));
                }
                let mut changes = Vec::with_capacity(positions.len());
                for &pos in &positions {
                    let mut updated = communication.inbox.receipts[pos].clone();
                    updated.receipt.status = DeliveryStatus::Consumed;
                    changes.push(crate::state::communication::inbox::InboxChange {
                        receipt: updated,
                        carrier: None,
                    });
                }
                Ok((
                    communication.identity.agent_id.clone(),
                    communication.inbox.revision,
                    communication.inbox.next_ordinal,
                    changes,
                    positions,
                ))
            })?;
        let next_revision = prior_rev
            .checked_add(1)
            .ok_or_else(|| Error::config("communication revision overflow"))?;
        if self.journal.supports_communication_delta() {
            let delta = crate::state::communication::inbox::InboxDelta {
                expected_revision: prior_rev,
                next_revision,
                next_ordinal,
                changes: delta_changes,
            };
            delta.validate()?;
            self.commit_carrier_delta(&agent_id, delta, None).await?;
            self.state.update(|snapshot| {
                if let Some(live) = &mut snapshot.communication {
                    // The normal path already removed the staged carriers on
                    // commit_input. A direct ACK can still target queued rows.
                    live.inbox
                        .consume_positions(&matched_positions, &accepted_set);
                    live.inbox.revision = next_revision;
                }
            });
            self.inbox
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .remove_carriers(&accepted_set, next_ordinal);
            return Ok(());
        }
        let mut inbox_clone = self.state.with_snapshot(|snapshot| {
            snapshot
                .communication
                .as_ref()
                .map(|c| c.inbox.clone())
                .ok_or_else(|| Error::config("accepted carrier lost its communication owner"))
        })?;
        inbox_clone.consume_positions(&matched_positions, &accepted_set);
        inbox_clone.revision = next_revision;
        inbox_clone.validate()?;
        self.commit_carrier_sidecar(&agent_id, inbox_clone.clone())
            .await?;
        let pending = inbox_clone.pending.clone();
        self.state.update(|snapshot| {
            if let Some(live) = &mut snapshot.communication {
                live.inbox = inbox_clone;
            }
        });
        self.inbox
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .install_carriers(pending, next_ordinal);
        Ok(())
    }
}
