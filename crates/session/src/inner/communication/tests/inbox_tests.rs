mod external_input;

use super::*;
use crate::runtime::journal::{Journal, MemoryJournal};
use crate::state::communication::inbox::{DeliveryStatus, ExternalCredentialIncarnation};
use crate::state::communication::{ExternalSpeaker, SessionInteraction};
use microcrab_generate_transport::UserSource;

#[tokio::test]
async fn lost_admission_ack_publishes_only_the_exact_queued_successor_once() {
    use crate::admission::inbox::{IdleCarrier, TurnEntry};
    use crate::state::communication::AgentId;
    use crate::state::communication::inbox::{
        DurableInbox, InboxChange, InboxDelta, OperationReceipt,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct LoseFirstAck {
        memory: MemoryJournal,
        attempts: AtomicUsize,
        consume_during_observation: bool,
    }
    #[async_trait::async_trait]
    impl Journal for LoseFirstAck {
        fn supports_communication(&self) -> bool {
            true
        }
        fn supports_communication_delta(&self) -> bool {
            true
        }
        async fn commit(&self, recover: crate::runtime::journal::Recover) -> Result<(), Error> {
            self.memory.commit(recover).await
        }
        async fn commit_communication_delta(
            &self,
            id: &AgentId,
            delta: InboxDelta,
        ) -> Result<(), Error> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            self.memory.commit_communication_delta(id, delta).await?;
            if attempt == 0 {
                // Same error returned by Apps for a lost PostgreSQL COMMIT ACK.
                return Err(Error::ExecutionInterrupted);
            }
            Ok(())
        }
        async fn load_communication_op(
            &self,
            id: &AgentId,
            operation_id: &str,
        ) -> Result<Option<OperationReceipt>, Error> {
            let observed = self.memory.load_communication_op(id, operation_id).await?;
            if self.consume_during_observation
                && let Some(mut receipt) = observed.clone()
                && receipt.receipt.status == DeliveryStatus::Queued
            {
                // Advance the durable head between the point read and confirmation.
                receipt.receipt.status = DeliveryStatus::Consumed;
                self.memory
                    .commit_communication_delta(
                        id,
                        InboxDelta {
                            expected_revision: 1,
                            next_revision: 2,
                            next_ordinal: receipt.receipt.ordinal,
                            changes: vec![InboxChange {
                                receipt,
                                carrier: None,
                            }],
                        },
                    )
                    .await?;
            }
            Ok(observed)
        }
        async fn load_communication(&self, id: &AgentId) -> Result<Option<DurableInbox>, Error> {
            self.memory.load_communication(id).await
        }
    }

    for (consume_during_observation, bound) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let journal = Arc::new(LoseFirstAck {
            memory: MemoryJournal::new(),
            attempts: AtomicUsize::new(0),
            consume_during_observation,
        });
        let session = builder().journal_arc(journal.clone()).build().unwrap();
        session.inner.inbox.state.lock().unwrap().paused = true;
        let agent = session.communication_identity().unwrap().agent_id;
        session
            .replace_external_speakers(vec![ExternalSpeaker {
                identity: "speaker".into(),
            }])
            .await
            .unwrap();
        let proof = ExternalCredentialIncarnation::new([7; 32]);
        let enqueue = |op: &str, body: &str| {
            let session = session.clone();
            let proof = proof.clone();
            let operation = op.to_owned();
            let text = body.to_owned();
            async move {
                if bound {
                    use crate::state::communication::inbox::{
                        ExternalInputBinding, ExternalOperationMode,
                    };
                    let binding = ExternalInputBinding::new(
                        ExternalOperationMode::Derived,
                        operation.clone(),
                        [4; 32],
                    )?;
                    session
                        .enqueue_authenticated_external_bound(
                            operation,
                            "speaker".into(),
                            text,
                            proof,
                            binding,
                        )
                        .await
                } else {
                    session
                        .enqueue_authenticated_external(operation, "speaker".into(), text, proof)
                        .await
                }
            }
        };
        let first = enqueue("first", "hello").await;
        assert_eq!(journal.attempts.load(Ordering::SeqCst), 1);
        if consume_during_observation {
            let diagnostic = first.unwrap_err().tool_diagnostic();
            assert_eq!(
                diagnostic.effects,
                crate::observation::diagnostics::EffectKnowledge::Committed
            );
            assert_eq!(diagnostic.retryable, Some(false));
            assert!(session.is_faulted());
            assert!(
                session
                    .state()
                    .communication
                    .unwrap()
                    .inbox
                    .pending
                    .is_empty()
            );
            assert!(!session.inner.inbox.state.lock().unwrap().ready());
            let durable = journal
                .memory
                .load_communication(&agent)
                .await
                .unwrap()
                .unwrap();
            assert!(durable.pending.is_empty());
            assert_eq!(durable.receipts[0].receipt.status, DeliveryStatus::Consumed);
            continue;
        }
        let first = first.unwrap();
        assert!(!session.is_faulted());
        assert_eq!(first.receipt.status, DeliveryStatus::Queued);
        assert_eq!(first.receipt.ordinal, 1);
        assert_eq!(enqueue("first", "hello").await.unwrap(), first);
        assert!(enqueue("first", "changed").await.is_err());
        assert_eq!(journal.attempts.load(Ordering::SeqCst), 1);
        let second = enqueue("second", "next").await.unwrap();
        assert_eq!(second.receipt.ordinal, 2);
        assert_eq!(journal.attempts.load(Ordering::SeqCst), 2);
        let durable = journal
            .memory
            .load_communication(&agent)
            .await
            .unwrap()
            .unwrap();
        let live = session.state().communication.unwrap().inbox;
        assert_eq!(live, durable);
        assert_eq!((live.revision, live.next_ordinal), (2, 2));
        assert_eq!((live.pending.len(), live.receipts.len()), (2, 2));
        assert!(live.has_ordered_certificate());
        assert_eq!(
            session
                .authenticated_external_receipt("first", "speaker", &proof)
                .await
                .unwrap(),
            Some(first)
        );
        let mut dispatcher = session.inner.inbox.state.lock().unwrap();
        dispatcher.paused = false;
        let selected = dispatcher.next_turn();
        dispatcher.paused = true;
        let Some(TurnEntry::Carriers(run)) = selected else {
            panic!("both queued admissions must be ready for dispatch")
        };
        assert_eq!(run.len(), 2);
        for (entry, expected) in run.iter().zip(live.pending.iter()) {
            assert!(matches!(entry, IdleCarrier::Accepted(actual) if actual == expected));
        }
    }
}

#[tokio::test]
async fn restored_inbox_reuses_receipt_index_for_admission_replay_staging_and_ack() {
    use crate::admission::inbox::IdleCarrier;
    use crate::state::communication::inbox::{
        AcceptedCarrier, DurableInbox, OperationReceipt, ReceiptIndex,
    };
    const CONSUMED: u64 = 10_000;
    for depth in [0, 1, 100, 10_000] {
        let journal = MemoryJournal::new();
        let session = builder().journal(journal.clone()).build().unwrap();
        session.inner.inbox.state.lock().unwrap().paused = true;
        let agent = session.communication_identity().unwrap().agent_id;
        let mut seed = DurableInbox {
            revision: 1,
            next_ordinal: CONSUMED + depth,
            ..Default::default()
        };
        let empty = ReceiptIndex::default();
        for ordinal in 1..=seed.next_ordinal {
            let mut carrier = AcceptedCarrier::external(
                format!("seed-{ordinal}"),
                "speaker".into(),
                "body".into(),
            )
            .unwrap();
            carrier.ordinal = ordinal;
            let digest = DurableInbox::digest(&carrier).unwrap();
            let mut receipt = OperationReceipt::new(&empty, &carrier, digest, None, None).unwrap();
            if ordinal <= CONSUMED {
                receipt.receipt.status = DeliveryStatus::Consumed;
            } else {
                seed.pending.push(carrier);
            }
            seed.receipts.push(receipt);
        }
        journal.commit_communication(&agent, seed).await.unwrap();
        session
            .replace_external_speakers(vec![ExternalSpeaker {
                identity: "speaker".into(),
            }])
            .await
            .unwrap();
        let rebuilds = || {
            session
                .inner
                .communication
                .receipt_index
                .lock()
                .unwrap()
                .rebuilds
        };
        assert_eq!(rebuilds(), 1);
        let proof = ExternalCredentialIncarnation::new([7; 32]);
        let enqueue = |body: &str| {
            session.enqueue_authenticated_external(
                "new".into(),
                "speaker".into(),
                body.to_owned(),
                proof.clone(),
            )
        };
        let first = enqueue("accepted").await.unwrap();
        assert_eq!(first.receipt.ordinal, CONSUMED + depth + 1);
        assert_eq!(enqueue("accepted").await.unwrap(), first);
        assert!(enqueue("changed").await.is_err());
        let before = session.state().communication.unwrap().inbox;
        assert!(before.has_ordered_certificate());
        let witness = before.ordered_witness().unwrap().unwrap();
        assert_eq!(witness.admissions as u64, CONSUMED + depth + 1);
        assert_eq!(witness.consumed as u64, CONSUMED);
        let checkpoint = session
            .state_handle()
            .recovery_snapshot()
            .communication
            .unwrap()
            .inbox;
        assert!(std::ptr::eq(
            before.pending.as_ptr(),
            checkpoint.pending.as_ptr()
        ));
        assert!(std::ptr::eq(
            before.receipts.as_ptr(),
            checkpoint.receipts.as_ptr()
        ));
        assert_eq!(checkpoint.ordered_witness().unwrap(), Some(witness));
        assert_eq!(
            session
                .delivery_receipt("seed-1")
                .await
                .unwrap()
                .unwrap()
                .status,
            DeliveryStatus::Consumed
        );

        let op = {
            let _guard = session.inner.communication.transaction.lock().await;
            let state = session.state_handle();
            let original = state.preview();
            let candidate = original.preview();
            let entry = candidate
                .with_snapshot(|s| s.communication.as_ref().unwrap().inbox.pending[0].clone());
            let op = entry.operation_id.clone();
            let selected = IdleCarrier::Accepted(entry);
            assert!(
                session
                    .inner
                    .stage_carrier_run(&candidate, &[selected.clone(), selected.clone()], 1, false)
                    .is_err()
            );
            // A rejected run must not partially consume its first admission.
            session
                .inner
                .stage_carrier_run(&candidate, &[selected], 1, false)
                .unwrap();
            assert!(state.commit_input(&original, &candidate));
            session
                .inner
                .acknowledge_carrier_run_locked(std::slice::from_ref(&op))
                .await
                .unwrap();
            op
        };
        let stored = journal.load_communication(&agent).await.unwrap().unwrap();
        assert_eq!(stored.revision, 3);
        assert_eq!(stored.pending.len() as u64, depth);
        assert_eq!(stored.receipts.len() as u64, CONSUMED + depth + 1);
        assert_eq!(
            stored.operation(&op).unwrap().receipt.status,
            DeliveryStatus::Consumed
        );
        assert!(
            stored
                .pending
                .iter()
                .map(|c| c.ordinal)
                .eq(CONSUMED + 2..=CONSUMED + depth + 1)
        );
        session.state_handle().with_snapshot(|s| {
            let after = &s.communication.as_ref().unwrap().inbox;
            assert_eq!(after, &stored);
            assert!(after.has_ordered_certificate());
            let next = after.ordered_witness().unwrap().unwrap();
            assert_eq!(next.consumed, witness.consumed + 1);
            assert_eq!(next.admissions, witness.admissions);
            assert_eq!(next.digest, witness.digest);
            assert_eq!(before.ordered_witness().unwrap(), Some(witness));
            assert_eq!(stored.ordered_witness().unwrap(), Some(next));
        });
        assert_eq!(rebuilds(), 1);
    }
}

#[tokio::test]
async fn accepted_receipt_survives_restart_deduplicates_and_keeps_revoked_witness() {
    let journal = MemoryJournal::new();
    let session = builder().journal(journal.clone()).build().unwrap();
    session.inner.inbox.state.lock().unwrap().paused = true;
    let before = session.checkpoint().await.unwrap();
    session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "speaker".into(),
        }])
        .await
        .unwrap();
    let receipt = session
        .enqueue_external("operation-a".into(), "speaker".into(), "accepted".into())
        .await
        .unwrap();
    assert_eq!(receipt.status, DeliveryStatus::Queued);
    assert_eq!(
        session
            .enqueue_external("operation-a".into(), "speaker".into(), "accepted".into())
            .await
            .unwrap(),
        receipt
    );
    assert!(
        session
            .enqueue_external("operation-a".into(), "speaker".into(), "different".into())
            .await
            .is_err()
    );
    session.replace_external_speakers(vec![]).await.unwrap();
    assert!(
        session
            .enqueue_external("new-operation".into(), "speaker".into(), "rejected".into())
            .await
            .is_err()
    );
    assert_eq!(
        session.state_view().unwrap()["external_speakers"],
        json!([{"identity":"speaker"}])
    );
    let restored = crate::Session::restore(builder().journal(journal.clone()), before)
        .await
        .unwrap();
    restored.inner.inbox.state.lock().unwrap().paused = true;
    restored.inner.restore_communication_inbox().await.unwrap();
    assert_eq!(
        restored.delivery_receipt("operation-a").await.unwrap(),
        Some(receipt)
    );
    let communication = restored.state().communication.unwrap();
    assert_eq!(communication.inbox.pending.len(), 1);
    assert!(
        matches!(&communication.inbox.pending[0].source,UserSource::External{identity} if identity=="speaker")
    );
    assert_eq!(
        restored.state_view().unwrap()["external_speakers"],
        json!([{"identity":"speaker"}])
    );
}

#[tokio::test]
async fn replay_legacy_external_requires_exact_unbound_admission_and_stays_read_only() {
    let journal = MemoryJournal::new();
    let session = builder().journal(journal.clone()).build().unwrap();
    session.inner.inbox.state.lock().unwrap().paused = true;
    let before = session.checkpoint().await.unwrap();
    session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "speaker".into(),
        }])
        .await
        .unwrap();
    let queued = session
        .enqueue_external("legacy".into(), "speaker".into(), "body".into())
        .await
        .unwrap();
    session
        .enqueue_authenticated_external(
            "bound".into(),
            "speaker".into(),
            "body".into(),
            ExternalCredentialIncarnation::new([7; 32]),
        )
        .await
        .unwrap();
    let mut checkpoint = session.checkpoint().await.unwrap();
    let id = session.communication_identity().unwrap().agent_id;
    let original = journal.load_communication(&id).await.unwrap().unwrap();
    let prior = before.state.communication.as_ref().unwrap().inbox.clone();
    let cold = crate::Session::restore(builder().journal(journal.clone()), before)
        .await
        .unwrap();
    let replay = |session: crate::Session,
                  operation: &'static str,
                  identity: &'static str,
                  body: &'static str| async move {
        session
            .replay_legacy_external(operation.into(), identity.into(), body.into())
            .await
    };
    assert_eq!(
        replay(cold.clone(), "legacy", "speaker", "body")
            .await
            .unwrap(),
        queued
    );
    for (operation, identity, body) in [
        ("legacy", "speaker", "changed"),
        ("legacy", "other", "body"),
        ("bound", "speaker", "body"),
        ("new", "speaker", "body"),
    ] {
        assert!(
            replay(cold.clone(), operation, identity, body)
                .await
                .is_err()
        );
    }
    assert!(
        !cold
            .inner
            .inbox_worker_started
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(
        !cold
            .inner
            .communication
            .loaded
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert_eq!(cold.state().communication.unwrap().inbox, prior);

    // Model the crash window where consumption is in the selected checkpoint
    // but not in the sidecar. A replay observes it without repairing the sidecar.
    let inbox = &mut checkpoint.state.communication.as_mut().unwrap().inbox;
    inbox.pending.retain(|row| row.operation_id != "legacy");
    inbox
        .receipts
        .iter_mut()
        .find(|row| row.receipt.operation_id == "legacy")
        .unwrap()
        .receipt
        .status = DeliveryStatus::Consumed;
    let cold = crate::Session::restore(builder().journal(journal.clone()), checkpoint)
        .await
        .unwrap();
    let receipt = replay(cold.clone(), "legacy", "speaker", "body")
        .await
        .unwrap();
    assert_eq!(receipt.ordinal, queued.ordinal);
    assert_eq!(receipt.status, DeliveryStatus::Consumed);
    assert_eq!(
        journal.load_communication(&id).await.unwrap(),
        Some(original)
    );
    assert!(
        !cold
            .inner
            .inbox_worker_started
            .load(std::sync::atomic::Ordering::Acquire)
    );
}

#[tokio::test]
async fn authenticated_dialogue_replays_exactly_and_observes_only_its_incarnation() {
    let journal = MemoryJournal::new();
    let session = builder().journal(journal.clone()).build().unwrap();
    session.inner.inbox.state.lock().unwrap().paused = true;
    let before = session.checkpoint().await.unwrap();
    session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "speaker".into(),
        }])
        .await
        .unwrap();
    let proof = ExternalCredentialIncarnation::new([7; 32]);
    let replacement = ExternalCredentialIncarnation::new([8; 32]);
    let enqueue = |session: crate::Session,
                   operation: &'static str,
                   identity: &'static str,
                   body: &'static str,
                   proof| async move {
        session
            .enqueue_authenticated_external(operation.into(), identity.into(), body.into(), proof)
            .await
    };
    let (first, retry) = tokio::join!(
        enqueue(session.clone(), "exact", "speaker", "body", proof.clone()),
        enqueue(session.clone(), "exact", "speaker", "body", proof.clone()),
    );
    let first = first.unwrap();
    assert_eq!(retry.unwrap(), first);
    assert_eq!(first.dialogue_id.len(), 8);
    assert!(
        first
            .dialogue_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert!(
        enqueue(
            session.clone(),
            "exact",
            "speaker",
            "body",
            replacement.clone()
        )
        .await
        .is_err()
    );
    assert!(
        enqueue(
            session.clone(),
            "exact",
            "speaker",
            "changed",
            proof.clone()
        )
        .await
        .is_err()
    );
    assert!(
        enqueue(session.clone(), "exact", "other", "body", proof.clone())
            .await
            .is_err()
    );
    assert!(
        session
            .enqueue_external("exact".into(), "speaker".into(), "body".into())
            .await
            .is_err()
    );
    assert!(session.delivery_receipt("exact").await.unwrap().is_none());
    let legacy = session
        .enqueue_external("legacy".into(), "speaker".into(), "body".into())
        .await
        .unwrap();
    assert!(
        enqueue(session.clone(), "legacy", "speaker", "body", proof.clone())
            .await
            .is_err()
    );
    assert_eq!(
        session.delivery_receipt("legacy").await.unwrap(),
        Some(legacy)
    );
    assert!(
        session
            .authenticated_external_receipt("legacy", "speaker", &proof)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        session.state().communication.unwrap().inbox.pending.len(),
        2
    );
    let context = session.inner.context_snapshot().unwrap();
    assert_eq!(
        serde_json::to_vec(&context).unwrap(),
        serde_json::to_vec(&before.context).unwrap()
    );
    assert_eq!(
        session.state_view().unwrap()["external_speakers"],
        json!([{"identity":"speaker"}])
    );

    // Simulate acknowledged consumption before restart; the alias is permanent.
    {
        let _guard = session.inner.communication.transaction.lock().await;
        session
            .inner
            .acknowledge_carrier_run_locked(&["exact".into()])
            .await
            .unwrap();
    }
    let restored = crate::Session::restore(builder().journal(journal), before)
        .await
        .unwrap();
    restored.inner.inbox.state.lock().unwrap().paused = true;
    assert!(
        restored
            .authenticated_external_receipt("exact", "speaker", &replacement)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        restored
            .authenticated_external_receipt("exact", "other", &proof)
            .await
            .unwrap()
            .is_none()
    );
    assert!(restored.delivery_receipt("exact").await.unwrap().is_none());
    let consumed = restored
        .authenticated_external_receipt("exact", "speaker", &proof)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consumed.dialogue_id, first.dialogue_id);
    assert_eq!(consumed.receipt.ordinal, first.receipt.ordinal);
    assert_eq!(consumed.receipt.status, DeliveryStatus::Consumed);
    assert_eq!(
        enqueue(restored, "exact", "speaker", "body", proof)
            .await
            .unwrap(),
        consumed
    );
}

#[tokio::test]
async fn external_inbox_crosses_old_limits_without_replacing_accepted_receipts() {
    let session = builder().build().unwrap();
    session.inner.inbox.state.lock().unwrap().paused = true;
    session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "speaker".into(),
        }])
        .await
        .unwrap();
    for ordinal in 0..128 {
        session
            .enqueue_external(format!("op{ordinal}"), "speaker".into(), "body".into())
            .await
            .unwrap();
    }
    let before = session.state().communication.unwrap().inbox;
    let body = "安\"".repeat(40 * 1024);
    let receipt = session
        .enqueue_external("large".into(), "speaker".into(), body.clone())
        .await
        .unwrap();
    let after = session.state().communication.unwrap().inbox;
    assert_eq!(&after.pending[..128], before.pending.as_slice());
    assert_eq!(&after.receipts[..128], before.receipts.as_slice());
    assert_eq!(after.pending[128].body, body);
    assert_eq!(
        session.delivery_receipt("large").await.unwrap(),
        Some(receipt)
    );
}

#[tokio::test]
async fn initial_catalog_is_fixed_by_lineage_and_return_interaction() {
    let root = builder().build().unwrap();
    let root_tools = root.inner.context_snapshot().unwrap().tools;
    assert!(root_tools.iter().any(|tool| tool.name == "send_message"));
    assert!(!root_tools.iter().any(|tool| tool.name == "report"));
    let child = builder()
        .agent(modes())
        .kind(crate::SessionKind::Delegated)
        .build()
        .unwrap();
    root.inner.bind_child_communication(&child).unwrap();
    let child_tools = child.inner.context_snapshot().unwrap().tools;
    assert!(child_tools.iter().any(|tool| tool.name == "send_message"));
    assert!(child_tools.iter().any(|tool| tool.name == "report"));
    assert!(!child_tools.iter().any(|tool| tool.name == "delegate"));
    let returning = builder()
        .agent(modes())
        .kind(crate::SessionKind::Delegated)
        .interaction(SessionInteraction::Return)
        .build()
        .unwrap();
    let tools = returning.inner.context_snapshot().unwrap().tools;
    assert!(
        !tools
            .iter()
            .any(|tool| matches!(tool.name.as_str(), "send_message" | "report" | "delegate"))
    );
    assert_eq!(root.inner.context_snapshot().unwrap().tools, root_tools);
}

#[tokio::test]
async fn cancelling_enqueue_caller_does_not_abandon_owned_durable_commit() {
    struct Gated {
        memory: MemoryJournal,
        entered: tokio::sync::Notify,
        release: tokio::sync::Semaphore,
    }
    #[async_trait::async_trait]
    impl Journal for Gated {
        fn supports_communication(&self) -> bool {
            true
        }
        async fn commit(&self, recover: crate::runtime::journal::Recover) -> Result<(), Error> {
            self.memory.commit(recover).await
        }
        async fn commit_communication(
            &self,
            id: &crate::state::communication::AgentId,
            inbox: crate::state::communication::inbox::DurableInbox,
        ) -> Result<(), Error> {
            self.entered.notify_one();
            self.release
                .acquire()
                .await
                .map_err(|_| Error::Closed)?
                .forget();
            self.memory.commit_communication(id, inbox).await
        }
        async fn load_communication(
            &self,
            id: &crate::state::communication::AgentId,
        ) -> Result<Option<crate::state::communication::inbox::DurableInbox>, Error> {
            self.memory.load_communication(id).await
        }
    }
    let journal = Arc::new(Gated {
        memory: MemoryJournal::new(),
        entered: Default::default(),
        release: tokio::sync::Semaphore::new(0),
    });
    let session = builder().journal_arc(journal.clone()).build().unwrap();
    session.inner.inbox.state.lock().unwrap().paused = true;
    session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "speaker".into(),
        }])
        .await
        .unwrap();
    let caller = session.clone();
    let task = tokio::spawn(async move {
        caller
            .enqueue_external("cancelled-caller".into(), "speaker".into(), "keep".into())
            .await
    });
    journal.entered.notified().await;
    task.abort();
    journal.release.add_permits(1);
    let receipt = session
        .delivery_receipt("cancelled-caller")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.status, DeliveryStatus::Queued);
    assert_eq!(
        session.state().communication.unwrap().inbox.pending.len(),
        1
    );
}
