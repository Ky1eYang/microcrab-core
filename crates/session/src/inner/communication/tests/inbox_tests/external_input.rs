use super::*;
use crate::state::communication::inbox::{
    ExternalDialogueReceipt, ExternalInputBinding, ExternalOperationMode,
};

fn binding(mode: ExternalOperationMode, id: &str, parts: u8) -> ExternalInputBinding {
    ExternalInputBinding::new(mode, id.into(), [parts; 32]).unwrap()
}

async fn admit(
    session: &crate::Session,
    op: &str,
    input: ExternalInputBinding,
) -> Result<ExternalDialogueReceipt, Error> {
    session
        .enqueue_authenticated_external_bound(
            op.into(),
            "speaker".into(),
            "body".into(),
            ExternalCredentialIncarnation::new([7; 32]),
            input,
        )
        .await
}

#[tokio::test]
async fn concurrent_and_sequential_replays_do_not_advance_or_dispatch_again() {
    use ExternalOperationMode::*;
    for (mode, other) in [(Derived, Explicit), (Explicit, Derived)] {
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
        let agent = session.communication_identity().unwrap().agent_id;
        let input = binding(mode, "correlation", 1);
        let first = admit(&session, "one", input.clone()).await.unwrap();
        for _ in 1..100 {
            assert_eq!(admit(&session, "one", input.clone()).await.unwrap(), first);
        }
        let mut contenders = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let contender = session.clone();
            let input = binding(mode, "new", 1);
            contenders.spawn(async move { admit(&contender, "two", input).await });
        }
        let second = contenders.join_next().await.unwrap().unwrap().unwrap();
        while let Some(result) = contenders.join_next().await {
            assert_eq!(result.unwrap().unwrap(), second);
        }
        assert_ne!(first.dialogue_id, second.dialogue_id);
        assert_eq!((first.receipt.ordinal, second.receipt.ordinal), (1, 2));
        let original = journal.load_communication(&agent).await.unwrap().unwrap();
        assert_eq!(
            (
                original.revision,
                original.next_ordinal,
                original.receipts.len(),
                original.pending.len()
            ),
            (2, 2, 2, 2)
        );
        for changed in [
            binding(other, "correlation", 1),
            binding(mode, "different", 1),
            binding(mode, "correlation", 2),
        ] {
            assert!(admit(&session, "one", changed).await.is_err());
        }
        for (speaker, body, proof) in [
            ("speaker", "body ", 7),
            ("speaker", "body", 8),
            ("other", "body", 7),
        ] {
            assert!(
                session
                    .enqueue_authenticated_external_bound(
                        "one".into(),
                        speaker.into(),
                        body.into(),
                        ExternalCredentialIncarnation::new([proof; 32]),
                        input.clone()
                    )
                    .await
                    .is_err()
            );
        }
        assert!(
            session
                .enqueue_authenticated_external(
                    "one".into(),
                    "speaker".into(),
                    "body".into(),
                    ExternalCredentialIncarnation::new([7; 32])
                )
                .await
                .is_err()
        );
        assert_eq!(
            journal.load_communication(&agent).await.unwrap().unwrap(),
            original
        );
        {
            let _guard = session.inner.communication.transaction.lock().await;
            session
                .inner
                .acknowledge_carrier_run_locked(&["one".into(), "two".into()])
                .await
                .unwrap();
        }
        let consumed = journal.load_communication(&agent).await.unwrap().unwrap();
        assert!(consumed.pending.is_empty());
        assert_eq!(consumed.revision, 3);
        let restored = crate::Session::restore(builder().journal(journal.clone()), before)
            .await
            .unwrap();
        restored.inner.inbox.state.lock().unwrap().paused = true;
        let replay = admit(&restored, "one", input.clone()).await.unwrap();
        assert_eq!(replay.dialogue_id, first.dialogue_id);
        assert_eq!(replay.receipt.status, DeliveryStatus::Consumed);
        assert_eq!(replay.receipt.ordinal, first.receipt.ordinal);
        assert!(
            admit(&restored, "one", binding(mode, "correlation", 2))
                .await
                .is_err()
        );
        assert_eq!(
            journal.load_communication(&agent).await.unwrap().unwrap(),
            consumed
        );
        assert!(!restored.inner.inbox.state.lock().unwrap().ready());
        assert_eq!(
            serde_json::to_vec(&restored.inner.context_snapshot().unwrap()).unwrap(),
            serde_json::to_vec(&session.inner.context_snapshot().unwrap()).unwrap()
        );
    }
}

#[tokio::test]
async fn stale_writer_resolves_an_independently_allocated_winner_without_dispatch() {
    let journal = MemoryJournal::new();
    let winner = builder().journal(journal.clone()).build().unwrap();
    winner.inner.inbox.state.lock().unwrap().paused = true;
    winner
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "speaker".into(),
        }])
        .await
        .unwrap();
    let checkpoint = winner.checkpoint().await.unwrap();
    let other = crate::Session::restore(builder().journal(journal.clone()), checkpoint)
        .await
        .unwrap();
    other.inner.inbox.state.lock().unwrap().paused = true;
    other.inner.restore_communication_inbox().await.unwrap();
    let input = binding(ExternalOperationMode::Explicit, "correlation", 1);
    admit(&winner, "predecessor", input.clone()).await.unwrap();
    let original = admit(&winner, "op", input.clone()).await.unwrap();
    let agent = winner.communication_identity().unwrap().agent_id;
    let durable = journal.load_communication(&agent).await.unwrap();
    assert_eq!(admit(&other, "op", input).await.unwrap(), original);
    assert!(
        admit(
            &other,
            "op",
            binding(ExternalOperationMode::Explicit, "correlation", 2)
        )
        .await
        .is_err()
    );
    assert!(
        other
            .state()
            .communication
            .unwrap()
            .inbox
            .pending
            .is_empty()
    );
    assert!(!other.inner.inbox.state.lock().unwrap().ready());
    assert_eq!(journal.load_communication(&agent).await.unwrap(), durable);
}

#[tokio::test]
async fn aliasless_proof_consumes_without_minting_a_reply_binding_in_a_mixed_turn() {
    use crate::admission::inbox::IdleCarrier;
    use crate::state::communication::inbox::DurableInbox;
    let session = builder().journal(MemoryJournal::new()).build().unwrap();
    session.inner.inbox.state.lock().unwrap().paused = true;
    session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "speaker".into(),
        }])
        .await
        .unwrap();
    let proof = ExternalCredentialIncarnation::new([7; 32]);
    session
        .enqueue_authenticated_external(
            "old".into(),
            "speaker".into(),
            "body".into(),
            proof.clone(),
        )
        .await
        .unwrap();
    let current = admit(
        &session,
        "current",
        binding(ExternalOperationMode::Derived, "id", 1),
    )
    .await
    .unwrap();
    let preview = session.state_handle().preview();
    let mut wire = serde_json::to_value(&session.state().communication.unwrap().inbox).unwrap();
    wire["receipts"][0]["dialogue"]
        .as_object_mut()
        .unwrap()
        .remove("alias");
    let queue: DurableInbox = serde_json::from_value(wire).unwrap();
    queue.validate().unwrap();
    let run = queue
        .pending
        .iter()
        .cloned()
        .map(IdleCarrier::Accepted)
        .collect::<Vec<_>>();
    preview.update(|snapshot| {
        snapshot.communication.as_mut().unwrap().inbox = queue;
        snapshot.last_turn_id = 1;
    });
    session
        .inner
        .stage_carrier_run(&preview, &run, 1, true)
        .unwrap();
    preview.with_snapshot(|snapshot| {
        let rows = snapshot.external_consumption_witness().unwrap();
        assert_eq!(rows.len(), 2);
        let older = rows[0]
            .authenticated_external_operation("speaker", &proof)
            .unwrap()
            .unwrap();
        assert_eq!(older.receipt.status, DeliveryStatus::Consumed);
        assert!(older.dialogue.is_none());
        assert_eq!(snapshot.active_external_dialogues.len(), 1);
        assert_eq!(
            snapshot.active_external_dialogues[0].alias,
            current.dialogue_id
        );
    });
}
