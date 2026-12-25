use super::*;
use crate::ir::{Digest32, InboxPort, OwnerScope};
use std::sync::atomic::Ordering::Relaxed;

fn fixture() -> (Arc<MemoryStorageInstance>, RuntimeJournalBackend, AgentId) {
    let memory = Arc::new(MemoryStorageInstance::with_default_frame_cap("fixture"));
    memory
        .ensure_ephemeral_session(SessionScope {
            owner: "owner".into(),
            root_session: "session".into(),
            session_id: "session".into(),
            parent_session: None,
            project_id: None,
        })
        .unwrap();
    let journal = RuntimeJournalBackend::new(memory.clone(), "owner", "session");
    (
        memory,
        journal,
        AgentId::try_from("agt_0123456789abcdef".to_owned()).unwrap(),
    )
}

fn queue(depth: u64) -> DurableInbox {
    let mut queue = dialogue_inbox();
    let plain = inbox();
    for ordinal in 2..=depth {
        let mut carrier = plain.pending[0].clone();
        carrier.operation_id = format!("message-{ordinal}");
        carrier.ordinal = ordinal;
        let mut receipt = plain.receipts[0].clone();
        receipt.receipt.operation_id = carrier.operation_id.clone();
        receipt.receipt.ordinal = ordinal;
        queue.receipts.push(receipt);
        queue.pending.push(carrier);
    }
    queue.next_ordinal = depth;
    queue.validate().unwrap();
    queue
}

fn envelope(inbox: DurableInbox, agent: &AgentId) -> CreatorEnvelope {
    let mut recover = selected_consumption(inbox, agent);
    recover.state.session_kind = Some(microcrab_session::SessionKind::Interactive);
    CreatorEnvelope {
        session_id: "session".into(),
        recover,
        request_head: None,
        model_selection: None,
        route_witness: None,
        navigation_boundary: Some(microcrab_session::NavigationBoundary::InterTurn),
    }
}

async fn persist(
    journal: &RuntimeJournalBackend,
    agent: &AgentId,
    inbox: &DurableInbox,
) -> StoredInbox {
    let stored = StoredInbox {
        session_id: "session".into(),
        agent_id: agent.clone(),
        inbox: inbox.clone(),
    };
    journal
        .apply_inbox_batch(&InboxBatch::from_diff(None, &stored).unwrap().unwrap())
        .await
        .unwrap();
    stored
}

fn counts(memory: &MemoryStorageInstance) -> [usize; 3] {
    let reads = &memory.reads;
    [
        reads.messages.load(Relaxed),
        reads.listings.load(Relaxed),
        reads.contents.load(Relaxed),
    ]
}

#[tokio::test]
async fn selected_scope_and_exact_lookup_do_not_thaw_list_or_fetch_carriers_at_any_depth() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SelectedInbox>();
    for depth in [1, 100, 10_000] {
        let (memory, journal, agent) = fixture();
        let inbox = queue(depth);
        persist(&journal, &agent, &inbox).await;
        let cursor = journal
            .commit(None, envelope(inbox.clone(), &agent))
            .await
            .unwrap();
        let node = Digest32::from_hex(&cursor.checkpoint_id).unwrap();
        let [messages, lists, contents] = counts(&memory);
        let selected = read_selected_inbox(memory.clone(), "owner", "session", node)
            .await
            .unwrap()
            .unwrap();
        assert!(selected.is_persistent_root());
        assert_eq!(selected.agent_id(), &agent);
        assert_eq!(counts(&memory), [messages, lists, contents + 1]);
        let target = inbox.receipts.last().unwrap();
        let observed = selected
            .read_operation(&target.receipt.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed, *target);
        assert_eq!(counts(&memory), [messages + 1, lists, contents + 1]);
        assert!(selected.read_operation("missing").await.unwrap().is_none());
        assert_eq!(counts(&memory), [messages + 2, lists, contents + 1]);
        assert!(
            selected
                .read_dialogue("not-an-alias")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(counts(&memory), [messages + 2, lists, contents + 1]);
        let start = std::time::Instant::now();
        let row = selected
            .read_dialogue(DIALOGUE_ALIAS)
            .await
            .unwrap()
            .unwrap();
        eprintln!(
            "alias resolution at depth {depth} took {:?}",
            start.elapsed()
        );
        assert_eq!(counts(&memory), [messages + 2, lists + 1, contents + 1]);
        assert_eq!(row, inbox.receipts[0]);
        assert_eq!(
            selected
                .read_operation(&row.receipt.operation_id)
                .await
                .unwrap()
                .unwrap(),
            row
        );
        assert_eq!(counts(&memory), [messages + 3, lists + 1, contents + 1]);
        assert!(
            read_selected_inbox(memory.clone(), "another-owner", "session", node)
                .await
                .is_err()
        );
        assert!(
            read_selected_inbox(memory.clone(), "owner", "another-session", node)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn consumption_before_ack_and_after_carrier_clear_keeps_the_same_verified_admission() {
    let proof = ExternalCredentialIncarnation::new([7; 32]);
    for aliases in [true, false] {
        let (memory, journal, agent) = fixture();
        let mut value = serde_json::to_value(dialogue_inbox()).unwrap();
        if !aliases {
            value["receipts"][0]["dialogue"]
                .as_object_mut()
                .unwrap()
                .remove("alias");
        }
        let mut queue: DurableInbox = serde_json::from_value(value).unwrap();
        queue.validate().unwrap();
        let original = persist(&journal, &agent, &queue).await;
        let cursor = journal
            .commit(None, envelope(queue.clone(), &agent))
            .await
            .unwrap();
        let first = Digest32::from_hex(&cursor.checkpoint_id).unwrap();
        let selected = read_selected_inbox(memory.clone(), "owner", "session", first)
            .await
            .unwrap()
            .unwrap();
        let queued = selected.read_operation("accepted").await.unwrap().unwrap();
        let prior = queued
            .authenticated_external_operation("speaker", &proof)
            .unwrap()
            .unwrap();
        assert_eq!(prior.dialogue.is_some(), aliases);
        assert!(prior.binding.is_none());
        assert_eq!(prior.receipt.status, DeliveryStatus::Queued);
        queue.pending.clear();
        queue.receipts[0].receipt.status = DeliveryStatus::Consumed;
        let consumed = journal
            .commit(Some(cursor), envelope(queue.clone(), &agent))
            .await
            .unwrap();
        let node = Digest32::from_hex(&consumed.checkpoint_id).unwrap();
        let selected = read_selected_inbox(memory.clone(), "owner", "session", node)
            .await
            .unwrap()
            .unwrap();
        let observed = selected.read_operation("accepted").await.unwrap().unwrap();
        assert_eq!(observed.receipt.status, DeliveryStatus::Consumed);
        assert!(observed.same_admission(&queued));
        let owner = OwnerScope::new("owner").unwrap();
        let before = memory
            .get_message(&owner, "session", "accepted")
            .await
            .unwrap()
            .unwrap();
        assert!(before.carrier.is_some());
        queue.revision += 1;
        let next = StoredInbox {
            inbox: queue,
            ..original.clone()
        };
        journal
            .apply_inbox_batch(
                &InboxBatch::from_diff(Some(&original), &next)
                    .unwrap()
                    .unwrap(),
            )
            .await
            .unwrap();
        let after = memory
            .get_message(&owner, "session", "accepted")
            .await
            .unwrap()
            .unwrap();
        assert!(after.carrier.is_none());
        assert_eq!(before.dialogue_bytes, after.dialogue_bytes);
        assert_eq!(before.input_hash, after.input_hash);
        assert_eq!(before.receipt_seq, after.receipt_seq);
        let earlier = read_selected_inbox(memory.clone(), "owner", "session", first)
            .await
            .unwrap()
            .unwrap();
        let retained = earlier.read_operation("accepted").await.unwrap().unwrap();
        assert_eq!(retained, observed);
        assert_eq!(
            retained
                .authenticated_external_operation("speaker", &proof)
                .unwrap()
                .unwrap()
                .dialogue,
            prior.dialogue
        );
        assert!(
            retained
                .authenticated_external_operation(
                    "speaker",
                    &ExternalCredentialIncarnation::new([8; 32])
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            earlier
                .read_dialogue(DIALOGUE_ALIAS)
                .await
                .unwrap()
                .is_some(),
            aliases
        );
    }
}

#[tokio::test]
async fn independent_selected_consumption_with_different_witness_fails_closed() {
    let (memory, journal, agent) = fixture();
    let mut queue = dialogue_inbox();
    persist(&journal, &agent, &queue).await;
    queue.receipts[0].receipt.status = DeliveryStatus::Consumed;
    queue.pending.clear();
    queue.receipts[0].digest = "0".repeat(64);
    let committed = journal.commit(None, envelope(queue, &agent)).await.unwrap();
    let selected = read_selected_inbox(
        memory,
        "owner",
        "session",
        Digest32::from_hex(&committed.checkpoint_id).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    for result in [
        selected.read_operation("accepted").await,
        selected.read_dialogue(DIALOGUE_ALIAS).await,
    ] {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("consumption witness mismatch")
        );
    }
}

#[tokio::test]
async fn legacy_without_communication_has_no_selected_inbox() {
    let (memory, journal, agent) = fixture();
    let mut legacy = envelope(DurableInbox::default(), &agent);
    legacy.recover.state.communication = None;
    let committed = journal.commit(None, legacy).await.unwrap();
    let selected = read_selected_inbox(
        memory,
        "owner",
        "session",
        Digest32::from_hex(&committed.checkpoint_id).unwrap(),
    )
    .await
    .unwrap();
    assert!(selected.is_none());
}

#[tokio::test]
async fn stale_multirow_consumption_uses_the_exact_turn_witness_before_ack() {
    for has_alias in [true, false] {
        let (memory, journal, agent) = fixture();
        let mut queue = queue(100);
        if !has_alias {
            let mut value = serde_json::to_value(&queue).unwrap();
            value["receipts"][0]["dialogue"]
                .as_object_mut()
                .unwrap()
                .remove("alias");
            queue = serde_json::from_value(value).unwrap();
        }
        persist(&journal, &agent, &queue).await;
        queue.pending.remove(0);
        queue.receipts[0].receipt.status = DeliveryStatus::Consumed;
        let mut checkpoint = envelope(queue.clone(), &agent);
        let mut wire = serde_json::to_value(&checkpoint.recover.state).unwrap();
        wire["last_turn_id"] = serde_json::json!(1);
        wire["dialogue_turn"] = serde_json::json!({
            "agent_id":agent,
            "epoch":checkpoint.recover.state.epoch_id,
            "turn":{"id":"00abc000-0000-4000-8000-0000000000ab","number":1},
            "admissions":[queue.receipts[0].clone()],
            "reply_store":has_alias,
        });
        checkpoint.recover.state = serde_json::from_value(wire).unwrap();
        let cursor = journal.commit(None, checkpoint).await.unwrap();
        let [messages, lists, contents] = counts(&memory);
        let selected = read_selected_inbox(
            memory.clone(),
            "owner",
            "session",
            Digest32::from_hex(&cursor.checkpoint_id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            selected.read_operation("accepted").await.unwrap().unwrap(),
            queue.receipts[0]
        );
        assert_eq!(
            selected.read_operation("message-2").await.unwrap().unwrap(),
            queue.receipts[1]
        );
        assert_eq!(counts(&memory), [messages + 2, lists, contents + 1]);
    }
}

#[tokio::test]
async fn unproved_legacy_consumption_keeps_the_key_occupied_and_invisible_before_ack() {
    let (memory, journal, agent) = fixture();
    let mut queue = queue(2);
    queue.receipts[0] = inbox().receipts.remove(0);
    persist(&journal, &agent, &queue).await;
    queue.pending.remove(0);
    queue.receipts[0].receipt.status = DeliveryStatus::Consumed;
    let cursor = journal.commit(None, envelope(queue, &agent)).await.unwrap();
    let selected = read_selected_inbox(
        memory,
        "owner",
        "session",
        Digest32::from_hex(&cursor.checkpoint_id).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let occupied = selected.read_operation("accepted").await.unwrap().unwrap();
    assert_eq!(occupied.receipt.status, DeliveryStatus::Queued);
    assert!(
        occupied
            .authenticated_external_operation(
                "speaker",
                &ExternalCredentialIncarnation::new([7; 32])
            )
            .unwrap()
            .is_none()
    );
    assert!(
        selected
            .read_dialogue(DIALOGUE_ALIAS)
            .await
            .unwrap()
            .is_none()
    );
}
