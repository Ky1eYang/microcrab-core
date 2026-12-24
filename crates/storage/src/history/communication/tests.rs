use super::*;
use microcrab_session::state::communication::{
    AgentId,
    inbox::{AcceptedCarrier, DeliveryStatus, DurableInbox, ExternalCredentialIncarnation},
};
fn inbox() -> DurableInbox {
    let carrier: AcceptedCarrier = serde_json::from_value(serde_json::json!({"operation_id":"accepted","ordinal":1,"body":"body","source":{"external":{"identity":"speaker"}},"speaker":{"identity":"speaker"}})).unwrap();
    use sha2::{Digest, Sha256};
    let digest = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&(
                &carrier.source,
                &carrier.body,
                &carrier.correspondent,
                &carrier.speaker
            ))
            .unwrap()
        )
    );
    serde_json::from_value(serde_json::json!({
        "revision": 1,
        "next_ordinal": 1,
        "pending": [carrier],
        "receipts": [{
            "receipt": {"operation_id":"accepted", "ordinal":1, "status":"queued"},
            "digest": digest
        }]
    }))
    .unwrap()
}
fn selected_consumption(inbox: DurableInbox, agent_id: &AgentId) -> Recover {
    use microcrab_session::{Limits, SessionState, context::Context};
    let limits = Limits::default();
    let context = Context::new("system".into(), vec![], limits.max_context_bytes).unwrap();
    let mut state = SessionState::new(limits);
    state.communication = Some(
        serde_json::from_value(serde_json::json!({
            "identity": {
                "agent_id": agent_id,
                "depth": 0,
                "interaction": "persistent",
                "lineage": "lineage"
            },
            "inbox": inbox
        }))
        .unwrap(),
    );
    Recover {
        state,
        context: context.snapshot().unwrap(),
        continuation: None,
        workspace: None,
        cache_report: None,
        agent: None,
        prompt_config: None,
    }
}
#[test]
fn inspected_consumption_requires_exact_digest_and_ordinal() {
    let id = AgentId::try_from("agt_0123456789abcdef".to_owned()).unwrap();
    let stored = StoredInbox {
        session_id: "session".into(),
        agent_id: id.clone(),
        inbox: inbox(),
    };
    let mut consumed = stored.inbox.clone();
    consumed.pending.clear();
    consumed.receipts[0].receipt.status = DeliveryStatus::Consumed;
    let selected = selected_consumption(consumed.clone(), &id);
    let inspected = reconcile_inspected(stored.clone(), "session", &id, Some(&selected)).unwrap();
    assert!(inspected.pending.is_empty());
    assert_eq!(
        inspected.receipts[0].receipt.status,
        DeliveryStatus::Consumed
    );

    let mut wrong_digest = consumed.clone();
    wrong_digest.receipts[0].digest = "0".repeat(64);
    let mut wrong_ordinal = consumed;
    wrong_ordinal.next_ordinal = 2;
    wrong_ordinal.receipts[0].receipt.ordinal = 2;
    for conflicting in [wrong_digest, wrong_ordinal] {
        conflicting.validate().unwrap();
        let selected = selected_consumption(conflicting, &id);
        let error = reconcile_inspected(stored.clone(), "session", &id, Some(&selected))
            .expect_err("conflicting selected consumption must not report a receipt");
        assert!(error.to_string().contains("consumption witness mismatch"));
    }
}
const DIALOGUE_ID: &str = "0123abcd-0000-4000-8000-000000000001";
const DIALOGUE_ALIAS: &str = "0123abcd";

fn dialogue_inbox() -> DurableInbox {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"microcrab/external-dialogue-incarnation/v1\0");
    digest.update(uuid::Uuid::parse_str(DIALOGUE_ID).unwrap().as_bytes());
    digest.update([7; 32]);
    let mut value = serde_json::to_value(inbox()).unwrap();
    value["receipts"][0]["dialogue"] = serde_json::json!({
        "canonical_id": DIALOGUE_ID,
        "alias": DIALOGUE_ALIAS,
        "identity": "speaker",
        "incarnation_witness": format!("{:x}", digest.finalize()),
    });
    let result: DurableInbox = serde_json::from_value(value).unwrap();
    result.validate().unwrap();
    result
}

fn assert_dialogue(inbox: &DurableInbox, status: DeliveryStatus) {
    assert!(inbox.receipt("accepted").is_none());
    let proof = ExternalCredentialIncarnation::new([7; 32]);
    let public = inbox
        .authenticated_external_receipt("accepted", "speaker", &proof)
        .unwrap()
        .unwrap();
    assert_eq!(public.dialogue_id, DIALOGUE_ALIAS);
    assert_eq!(public.receipt.status, status);
    assert!(
        inbox
            .authenticated_external_receipt("accepted", "other", &proof)
            .unwrap()
            .is_none()
    );
    assert!(
        inbox
            .authenticated_external_receipt(
                "accepted",
                "speaker",
                &ExternalCredentialIncarnation::new([8; 32])
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn dialogue_inspection_rejects_conflicting_selected_admission() {
    let id = AgentId::try_from("agt_0123456789abcdef".to_owned()).unwrap();
    let stored = StoredInbox {
        session_id: "session".into(),
        agent_id: id.clone(),
        inbox: dialogue_inbox(),
    };
    let mut consumed = stored.inbox.clone();
    consumed.pending.clear();
    consumed.receipts[0].receipt.status = DeliveryStatus::Consumed;
    let selected = selected_consumption(consumed.clone(), &id);
    let reconciled = reconcile_inspected(stored.clone(), "session", &id, Some(&selected)).unwrap();
    assert!(reconciled.pending.is_empty());
    assert_dialogue(&reconciled, DeliveryStatus::Consumed);
    let mut legacy = inbox();
    legacy.pending.clear();
    legacy.receipts[0].receipt.status = DeliveryStatus::Consumed;
    let selected = selected_consumption(legacy, &id);
    assert!(reconcile_inspected(stored, "session", &id, Some(&selected)).is_err());
}

#[test]
fn dialogue_records_cross_4096_and_4mib_sidecar_ceilings() {
    const PENDING_FIXTURE_COUNT: usize = 129;
    use sha2::{Digest, Sha256};
    let id = AgentId::try_from("agt_0123456789abcdef".to_owned()).unwrap();
    let identity = "a".repeat(64);
    let body = format!("a{}", "\0".repeat(1023));
    let source = serde_json::json!({"external":{"identity":identity}});
    let speaker = serde_json::json!({"identity":identity});
    let digest = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(&source, &body, None::<()>, &speaker)).unwrap())
    );
    let mut pending = Vec::new();
    let mut receipts = Vec::new();
    let total_receipts = 7_500usize;
    for ordinal in 1..=total_receipts {
        let operation = format!("{}{ordinal:04x}", "\"".repeat(124));
        let queued = ordinal > total_receipts - PENDING_FIXTURE_COUNT;
        if queued {
            pending.push(serde_json::json!({
                "operation_id": operation, "ordinal": ordinal, "body": body,
                "source": source, "speaker": speaker,
            }));
        }
        receipts.push(serde_json::json!({
            "receipt": {"operation_id":operation, "ordinal": ordinal,
                "status": if queued {"queued"} else {"consumed"}},
            "digest": digest,
            "dialogue": {
                "canonical_id": format!("{ordinal:08x}-0000-4000-8000-000000000000"),
                "alias": format!("{ordinal:08x}"),
                "identity": identity,
                "incarnation_witness": "a".repeat(64),
            }
        }));
    }
    let stored = StoredInbox {
        session_id: "session".into(),
        agent_id: id.clone(),
        inbox: serde_json::from_value(serde_json::json!({
            "revision": total_receipts, "next_ordinal": total_receipts,
            "pending": pending, "receipts": receipts,
        }))
        .unwrap(),
    };
    assert!(serde_json::to_vec(&stored).unwrap().len() > 4 * 1024 * 1024);
    stored.validate("session", &id).unwrap();
}
