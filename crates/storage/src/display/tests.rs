use super::*;

#[tokio::test]
async fn display_append_batch_and_checkpoint_graph_at_match_full_replay() {
    let memory = MemoryStorageInstance::ephemeral_session("s1").unwrap();
    let archive = DisplayArchive::new(memory, DisplayScope::new("ephemeral", "s1", "s1"));
    let mut writer = archive.open().await.unwrap();
    let mut batch = Vec::new();
    let mut scratch = writer.graph().clone();
    for seq in 1..=5u64 {
        let mut rec = ArchiveRecord {
            sequence: seq,
            attempt_id: "a1".into(),
            event: serde_json::json!({
                "phase": "reasoning_delta",
                "display_graph_version": 1,
                "text": format!("chunk-{seq}"),
                "stream_offset": (seq - 1) * 7,
            }),
        };
        scratch.decorate(&mut rec, seq).unwrap();
        scratch.apply(&rec).unwrap();
        batch.push(rec);
    }
    writer.append_batch(0, &batch).await.unwrap();
    let reopened = archive.graph_at(None).await.unwrap().unwrap();
    assert_eq!(reopened.high_water, 5);
    assert_eq!(reopened.selected_head, scratch.selected_head);
    assert_eq!(
        reopened
            .open_offsets()
            .unwrap()
            .get("a1")
            .and_then(|m| m.get("reasoning")),
        Some(&35)
    );
    let page = archive.query(0, Some(5), 10).await.unwrap().unwrap();
    assert_eq!(page.records.len(), 5);
    assert_eq!(page.records[4].event["text"], "chunk-5");
}
use serde_json::json;

#[path = "graph_tests.rs"]
mod graph_tests;

fn record(sequence: u64, attempt: &str, body: &str) -> ArchiveRecord {
    ArchiveRecord {
        sequence,
        attempt_id: attempt.into(),
        event: json!({"phase":"reasoning_delta","text":body}),
    }
}

#[test]
fn rejected_display_scope_keeps_closed_cause_without_private_identifiers() {
    let error = DisplayScope::new("private-storage-secret", "", "session")
        .validate()
        .unwrap_err();
    assert_eq!(error.public_reason(), Some("invalid display scope"));
    assert!(!format!("{error:?}").contains("private-storage-secret"));
}
