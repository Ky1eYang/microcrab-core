use super::*;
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
