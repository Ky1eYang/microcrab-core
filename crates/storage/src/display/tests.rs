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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    version: u32,
    scope: DisplayScope,
    sequence: u64,
    hash: Option<String>,
}

impl Head {
    fn empty(scope: DisplayScope) -> Self {
        Self {
            version: 1,
            scope,
            sequence: 0,
            hash: None,
        }
    }
}

fn page_bounds(head: &Head, after: u64, high: Option<u64>, limit: usize) -> Result<u64, Error> {
    let high = high.unwrap_or(head.sequence);
    if limit == 0 || after > high || high > head.sequence {
        return Err(failure("invalid display page cursor"));
    }
    Ok(high)
}

#[test]
fn rejected_display_scope_keeps_closed_cause_without_private_identifiers() {
    let error = DisplayScope::new("private-storage-secret", "", "session")
        .validate()
        .unwrap_err();
    assert_eq!(error.public_reason(), Some("invalid display scope"));
    assert!(!format!("{error:?}").contains("private-storage-secret"));
    let head = Head::empty(DisplayScope::new("owner", "root", "session"));
    let error = page_bounds(&head, 0, None, 0).unwrap_err();
    assert_eq!(error.public_reason(), Some("invalid display page cursor"));
}
