//! Exercise Creator against `AuditHandle` over `MemoryStorageInstance`.
use super::*;
use microcrab_storage::audit::AuditHandle;
use serde_json::{Value, json};

mod evidence;
mod response_wire;
mod selection;
mod timing;
mod tool_results;
mod turn_usage;

pub(crate) fn test_source() -> AuditHandle {
    AuditHandle::ephemeral("audit-test")
}

async fn recording(retention: Retention) -> (AuditHandle, Recorder) {
    let source = test_source();
    let recorder = Recorder::open(
        source.clone(),
        RecorderOptions {
            retention,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (source, recorder)
}

fn selector() -> AuditQuery {
    AuditQuery {
        epoch: 2,
        turn: Some(3),
        round: Some(1),
        request_hash: None,
        history_head: None,
        subagent: None,
        call_id: None,
        tool_call_id: None,
    }
}
fn effective(call: &str, parent: Option<String>) -> EffectiveRequest {
    EffectiveRequest {
        call_id: call.into(),
        epoch: 2,
        turn: Some(3),
        round: Some(1),
        parent_request: parent,
        history_head: None,
        subagent: None,
        request_body: "effective-only-secret".into(),
    }
}
async fn send(recorder: &mut Recorder, call: &str, wire: &str) {
    recorder
        .publish(json!({"event":"request_prepared","call_id":call,"sent_request":wire}))
        .await
        .unwrap();
}
