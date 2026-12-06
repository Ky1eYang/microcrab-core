//! Causal scope ownership at the actual NativeAuditor admission/publication boundary.
use super::*;
use microcrab_auditor::{AuditOutcome, EmptyVariableView, HookPayload};
use serde_json::Value;

const WIRE: &str = r#"{"messages":[{"role":"user","content":"fixture"}]}"#;

async fn prepare(auditor: &NativeAuditor, call: &str, epoch: u64, helper: Option<&str>) -> String {
    auditor
        .intervene(
            Moment::RequestPrepared,
            HookContext {
                epoch,
                turn: Some(1),
                round: Some(1),
                call_id: Some(call.into()),
                request_body: Some(WIRE),
                max_request_bytes: Some(65536),
                variables: &EmptyVariableView,
                payload: Default::default(),
                subagent: helper.map(str::to_owned),
            },
        )
        .await
        .unwrap();
    auditor.request_head(call).unwrap()
}
fn sent(auditor: &NativeAuditor, call: &str, epoch: u64, helper: Option<&str>) {
    auditor.publish(
        Moment::RequestPrepared,
        AuditBody {
            epoch,
            call_id: Some(call.into()),
            subagent: helper.map(str::to_owned),
            sent_request: Some(WIRE.into()),
            ..Default::default()
        },
    );
    auditor.publish(
        Moment::RoundCompleted,
        AuditBody {
            epoch,
            call_id: Some(call.into()),
            subagent: helper.map(str::to_owned),
            outcome: Some(AuditOutcome::Accepted),
            ..Default::default()
        },
    );
}
async fn request(auditor: &NativeAuditor, call: &str, epoch: u64, helper: Option<&str>) -> String {
    let identity = prepare(auditor, call, epoch, helper).await;
    sent(auditor, call, epoch, helper);
    identity
}
fn effective(directory: &Path) -> HashMap<String, Value> {
    let recorder = Recorder::open(directory, RecorderOptions::default()).unwrap();
    recorder
        .rows()
        .unwrap()
        .into_iter()
        .filter_map(|row| {
            (row["data"]["kind"] == "effective").then(|| {
                (
                    row["sha256"].as_str().unwrap().to_owned(),
                    row["data"].clone(),
                )
            })
        })
        .collect()
}
fn parent(rows: &HashMap<String, Value>, id: &str) -> Option<String> {
    rows[id]["parent_request"].as_str().map(str::to_owned)
}

#[tokio::test]
async fn protected_attempts_link_metadata_and_authored_stage_without_retaining_wire() {
    let directory = tempfile::tempdir().unwrap();
    let history = "a".repeat(64);
    let anchor = Arc::new(Mutex::new(AuditAnchor {
        history_head: Some(history.clone()),
        ..Default::default()
    }));
    let mut sources = vec![microcrab_storage::audit::AuditSource::File(
        directory.path().to_path_buf(),
    )];
    #[cfg(feature = "storage-sqlite")]
    sources.push(microcrab_storage::audit::AuditSource::Sqlite {
        database: directory.path().join("fixture.sqlite"),
        scope: microcrab_storage::audit::AuditScope::new("owner", "root", "root"),
    });
    for source in sources.drain(..) {
        anchor.lock().unwrap().request_head = None;
        let options = RecorderOptions::default();
        let auditor = NativeAuditor::open_source_with_observer(
            source.clone(),
            anchor.clone(),
            options.clone(),
            None,
        )
        .await
        .unwrap();
        let tools = vec![microcrab_protocol::ToolDefinition {
            attachment_types: Vec::new(),
            name: "view_image".into(),
            description: "Frozen image definition".into(),
            parameters: serde_json::json!({"type":"object"}),
        }];
        let mut identities = Vec::new();
        for (round, call) in [(1, "first"), (2, "continuation"), (3, "later")] {
            auditor
                .intervene(
                    Moment::RequestPrepared,
                    HookContext {
                        epoch: 2,
                        turn: Some(8),
                        round: Some(round),
                        subagent: None,
                        call_id: Some(call.into()),
                        request_body: Some("must never persist"),
                        max_request_bytes: None,
                        variables: &EmptyVariableView,
                        payload: HookPayload::ProtectedRequest {
                            tools: tools.clone(),
                            tool_result_ids: if round > 1 {
                                vec!["image-call".into()]
                            } else {
                                vec![]
                            },
                        },
                    },
                )
                .await
                .unwrap();
            let request = auditor.request_head(call).unwrap();
            auditor.publish(
                Moment::RequestPrepared,
                AuditBody {
                    epoch: 2,
                    turn_id: Some(8),
                    round: Some(round),
                    call_id: Some(call.into()),
                    started_at_unix_ms: Some(100 + round),
                    ..Default::default()
                },
            );
            assert_eq!(anchor.lock().unwrap().request_head.as_ref(), Some(&request));
            auditor.publish(
                Moment::RoundCompleted,
                AuditBody {
                    epoch: 2,
                    turn_id: Some(8),
                    round: Some(round),
                    call_id: Some(call.into()),
                    outcome: Some(AuditOutcome::Accepted),
                    protected_tool_call_ids: Some(if round == 1 {
                        vec!["image-call".into()]
                    } else {
                        vec![]
                    }),
                    ..Default::default()
                },
            );
            identities.push(request);
            if round == 1 {
                auditor.publish(
                    Moment::ToolCall,
                    AuditBody {
                        epoch: 2,
                        turn_id: Some(8),
                        round: Some(1),
                        tool_call_id: Some("image-call".into()),
                        tool_execution_id: Some(5),
                        started_at_unix_ms: Some(105),
                        payload: HookPayload::ToolCall {
                            name: "reference".into(),
                            arguments: serde_json::json!({"action":"expand","ids":["ref_1"]}),
                        },
                        ..Default::default()
                    },
                );
            }
        }
        auditor.close().await.unwrap();
        let query = |selector: &super::super::AuditQuery| {
            super::super::query_selected_with_ancestry(
                &source,
                selector,
                identities.last().map(String::as_str),
                Some(&history),
                std::slice::from_ref(&history),
            )
            .unwrap()
        };
        use super::super::{AuditQuery, AuditStatus};
        let schema = AuditQuery {
            epoch: 2,
            turn: None,
            round: None,
            call_id: Some("first".into()),
            request_hash: None,
            history_head: None,
            subagent: None,
            tool_call_id: None,
        };
        let projected = query(&schema);
        let attempt = &projected.attempts[0];
        assert_eq!(attempt.status, AuditStatus::Omitted);
        assert_eq!(attempt.request_hash, identities[0]);
        assert_eq!(
            attempt.frozen_tools.as_ref().unwrap()[0]["name"],
            "view_image"
        );
        assert_eq!(
            attempt.protected_tool_call_ids.as_ref().unwrap(),
            &serde_json::json!(["image-call"])
        );
        assert!(
            attempt.tools.is_none() && attempt.sent_request.is_none() && attempt.delta.is_none()
        );
        let recorder = Recorder::open_source(source, options).unwrap();
        let bytes = serde_json::to_string(&recorder.rows().unwrap()).unwrap();
        assert!(!bytes.contains("must never persist"));
    }
}

#[tokio::test]
async fn native_writer_preserves_multiframe_wire_and_identity_on_reopen() {
    use super::super::{AuditQuery, query};
    use microcrab_storage::audit::AuditSource;
    use std::io::Read;

    let temp = tempfile::tempdir().unwrap();
    let file = AuditSource::from(temp.path());
    #[cfg(feature = "storage-sqlite")]
    let sources = [
        file,
        AuditSource::Sqlite {
            database: temp.path().join("audit.sqlite"),
            scope: microcrab_storage::audit::AuditScope::new("owner", "root", "root"),
        },
    ];
    #[cfg(not(feature = "storage-sqlite"))]
    let sources = [file];
    let wire =
        serde_json::json!({"messages":[{"role":"user","content":"🦀escaped\n".repeat(250)}]})
            .to_string();
    let response = format!(
        "data: {}\r\n\r\n",
        serde_json::json!({"text":"🦀received".repeat(500)})
    );
    let mut canonical = None;
    for source in sources {
        let anchor = Arc::new(Mutex::new(AuditAnchor::default()));
        let auditor = NativeAuditor::open_source_with_observer(
            source.clone(),
            anchor.clone(),
            RecorderOptions {
                max_frame_bytes: 2048,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        let call = "large-exact-wire";
        auditor
            .intervene(
                Moment::RequestPrepared,
                HookContext {
                    epoch: 0,
                    turn: Some(3),
                    round: Some(1),
                    call_id: Some(call.into()),
                    request_body: Some(&wire),
                    max_request_bytes: None,
                    variables: &EmptyVariableView,
                    payload: Default::default(),
                    subagent: None,
                },
            )
            .await
            .unwrap();
        let identity = auditor.request_head(call).unwrap();
        auditor.publish(
            Moment::RequestPrepared,
            AuditBody {
                turn_id: Some(3),
                round: Some(1),
                call_id: Some(call.into()),
                sent_request: Some(wire.clone()),
                ..Default::default()
            },
        );
        assert_eq!(
            anchor.lock().unwrap().request_head.as_deref(),
            Some(identity.as_str())
        );
        auditor.publish(
            Moment::RoundCompleted,
            AuditBody {
                turn_id: Some(3),
                round: Some(1),
                call_id: Some(call.into()),
                outcome: Some(AuditOutcome::Accepted),
                response: Some(response.clone()),
                response_complete: Some(true),
                response_status: Some(200),
                ..Default::default()
            },
        );
        auditor.close().await.unwrap();
        let reopened = Recorder::open_source(
            source.clone(),
            RecorderOptions {
                max_frame_bytes: 1024,
                ..Default::default()
            },
        )
        .unwrap();
        let rows = reopened.rows().unwrap();
        assert_eq!(rows[1]["data"]["request_body"], wire);
        assert_eq!(rows[1]["sha256"], identity);
        assert!(reopened.request_head(call).is_none());
        let result = query(
            &source,
            &AuditQuery {
                epoch: 0,
                turn: Some(3),
                round: Some(1),
                request_hash: Some(identity),
                history_head: None,
                subagent: None,
                call_id: None,
                tool_call_id: None,
            },
        )
        .unwrap();
        assert_eq!(result.committed_sequence, 4);
        assert!(!result.incomplete_tail);
        assert_eq!(
            result.attempts[0].sent_request.as_deref(),
            Some(wire.as_str())
        );
        assert_eq!(
            result.attempts[0].response_raw.as_deref(),
            Some(response.as_str())
        );
        assert_eq!(result.attempts[0].response_complete, Some(true));
        let mut bytes = Vec::new();
        source
            .reader()
            .unwrap()
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.ends_with(b"\n"));
        let baseline = canonical.get_or_insert_with(|| bytes.clone());
        assert_eq!(baseline.as_slice(), bytes.as_slice());
    }
}

#[tokio::test]
async fn main_and_each_helper_have_separate_sent_parent_chains() {
    let directory = tempfile::tempdir().unwrap();
    let anchor = Arc::new(Mutex::new(AuditAnchor::default()));
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let a = request(&auditor, "main-a", 0, None).await;
    let r1 = request(&auditor, "rename-1", 0, Some("rename")).await;
    let review1 = request(&auditor, "review-1", 0, Some("action_review")).await;
    assert_eq!(anchor.lock().unwrap().request_head.as_ref(), Some(&a));
    let b = request(&auditor, "main-b", 0, None).await;
    let unsent = prepare(&auditor, "rename-never-sent", 0, Some("rename")).await;
    let r2 = request(&auditor, "rename-2", 0, Some("rename")).await;
    let review2 = request(&auditor, "review-2", 0, Some("action_review")).await;
    assert_eq!(anchor.lock().unwrap().request_head.as_ref(), Some(&b));
    auditor.close().await.unwrap();
    let rows = effective(directory.path());
    assert_eq!(parent(&rows, &a), None);
    assert_eq!(parent(&rows, &b), Some(a));
    assert_eq!(parent(&rows, &r1), None);
    assert_ne!(parent(&rows, &r2), Some(unsent));
    assert_eq!(parent(&rows, &r2), Some(r1));
    assert_eq!(parent(&rows, &review1), None);
    assert_eq!(parent(&rows, &review2), Some(review1));
}

#[tokio::test]
async fn epoch_and_checkpoint_movement_never_borrow_helper_or_main_baselines() {
    let directory = tempfile::tempdir().unwrap();
    let anchor = Arc::new(Mutex::new(AuditAnchor::default()));
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let a = request(&auditor, "main-0", 0, None).await;
    let r0 = request(&auditor, "rename-0", 0, Some("rename")).await;
    let r1 = request(&auditor, "rename-epoch-1", 1, Some("rename")).await;
    let b = request(&auditor, "main-epoch-1", 1, None).await;
    anchor.lock().unwrap().history_head = Some("1".repeat(64));
    let r2 = request(&auditor, "rename-after-checkpoint", 1, Some("rename")).await;
    let c = request(&auditor, "main-after-checkpoint", 1, None).await;
    auditor.close().await.unwrap();
    let rows = effective(directory.path());
    assert_eq!(parent(&rows, &r0), None);
    assert_eq!(parent(&rows, &r1), None);
    assert_eq!(parent(&rows, &b), None);
    assert_eq!(parent(&rows, &r2), None);
    assert_eq!(parent(&rows, &c), Some(b));
    assert_ne!(a, c);
}

#[tokio::test]
async fn rollback_and_late_old_branch_sends_cannot_replace_selected_main_authority() {
    let directory = tempfile::tempdir().unwrap();
    let anchor = Arc::new(Mutex::new(AuditAnchor::default()));
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let a = request(&auditor, "main-a", 0, None).await;
    let b = request(&auditor, "main-abandoned", 0, None).await;
    request(&auditor, "rename-abandoned", 0, Some("rename")).await;
    prepare(&auditor, "late-main", 0, None).await;
    prepare(&auditor, "late-helper", 0, Some("rename")).await;
    *anchor.lock().unwrap() = AuditAnchor {
        history_head: Some("2".repeat(64)),
        display_lineage: String::new(),
        request_head: Some(a.clone()),
    };
    sent(&auditor, "late-main", 0, None);
    sent(&auditor, "late-helper", 0, Some("rename"));
    assert_eq!(anchor.lock().unwrap().request_head.as_ref(), Some(&a));
    let r = request(&auditor, "rename-new-branch", 0, Some("rename")).await;
    let c = request(&auditor, "main-new-branch", 0, None).await;
    auditor.close().await.unwrap();
    let rows = effective(directory.path());
    assert_eq!(parent(&rows, &r), None);
    assert_eq!(parent(&rows, &c), Some(a));
    assert_ne!(parent(&rows, &c), Some(b));
}

#[tokio::test]
async fn reopen_uses_checkpoint_main_head_and_restoration_invalidates_helper_admissions() {
    let directory = tempfile::tempdir().unwrap();
    let anchor = Arc::new(Mutex::new(AuditAnchor::default()));
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let a = request(&auditor, "main-a", 0, None).await;
    request(&auditor, "rename-before-close", 0, Some("rename")).await;
    request(&auditor, "main-later-branch", 0, None).await;
    auditor.close().await.unwrap();
    anchor.lock().unwrap().request_head = Some(a.clone());
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let r = request(&auditor, "rename-reopened", 0, Some("rename")).await;
    let b = request(&auditor, "main-reopened", 0, None).await;
    prepare(&auditor, "rename-pending-restore", 0, Some("rename")).await;
    auditor.publish(Moment::SessionRestored, AuditBody::default());
    sent(&auditor, "rename-pending-restore", 0, Some("rename"));
    let next = request(&auditor, "rename-after-restore", 0, Some("rename")).await;
    assert_eq!(anchor.lock().unwrap().request_head.as_ref(), Some(&b));
    auditor.close().await.unwrap();
    let rows = effective(directory.path());
    assert_eq!(parent(&rows, &r), None);
    assert_eq!(parent(&rows, &b), Some(a));
    assert_eq!(parent(&rows, &next), None);
}

#[tokio::test]
async fn legacy_helper_checkpoint_head_is_not_reinterpreted_as_a_main_parent() {
    let directory = tempfile::tempdir().unwrap();
    let anchor = Arc::new(Mutex::new(AuditAnchor::default()));
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    request(&auditor, "main-old", 0, None).await;
    let helper = request(&auditor, "rename-old", 0, Some("rename")).await;
    auditor.close().await.unwrap();
    // Legacy checkpoints could contain a helper head. Do not rewrite that checkpoint
    // or fabricate an older main parent by walking the chronological audit log.
    anchor.lock().unwrap().request_head = Some(helper.clone());
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let main = request(&auditor, "main-after-legacy", 0, None).await;
    auditor.close().await.unwrap();
    let rows = effective(directory.path());
    assert_eq!(parent(&rows, &main), None);
    assert_ne!(anchor.lock().unwrap().request_head.as_ref(), Some(&helper));
}

#[tokio::test]
async fn tool_stage_keeps_its_admission_branch_and_never_advances_provider_authority() {
    let directory = tempfile::tempdir().unwrap();
    let first = "a".repeat(64);
    let second = "b".repeat(64);
    let anchor = Arc::new(Mutex::new(AuditAnchor {
        history_head: Some(first.clone()),
        display_lineage: String::new(),
        request_head: None,
    }));
    let auditor = NativeAuditor::open(directory.path(), anchor.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let main = request(&auditor, "same-id", 2, None).await;
    let tool = |start, elapsed| AuditBody {
        epoch: 2,
        turn_id: Some(1),
        round: Some(1),
        tool_call_id: Some("same-id".into()),
        started_at_unix_ms: Some(start),
        elapsed_ms: elapsed,
        payload: if elapsed.is_some() {
            HookPayload::ToolResult {
                result: Some("receipt".into()),
                error: None,
            }
        } else {
            HookPayload::ToolCall {
                name: "pwsh".into(),
                arguments: serde_json::json!({}),
            }
        },
        ..Default::default()
    };
    auditor.publish(Moment::ToolCall, tool(100, None));
    anchor.lock().unwrap().history_head = Some(second.clone());
    auditor.publish(Moment::ToolCall, tool(200, None));
    auditor.publish(Moment::ToolResult, tool(100, Some(30)));
    auditor.publish(Moment::ToolResult, tool(200, Some(5)));
    assert_eq!(anchor.lock().unwrap().request_head.as_ref(), Some(&main));
    auditor.close().await.unwrap();
    let result = crate::audit::query_internal(
        directory.path(),
        &crate::audit::AuditQuery {
            epoch: 2,
            turn: None,
            round: None,
            request_hash: None,
            history_head: None,
            subagent: None,
            call_id: None,
            tool_call_id: None,
        },
    )
    .unwrap();
    assert_eq!(result.stages.len(), 2);
    assert_eq!(result.stages[0].history_head.as_ref(), Some(&first));
    assert_eq!(result.stages[1].history_head.as_ref(), Some(&second));
    assert_eq!(
        (result.stages[0].started_at_ms, result.stages[0].ended_at_ms),
        (Some(100), Some(130))
    );
    assert_eq!(
        (result.stages[1].started_at_ms, result.stages[1].ended_at_ms),
        (Some(200), Some(205))
    );
}

#[tokio::test]
async fn stalled_writer_spills_in_order_and_applies_publication_identity_immediately() {
    use super::super::AuditCommit;
    use std::{sync::mpsc, time::Duration};

    let directory = tempfile::tempdir().unwrap();
    let anchor = Arc::new(Mutex::new(AuditAnchor::default()));
    let entered = Arc::new(Notify::new());
    let (release, blocked) = mpsc::channel::<()>();
    let blocked = Mutex::new(blocked);
    let observer = {
        let entered = entered.clone();
        Arc::new(move |commit: AuditCommit| {
            if commit.call_id.as_deref() == Some("gate") && commit.kind == "effective" {
                entered.notify_one();
                let _ = blocked.lock().unwrap().recv();
            }
        })
    };
    let options = RecorderOptions {
        retention: Retention::Effective,
        pending_records: 1,
        max_frame_bytes: 1024,
    };
    let auditor = NativeAuditor::open_with_observer(
        directory.path(),
        anchor.clone(),
        options.clone(),
        Some(observer),
    )
    .await
    .unwrap();
    let first = prepare(&auditor, "first", 0, None).await;
    let gate = {
        let auditor = auditor.clone();
        tokio::spawn(async move { prepare(&auditor, "gate", 0, None).await })
    };
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();

    auditor.publish(Moment::SessionCreated, AuditBody::default());
    assert_eq!(auditor.shared.capacity.available_permits(), 0);
    auditor.publish(
        Moment::RequestPrepared,
        AuditBody {
            call_id: Some("first".into()),
            sent_request: Some("unretained scratch fixture".into()),
            ..Default::default()
        },
    );
    assert_eq!(anchor.lock().unwrap().request_head.as_ref(), Some(&first));
    let response = "fixture🦀\r\n".repeat(800);
    auditor.publish(
        Moment::RoundCompleted,
        AuditBody {
            call_id: Some("first".into()),
            outcome: Some(AuditOutcome::Accepted),
            response: Some(response.clone()),
            ..Default::default()
        },
    );
    assert_eq!(auditor.request_head("first"), None);
    assert!(auditor.failure().is_none());
    {
        let mut ingress = auditor.shared.ingress.lock().unwrap();
        let spill = ingress.spill_bytes().unwrap();
        assert!(
            !spill
                .windows(b"unretained scratch fixture".len())
                .any(|window| { window == b"unretained scratch fixture" })
        );
    }

    release.send(()).unwrap();
    gate.await.unwrap();
    let next = prepare(&auditor, "next", 0, None).await;
    auditor.flush().await.unwrap();
    auditor.publish(Moment::SessionTerminated, AuditBody::default());
    auditor.close().await.unwrap();
    assert!(auditor.failure().is_none());
    assert!(
        auditor
            .shared
            .ingress
            .lock()
            .unwrap()
            .spill_bytes()
            .is_none()
    );

    let rows = Recorder::open(directory.path(), options)
        .unwrap()
        .rows()
        .unwrap();
    assert_eq!(rows.len(), 8);
    assert_eq!(rows[1]["sha256"], first);
    assert_eq!(rows[2]["data"]["call_id"], "gate");
    assert_eq!(rows[3]["data"]["record"]["sequence"], 1);
    assert_eq!(rows[4]["data"]["record"]["sequence"], 2);
    assert!(rows[4]["data"]["record"].get("sent_request").is_none());
    assert_eq!(rows[4]["data"]["request_hash"], first);
    assert_eq!(rows[5]["data"]["record"]["sequence"], 3);
    assert_eq!(rows[5]["data"]["record"]["response"], response);
    assert_eq!(rows[6]["sha256"], next);
    assert_eq!(rows[6]["data"]["parent_request"], first);
    assert_eq!(rows[7]["data"]["record"]["sequence"], 4);
}
