//! End-to-end integration tests for `_into` output capture, progressive streaming,
//! fast `job release` flush, `owner = agent` governance, and soft ring-buffer limits.
use async_trait::async_trait;
use microcrab_auditor::{AuditBody, Auditor, Moment, VariableView};
use microcrab_protocol::{Response, ToolCall, ToolDefinition, VariablesChange};
use microcrab_session::context::ContentItem;
use microcrab_session::runtime::execution::{
    ExecutionController, FinalOutput, OutputOptions, OutputWriter, ToolFailure, ToolOutput,
};
use microcrab_session::runtime::{
    BuiltinTool, Runtime, ToolRegistration,
    tool::{AllowTools, Tool, ToolContext},
};
use microcrab_session::{Client, Error, Session};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

struct NoopController;
#[async_trait]
impl ExecutionController for NoopController {
    async fn cancel(&self, _: CancellationToken) -> Result<(), Error> {
        Ok(())
    }
    async fn release(&self, _: CancellationToken) -> Result<(), Error> {
        Ok(())
    }
}

struct TurnScript {
    rounds: Vec<Vec<ToolCall>>,
    idx: AtomicUsize,
}
impl TurnScript {
    fn new(rounds: Vec<Vec<ToolCall>>) -> Self {
        Self {
            rounds,
            idx: AtomicUsize::new(0),
        }
    }
}
#[async_trait]
impl Client for TurnScript {
    async fn complete(
        &self,
        _: &microcrab_session::context::Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let i = self.idx.fetch_add(1, Ordering::SeqCst);
        Ok(Response {
            provider_metadata: None,
            content: "done".into(),
            tool_calls: self.rounds.get(i).cloned().unwrap_or_default(),
            usage: Default::default(),
        })
    }
}

struct RecordingAuditor(Arc<Mutex<Vec<String>>>);
impl Auditor for RecordingAuditor {
    fn is_enabled(&self) -> bool {
        true
    }
    fn publish(&self, moment: Moment, body: AuditBody) {
        if moment == Moment::ToolResult {
            self.0.lock().unwrap().push(format!("{body:?}"));
        }
    }
}

fn call(id: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider_metadata: None,
        id: id.into(),
        name: name.into(),
        arguments,
    }
}

fn allow_all_perms(tools: &[&str]) -> microcrab_permission::PermissionConfig {
    microcrab_permission::PermissionConfig {
        review: false,
        overrides: tools
            .iter()
            .map(|name| {
                serde_json::from_value(
                    json!({"tool":{"kind":"exact","value":name},"action":"allow"}),
                )
                .unwrap()
            })
            .collect(),
        ..Default::default()
    }
}

struct SyntheticShell {
    seen_args: Arc<Mutex<Vec<Value>>>,
    response: Value,
    fail: Option<ToolFailure>,
}
#[async_trait]
impl Tool for SyntheticShell {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            attachment_types: Vec::new(),
            name: "wasmsh".into(),
            description: "Synthetic shell tool".into(),
            parameters: json!({
                "type": "object",
                "properties": { "command": { "type": "string" } },
                "required": ["command"],
                "additionalProperties": false
            }),
        }
    }
    async fn execute(&self, arguments: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        self.seen_args.lock().unwrap().push(arguments);
        Ok(ToolOutput::Final(FinalOutput {
            content: self.response.to_string(),
            failure: self.fail.clone(),
            attachments: Vec::new(),
        }))
    }
}

struct StreamingTool {
    writer: Arc<Mutex<Option<OutputWriter>>>,
    fast_payload: Option<String>,
    initial_chunk: Option<String>,
}
#[async_trait]
impl Tool for StreamingTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            attachment_types: Vec::new(),
            name: "streamsh".into(),
            description: "Synthetic streaming shell tool".into(),
            parameters: json!({
                "type": "object",
                "properties": { "command": { "type": "string" } },
                "required": ["command"],
                "additionalProperties": false
            }),
        }
    }
    async fn execute(&self, _: Value, context: ToolContext) -> Result<ToolOutput, Error> {
        let (writer, buffered) =
            context.open_output(OutputOptions::default(), Arc::new(NoopController))?;
        if let Some(payload) = &self.fast_payload {
            writer.append(None, payload)?;
            writer.finish(Ok(()))?;
        } else {
            if let Some(chunk) = &self.initial_chunk {
                writer.append(None, chunk)?;
            }
            *self.writer.lock().unwrap() = Some(writer);
        }
        Ok(ToolOutput::Buffered(buffered.with_initial_output(true)))
    }
}

#[tokio::test]
async fn into_secret_final_captures_without_leaking_and_resolves_in_same_round() {
    let secret_raw = "k9X2pQ7"; // 7-byte prefixless secret matching 0d03a43a
    let seen = Arc::new(Mutex::new(Vec::new()));
    let audit_logs = Arc::new(Mutex::new(Vec::new()));
    let runtime = Runtime::new(
        vec![
            ToolRegistration::External(Arc::new(SyntheticShell {
                seen_args: seen.clone(),
                response: json!({ "stdout": format!("{secret_raw}\n"), "stderr": "", "exit_code": 0 }),
                fail: None,
            })),
            ToolRegistration::Builtin(BuiltinTool::Variable),
        ],
        Arc::new(AllowTools::new(["wasmsh", "variable"])),
    )
    .unwrap();

    let session = Session::builder_arc(
        Arc::new(TurnScript::new(vec![vec![
            call(
                "c1",
                "wasmsh",
                json!({
                    "command": "cat secret.txt",
                    "_into": "{{secret:trim:SECRET_TXT:/stdout}}"
                }),
            ),
            call(
                "c2",
                "wasmsh",
                json!({ "command": "echo {{secret:SECRET_TXT}}" }),
            ),
        ]])),
        runtime,
    )
    .permissions(allow_all_perms(&["wasmsh", "variable"]))
    .auditor(Arc::new(RecordingAuditor(audit_logs.clone())))
    .build()
    .unwrap();

    session.submit("read secret").await.unwrap();

    let calls = seen.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert!(calls[0].get("_into").is_none());
    assert_eq!(calls[1]["command"], json!(format!("echo {secret_raw}")));

    for item in session.messages() {
        if let ContentItem::Tool { content, .. } = item {
            assert!(
                !content.contains(secret_raw),
                "secret leaked into Context: {content}"
            );
        }
    }
    for entry in audit_logs.lock().unwrap().iter() {
        assert!(
            !entry.contains(secret_raw),
            "secret leaked into Audit: {entry}"
        );
    }

    let inspection = session.state_handle().inspection().unwrap();
    assert_eq!(inspection.metadata["SECRET_TXT"]["owner"], "agent");
    assert_eq!(inspection.metadata["SECRET_TXT"]["visibility"], "secret");
    assert!(!inspection.descriptors["SECRET_TXT"].editable);
    assert!(inspection.descriptors["SECRET_TXT"].deletable);
}

#[tokio::test]
async fn into_secret_failed_tool_writes_nothing_and_scrubs_output() {
    let secret_raw = "NEVER_LEAK_ME";
    let runtime = Runtime::new(
        vec![ToolRegistration::External(Arc::new(SyntheticShell {
            seen_args: Arc::new(Mutex::new(Vec::new())),
            response: json!({ "stdout": secret_raw, "stderr": secret_raw, "exit_code": 1 }),
            fail: Some(ToolFailure::failed(
                "process_exit",
                format!("stderr: {secret_raw}"),
            )),
        }))],
        Arc::new(AllowTools::new(["wasmsh"])),
    )
    .unwrap();
    let session = Session::builder_arc(
        Arc::new(TurnScript::new(vec![vec![call(
            "f1",
            "wasmsh",
            json!({
                "command": "cat secret.txt",
                "_into": "{{secret:trim:FAIL_SEC:/stdout}}"
            }),
        )]])),
        runtime,
    )
    .permissions(allow_all_perms(&["wasmsh"]))
    .build()
    .unwrap();

    session.submit("fail read").await.unwrap();
    assert!(
        session
            .state_handle()
            .inspection()
            .unwrap()
            .metadata
            .get("FAIL_SEC")
            .is_none()
    );
    for item in session.messages() {
        if let ContentItem::Tool { content, .. } = item {
            assert!(
                !content.contains(secret_raw),
                "secret leaked on failure: {content}"
            );
            assert!(content.contains("\"captured\":false"));
        }
    }
}

#[tokio::test]
async fn fast_buffered_capture_auto_commits_and_releases_in_one_round() {
    let big = "A".repeat(200);
    let runtime = Runtime::new(
        vec![ToolRegistration::External(Arc::new(StreamingTool {
            writer: Arc::new(Mutex::new(None)),
            fast_payload: Some(big.clone()),
            initial_chunk: None,
        }))],
        Arc::new(AllowTools::new(["streamsh"])),
    )
    .unwrap();
    let session = Session::builder_arc(
        Arc::new(TurnScript::new(vec![vec![call(
            "b1",
            "streamsh",
            json!({
                "command": "cat large.txt",
                "_into": "{{var:FAST_BUF:/stdout}}"
            }),
        )]])),
        runtime,
    )
    .permissions(allow_all_perms(&["streamsh"]))
    .build()
    .unwrap();

    session.submit("fast buf").await.unwrap();
    assert_eq!(
        session.state_handle().view().unwrap()["FAST_BUF"],
        json!(big)
    );
    let tool_result = session
        .messages()
        .into_iter()
        .find_map(|item| match item {
            ContentItem::Tool { content, .. } => Some(content),
            _ => None,
        })
        .unwrap();
    assert!(tool_result.contains("\"captured\":true"));
    assert!(tool_result.contains("\"state\":\"committed\""));
    assert!(!tool_result.contains(&big));
}

struct InteractiveScript {
    steps: Arc<Mutex<std::collections::VecDeque<Vec<ToolCall>>>>,
    on_receipt: Arc<dyn Fn(&[ContentItem]) + Send + Sync>,
}
#[async_trait]
impl Client for InteractiveScript {
    async fn complete(
        &self,
        content: &microcrab_session::context::Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        (self.on_receipt)(&content.items);
        let calls = self.steps.lock().unwrap().pop_front().unwrap_or_default();
        Ok(Response {
            provider_metadata: None,
            content: "done".into(),
            tool_calls: calls,
            usage: Default::default(),
        })
    }
}

#[tokio::test]
async fn streaming_secret_eager_release_flushes_and_causal_diagnostic_fires_before_first_byte() {
    let writer_slot: Arc<Mutex<Option<OutputWriter>>> = Arc::new(Mutex::new(None));
    let writer_for_cb = writer_slot.clone();
    let seen_handle = Arc::new(Mutex::new(None::<String>));
    let seen_handle_cb = seen_handle.clone();
    let steps = Arc::new(Mutex::new(std::collections::VecDeque::from([vec![
        call(
            "s1",
            "streamsh",
            json!({
                "command": "slow secret",
                "_into": "{{secret:trim:EAGER_SEC:/stdout}}"
            }),
        ),
        call(
            "early",
            "wasmsh",
            json!({ "command": "echo {{secret:EAGER_SEC}}" }),
        ),
    ]])));
    let steps_cb = steps.clone();
    let did_push = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let did_push_cb = did_push.clone();

    let runtime = Runtime::new(
        vec![
            ToolRegistration::External(Arc::new(StreamingTool {
                writer: writer_slot,
                fast_payload: None,
                initial_chunk: None, // 0 bytes initially -> early consumption sees pending capture!
            })),
            ToolRegistration::External(Arc::new(SyntheticShell {
                seen_args: Arc::new(Mutex::new(Vec::new())),
                response: json!({ "stdout": "ok", "stderr": "", "exit_code": 0 }),
                fail: None,
            })),
            ToolRegistration::Builtin(BuiltinTool::Job),
        ],
        Arc::new(AllowTools::new(["streamsh", "wasmsh", "job"])),
    )
    .unwrap();

    let session = Session::builder_arc(
        Arc::new(InteractiveScript {
            steps,
            on_receipt: Arc::new(move |items| {
                if !did_push_cb.load(Ordering::SeqCst) {
                    if let Some(ContentItem::Tool { content, .. }) = items
                        .iter()
                        .find(|i| matches!(i, ContentItem::Tool { call_id, .. } if call_id == "s1"))
                        && let Ok(parsed) = serde_json::from_str::<Value>(content)
                        && let Some(handle) = parsed["id"].as_str()
                    {
                        assert!(parsed.get("initial").is_none());
                        did_push_cb.store(true, Ordering::SeqCst);
                        *seen_handle_cb.lock().unwrap() = Some(handle.to_owned());
                        if let Some(writer) = writer_for_cb.lock().unwrap().as_ref() {
                            writer.append(None, "first-").unwrap();
                        }
                        steps_cb.lock().unwrap().push_back(vec![
                            call("st1", "job", json!({ "id": handle, "action": "status" })),
                            call("r1", "job", json!({ "id": handle, "action": "read" })),
                        ]);
                    }
                } else if let Some(handle) = seen_handle_cb.lock().unwrap().clone()
                    && items
                        .iter()
                        .any(|i| matches!(i, ContentItem::Tool { call_id, .. } if call_id == "st1"))
                    && let Some(writer) = writer_for_cb.lock().unwrap().take()
                {
                    writer.append(None, "second\n").unwrap();
                    writer.finish(Ok(())).unwrap();
                    steps_cb.lock().unwrap().push_back(vec![call(
                        "rel1",
                        "job",
                        json!({ "id": handle, "action": "release" }),
                    )]);
                }
            }),
        }),
        runtime,
    )
    .permissions(allow_all_perms(&["streamsh", "wasmsh", "job"]))
    .build()
    .unwrap();

    session
        .submit("run pending then eager release")
        .await
        .unwrap();

    let msgs = session.messages();
    let early_err = msgs
        .iter()
        .find_map(|m| match m {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "early" => Some(content.clone()),
            _ => None,
        })
        .unwrap();
    assert!(
        early_err.contains("pending capture from running execution"),
        "{early_err}"
    );

    let st_json: Value = serde_json::from_str(
        &msgs
            .iter()
            .find_map(|m| match m {
                ContentItem::Tool {
                    call_id, content, ..
                } if call_id == "st1" => Some(content.clone()),
                _ => None,
            })
            .unwrap(),
    )
    .unwrap();
    assert_eq!(st_json["capture"]["state"], "streaming");
    assert_eq!(st_json["capture"]["committed_bytes"], 6);

    let read_err = msgs
        .iter()
        .find_map(|m| match m {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "r1" => Some(content.clone()),
            _ => None,
        })
        .unwrap();
    assert!(read_err.contains("sealed by _into"), "{read_err}");

    let rel_json: Value = serde_json::from_str(
        &msgs
            .iter()
            .find_map(|m| match m {
                ContentItem::Tool {
                    call_id, content, ..
                } if call_id == "rel1" => Some(content.clone()),
                _ => None,
            })
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rel_json["capture"]["state"], "committed");
    assert_eq!(rel_json["capture"]["committed_bytes"], 12);
    assert!(
        rel_json["capture"]["surrogate"]
            .as_str()
            .unwrap()
            .starts_with("mc_vault_sec_")
    );

    // Client can delete the Agent-captured secret.
    session
        .state_handle()
        .change(VariablesChange {
            remove: vec!["EAGER_SEC".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        session
            .state_handle()
            .inspection()
            .unwrap()
            .metadata
            .get("EAGER_SEC")
            .is_none()
    );
}

#[tokio::test]
async fn json_overflow_soft_degrades_to_tail_text_and_oversized_secret_soft_fails() {
    let huge_json = format!("{{\"pad\":\"{}\"}}", "Z".repeat(70_000));
    let huge_secret = "S".repeat(9000);
    let runtime = Runtime::new(
        vec![
            ToolRegistration::External(Arc::new(SyntheticShell {
                seen_args: Arc::new(Mutex::new(Vec::new())),
                response: json!({ "stdout": huge_json, "stderr": "", "exit_code": 0 }),
                fail: None,
            })),
            ToolRegistration::External(Arc::new(StreamingTool {
                writer: Arc::new(Mutex::new(None)),
                fast_payload: Some(huge_secret),
                initial_chunk: None,
            })),
        ],
        Arc::new(AllowTools::new(["wasmsh", "streamsh"])),
    )
    .unwrap();
    let session = Session::builder_arc(
        Arc::new(TurnScript::new(vec![vec![
            call(
                "j1",
                "wasmsh",
                json!({
                    "command": "cat big.json",
                    "_into": "{{var:json:BIG_JSON:/stdout}}"
                }),
            ),
            call(
                "s1",
                "streamsh",
                json!({
                    "command": "cat huge_secret.txt",
                    "_into": "{{secret:HUGE_SEC:/stdout}}"
                }),
            ),
        ]])),
        runtime,
    )
    .permissions(allow_all_perms(&["wasmsh", "streamsh"]))
    .build()
    .unwrap();

    session.submit("test soft limits").await.unwrap();

    let big_val = session.state_handle().view().unwrap()["BIG_JSON"].clone();
    let big_str = big_val.as_str().expect("degraded to string");
    assert!(big_str.len() <= 64 * 1024);
    assert!(
        session
            .state_handle()
            .inspection()
            .unwrap()
            .metadata
            .get("HUGE_SEC")
            .is_none()
    );

    let msgs = session.messages();
    let j_res = msgs
        .iter()
        .find_map(|m| match m {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "j1" => Some(content),
            _ => None,
        })
        .unwrap();
    assert!(j_res.contains("\"degraded_to_text\":true"), "{j_res}");
    assert!(j_res.contains("\"truncated\":true"), "{j_res}");

    let s_res = msgs
        .iter()
        .find_map(|m| match m {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "s1" => Some(content),
            _ => None,
        })
        .unwrap();
    assert!(s_res.contains("secret_exceeds_8192_bytes"), "{s_res}");
}

#[tokio::test]
async fn client_can_edit_agent_ordinary_variable_via_change() {
    let runtime = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Variable)],
        Arc::new(AllowTools::new(["variable"])),
    )
    .unwrap();
    let session = Session::builder_arc(
        Arc::new(TurnScript::new(vec![vec![call(
            "v1",
            "variable",
            json!({
                "action": "set",
                "key": "DEPLOY_PORT",
                "value": 8080
            }),
        )]])),
        runtime,
    )
    .permissions(allow_all_perms(&["variable"]))
    .build()
    .unwrap();

    session.submit("set var").await.unwrap();

    let insp = session.state_handle().inspection().unwrap();
    assert_eq!(insp.metadata["DEPLOY_PORT"]["owner"], "agent");
    assert!(insp.descriptors["DEPLOY_PORT"].editable);
    assert!(insp.descriptors["DEPLOY_PORT"].deletable);

    session
        .state_handle()
        .change(VariablesChange {
            set: [("DEPLOY_PORT".into(), json!(9090))].into_iter().collect(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        session.state_handle().view().unwrap()["DEPLOY_PORT"],
        json!(9090)
    );
}
