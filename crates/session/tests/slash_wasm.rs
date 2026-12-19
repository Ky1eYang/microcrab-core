#![cfg(feature = "wasm")]
//! Integration tests verifying `v0.7.5` Universal Agent Slash removal and
//! historical snapshot compatibility:
//! - Rebuilt `universal.wasm` has no `slash` export, returns an empty catalog,
//!   and rejects `/status` and `/goal` before Turn admission (standalone or with body).
//! - Ordinary turns against rebuilt `universal.wasm` perform 0 decision calls and 0 wakes.
//! - Historical `Recover` checkpoints carrying Guest-owned invisible `"goal"` vars survive restore and fork.
//! - Legacy `0.13.2` components without `slash` continue returning an empty catalog.

use microcrab_auditor::VariableView;
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_protocol::{
    Response, ScopedVariableSet, SessionInput, Usage, VariablePersistence, VariableVisibility,
    VariablesChange,
};
use microcrab_session::{
    Auditor, Client, DecisionAnswer, DecisionClient, DecisionRequest, DecisionResponse, Error,
    Limits, Session, SlashInvocation,
    context::Content,
    policy::PermissionConfig,
    runtime::{
        Runtime, ToolRegistration,
        journal::MemoryJournal,
        tool::DenyAll,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::json;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

fn universal_wasm_bytes() -> Vec<u8> {
    crate::typed_agent_fixture::universal_wasm_bytes()
}

struct ScriptedSlashClient {
    calls: AtomicUsize,
    replies: Mutex<Vec<String>>,
    seen_requests: Mutex<Vec<Content>>,
}

impl ScriptedSlashClient {
    fn new(replies: Vec<&str>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            replies: Mutex::new(replies.into_iter().rev().map(str::to_owned).collect()),
            seen_requests: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl Client for ScriptedSlashClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn Auditor,
        _vars: &dyn VariableView,
        _cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.seen_requests.lock().unwrap().push(content.clone());
        self.calls.fetch_add(1, Ordering::SeqCst);
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| "llm-ok".into());
        Ok(Response {
            provider_metadata: None,
            content: reply,
            tool_calls: Vec::new(),
            usage: Usage {
                input_tokens: Some(10),
                output_tokens: Some(5),
                total_tokens: Some(15),
                samples: 1,
                ..Usage::default()
            },
        })
    }
}

struct RecordingDecisionClient {
    calls: AtomicUsize,
}

impl RecordingDecisionClient {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl DecisionClient for RecordingDecisionClient {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        _cancel: CancellationToken,
    ) -> Result<DecisionResponse, microcrab_decision_transport::DecisionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answers = request
            .questions
            .keys()
            .map(|k| {
                (
                    k.clone(),
                    DecisionAnswer::Predicate {
                        probability: 0.1,
                        confidence: Some(1.0),
                    },
                )
            })
            .collect();
        Ok(DecisionResponse {
            model: Some("judge-mock".into()),
            backend: Some(microcrab_decision_transport::DecisionBackendKind::Native),
            answers,
            usage: None,
        })
    }
}

fn build_universal_session(
    root: &std::path::Path,
    bytes: &[u8],
    client: Arc<ScriptedSlashClient>,
    decision: Option<Arc<RecordingDecisionClient>>,
    session_id: &str,
) -> (Session, WasmAgent) {
    let host = Arc::new(NativeHost::new(root, ResourceLimits::default()).unwrap());
    let agent = WasmAgent::load(bytes, WasmLimits::default(), host.clone()).unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(DenyAll),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let mut builder = Session::builder_arc(client, runtime)
        .session_id(session_id)
        .host(host)
        .agent(agent.agents()[0].clone())
        .limits(Limits::default())
        .permissions(PermissionConfig::default())
        .journal_arc(Arc::new(MemoryJournal::new()));
    if let Some(decision) = decision {
        builder = builder.decision_client(decision);
    }
    (builder.build().unwrap(), agent)
}

#[tokio::test(flavor = "multi_thread")]
async fn universal_has_no_slash_export_and_rejects_removed_commands_before_admission() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = universal_wasm_bytes();
    let client = Arc::new(ScriptedSlashClient::new(vec!["plain reply"]));
    let decision = Arc::new(RecordingDecisionClient::new());
    let (session, agent) = build_universal_session(
        dir.path(),
        &bytes,
        client.clone(),
        Some(decision.clone()),
        "universal-no-slash",
    );
    assert!(
        agent.agents()[0].lifecycle_events.is_empty(),
        "Universal must no longer subscribe to before-turn-complete for a goal judge"
    );
    assert!(session.list_slash_commands().await.unwrap().is_empty());

    // Standalone removed commands `/status` and `/goal` fail before Turn admission.
    for (cmd, args) in [("status", ""), ("goal", "ship v0.7.5")] {
        let err = session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: cmd.into(),
                    raw_args: args.into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Config(msg) if msg.contains("does not export slash commands") || msg.contains("unknown agent slash command")),
            "expected pre-admission Config error for removed /{cmd}, got {err:?}"
        );
    }

    // Requests targeting removed Guest commands with an accompanying body also fail before admission.
    let err_with_body = session
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "ship v0.7.5".into(),
            }],
            Some(SessionInput::text("please run anyway")),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_with_body, Error::Config(_)),
        "expected Config error for removed /goal with body, got {err_with_body:?}"
    );
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    assert_eq!(decision.calls.load(Ordering::SeqCst), 0);
    assert_eq!(session.state().last_turn_id(), 0);

    // Normal turn completes cleanly with 0 decision calls and 0 agent wakes.
    let mut turns = session.subscribe_turns();
    let plain = session.submit("just chatting").await.unwrap();
    assert_eq!(plain.content, "plain reply");
    let settled = tokio::time::timeout(std::time::Duration::from_secs(5), turns.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!settled.autonomous);
    assert_eq!(decision.calls.load(Ordering::SeqCst), 0);
    assert!(session.last_wake_evaluation().is_none_or(|e| !e.requested));
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn historical_goal_var_restore_and_fork_without_framework_interpretation() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = universal_wasm_bytes();
    let client = Arc::new(ScriptedSlashClient::new(vec!["baseline reply", "after restore"]));
    let decision = Arc::new(RecordingDecisionClient::new());
    let (source, _) = build_universal_session(
        dir.path(),
        &bytes,
        client.clone(),
        None,
        "universal-legacy-state-src",
    );
    source.start().await.unwrap();
    let baseline = source.submit("hello").await.unwrap();
    assert_eq!(baseline.content, "baseline reply");
    // Synthesize pre-v0.7.5 persisted Guest-owned `"goal"` variable (invisible/persisted).
    source
        .state_handle()
        .change(VariablesChange {
            scoped_set: vec![ScopedVariableSet {
                name: "goal".into(),
                value: json!({ "active": true, "criteria": "historical guest key" }),
                visibility: VariableVisibility::Invisible,
                persistence: VariablePersistence::Persisted,
                editors: None,
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    let checkpoint = source.checkpoint().await.unwrap();
    source.close().await.unwrap();

    let restore_host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
    let restore_agent =
        WasmAgent::load(&bytes, WasmLimits::default(), restore_host.clone()).unwrap();
    let restore_runtime = Runtime::new(
        restore_agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(DenyAll),
    )
    .unwrap()
    .with_agent_binding(restore_agent.lifecycle())
    .unwrap();
    let restore_builder = Session::builder_arc(client.clone(), restore_runtime)
        .session_id("universal-legacy-state-src")
        .host(restore_host)
        .agent(restore_agent.agents()[0].clone())
        .decision_client(decision.clone())
        .permissions(PermissionConfig::default())
        .journal_arc(Arc::new(MemoryJournal::new()));
    let restored = Session::restore(restore_builder, checkpoint).await.unwrap();
    restored.start().await.unwrap();

    // Historical variables are preserved untouched without framework deletion.
    let restored_snap = restored.state();
    assert_eq!(
        restored_snap.variables.get_all("goal"),
        Some(&json!({ "active": true, "criteria": "historical guest key" }))
    );

    // Fork preserves the historical variables without reinterpreting `"goal"`.
    let fork_host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
    let fork_agent = WasmAgent::load(&bytes, WasmLimits::default(), fork_host.clone()).unwrap();
    let fork_runtime = Runtime::new(
        fork_agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(DenyAll),
    )
    .unwrap()
    .with_agent_binding(fork_agent.lifecycle())
    .unwrap();
    let fork_builder =
        Session::builder_arc(Arc::new(ScriptedSlashClient::new(vec![])), fork_runtime)
            .session_id("universal-legacy-state-fork")
            .host(fork_host)
            .agent(fork_agent.agents()[0].clone())
            .permissions(PermissionConfig::default())
            .journal_arc(Arc::new(MemoryJournal::new()));
    let forked = restored.fork(fork_builder).await.unwrap();
    forked.start().await.unwrap();
    assert_eq!(
        forked.state().variables.get_all("goal"),
        Some(&json!({ "active": true, "criteria": "historical guest key" }))
    );
    forked.close().await.unwrap();

    // Submitting a turn on restored session keeps `"goal"` invisible to LLM `<state>` and triggers 0 judges/wakes.
    let after = restored.submit("continue conversation").await.unwrap();
    assert_eq!(after.content, "after restore");
    let last_rendered = serde_json::to_string(&client.seen_requests.lock().unwrap()[1]).unwrap();
    assert!(
        !last_rendered.contains("historical guest key"),
        "invisible historical var must stay invisible to LLM <state>"
    );
    assert_eq!(decision.calls.load(Ordering::SeqCst), 0);
    assert!(restored.last_wake_evaluation().is_none_or(|e| !e.requested));
    restored.close().await.unwrap();
}

#[tokio::test]
async fn legacy_component_without_slash_export_returns_empty_slash_commands() {
    let catalog = serde_json::json!([{
        "name": "legacy-no-slash",
        "modes": [{"name": "execute", "role": "both"}],
        "variables": {},
        "tools": []
    }])
    .to_string();
    let source = format!(
        r#"(component
      (core module $m
        (memory (export "memory") 1)
        (global $heap (mut i32) (i32.const 4096))
        (data (i32.const 128) "{escaped}")
        (data (i32.const 1024) "ok")
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $aligned i32)
          global.get $heap
          local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and
          local.tee $aligned
          local.get 3 i32.add global.set $heap local.get $aligned)
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 0 i32.const 0 i32.store
          i32.const 4 i32.const 128 i32.store
          i32.const 8 i32.const {len} i32.store i32.const 0)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 16 i32.const 0 i32.store
          i32.const 20 i32.const 1024 i32.store
          i32.const 24 i32.const 2 i32.store i32.const 16))
      (core instance $i (instantiate $m))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $i "describe") (memory (core memory $i "memory")) (realloc (core func $i "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $i "invoke") (memory (core memory $i "memory")) (realloc (core func $i "realloc")))))"#,
        escaped = catalog
            .bytes()
            .map(|b| format!("\\{b:02x}"))
            .collect::<String>(),
        len = catalog.len(),
    );
    let wrapped = crate::typed_agent_fixture::resolved_component(
        &source,
        crate::typed_agent_fixture::READY_INIT_BODY,
        &catalog,
    );
    let dir = tempfile::tempdir().unwrap();
    let client = Arc::new(ScriptedSlashClient::new(vec!["legacy-ok"]));
    let (session, _) =
        build_universal_session(dir.path(), &wrapped, client, None, "legacy-no-slash");
    assert!(session.list_slash_commands().await.unwrap().is_empty());
    let turn = session.submit("hello legacy").await.unwrap();
    assert_eq!(turn.content, "legacy-ok");
    session.close().await.unwrap();
}
