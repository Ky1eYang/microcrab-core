#![cfg(feature = "wasm")]
//! Direct Coding goals, completion decisions and stop fences
//! against the real built `coding.component.wasm` (`@0.13.3` Slash + Lifecycle) and `universal.wasm`.

use microcrab_agent_types::LifecycleEventKind;
use microcrab_auditor::VariableView;
use microcrab_decision_transport::{DecisionBackendKind, DecisionError};
use microcrab_generate_transport::Protocol as GenProtocol;
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_protocol::{
    Response, ScopedVariableSet, SessionInput, ToolCall, Usage, VariablePersistence,
    VariableVisibility, VariablesChange,
};
use microcrab_session::{
    Client, DecisionAnswer, DecisionClient, DecisionInput, DecisionModel, DecisionRequest,
    DecisionResponse, Limits, Model, ModelIdentity, ModelProtocol, ModelRoles, Session,
    SessionModels, SlashInvocation, WakeVetoReason,
    context::{Content, ContentItem},
    policy::{Action, Matcher, Permission, PermissionConfig},
    runtime::{
        Runtime, ToolRegistration, TurnStopReason,
        journal::MemoryJournal,
        tool::DenyAll,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

fn coding_wasm_bytes() -> Vec<u8> {
    if let Some(path) = std::env::var_os("MICROCRAB_CODING_WASM") {
        return std::fs::read(path).expect("read MICROCRAB_CODING_WASM");
    }
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
        let candidate = PathBuf::from(target_dir)
            .parent()
            .map(|p| p.join("zig-agents").join("coding.component.wasm"));
        if let Some(path) = candidate
            && path.is_file()
        {
            return std::fs::read(path).expect("read zig-agents/coding.component.wasm");
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "../../../target/root-build/zig-agents/coding.component.wasm",
        "../../target/zig-agents/coding.component.wasm",
        "../../../target/zig-agents/coding.component.wasm",
    ] {
        let candidate = manifest_dir.join(rel);
        if candidate.is_file() {
            return std::fs::read(candidate).expect("read coding.component.wasm");
        }
    }
    panic!(
        "coding.component.wasm not found; build it with `cargo xtask wasm zig-agents -p coding` or set MICROCRAB_CODING_WASM"
    );
}

fn universal_wasm_bytes() -> Vec<u8> {
    crate::typed_agent_fixture::universal_wasm_bytes()
}

fn tool_response(call_id: &str, name: &str, args: Value) -> Response {
    Response {
        provider_metadata: None,
        content: String::new(),
        tool_calls: vec![ToolCall {
            id: call_id.into(),
            name: name.into(),
            arguments: args,
            provider_metadata: None,
        }],
        usage: Usage {
            input_tokens: Some(10),
            output_tokens: Some(5),
            total_tokens: Some(15),
            samples: 1,
            ..Usage::default()
        },
    }
}

fn text_response(text: &str) -> Response {
    Response {
        provider_metadata: None,
        content: text.into(),
        tool_calls: Vec::new(),
        usage: Usage {
            input_tokens: Some(12),
            output_tokens: Some(6),
            total_tokens: Some(18),
            samples: 1,
            ..Usage::default()
        },
    }
}

struct ScriptedMainClient {
    calls: AtomicUsize,
    replies: Mutex<VecDeque<Response>>,
    requests: Mutex<Vec<Content>>,
    pause_on_call: AtomicUsize,
    paused: Notify,
    release: Notify,
}

impl ScriptedMainClient {
    fn new(replies: Vec<Response>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            replies: Mutex::new(VecDeque::from(replies)),
            requests: Mutex::new(Vec::new()),
            pause_on_call: AtomicUsize::new(0),
            paused: Notify::new(),
            release: Notify::new(),
        }
    }
}

#[async_trait::async_trait]
impl Client for ScriptedMainClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn microcrab_session::Auditor,
        _vars: &dyn VariableView,
        cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.requests.lock().unwrap().push(content.clone());
        if self.pause_on_call.load(Ordering::SeqCst) == idx {
            self.paused.notify_one();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(microcrab_generate_transport::Error::Cancelled),
                _ = self.release.notified() => {}
            }
        }
        Ok(self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| text_response("fallback reply")))
    }
}

struct ScriptedDecisionGenClient {
    calls: AtomicUsize,
    requests: Mutex<Vec<Content>>,
    outcomes: Mutex<VecDeque<&'static str>>,
}

impl ScriptedDecisionGenClient {
    fn new(outcomes: Vec<&'static str>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            outcomes: Mutex::new(VecDeque::from(outcomes)),
        }
    }
}

#[async_trait::async_trait]
impl Client for ScriptedDecisionGenClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn microcrab_session::Auditor,
        _vars: &dyn VariableView,
        _cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().unwrap().push(content.clone());
        let serialized = serde_json::to_string(content).unwrap();
        assert!(serialized.contains("goal_eval"));
        let selected = self
            .outcomes
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected Decision");
        Ok(text_response(
            &json!({"answers":{"goal_eval":{"type":"choice","selected":selected}}}).to_string(),
        ))
    }
}

#[derive(Clone)]
enum NativeDecisionStep {
    Expect(&'static str, &'static str),
    Refuse(&'static str),
    Cancelled,
    Fail(&'static str),
}

struct ScriptedNativeDecisionClient {
    calls: AtomicUsize,
    requests: Mutex<Vec<DecisionRequest>>,
    steps: Mutex<VecDeque<NativeDecisionStep>>,
    hook_pause: AtomicUsize,
    hook_entered: Notify,
    hook_release: Notify,
}

impl ScriptedNativeDecisionClient {
    fn new(steps: Vec<NativeDecisionStep>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            steps: Mutex::new(VecDeque::from(steps)),
            hook_pause: AtomicUsize::new(0),
            hook_entered: Notify::new(),
            hook_release: Notify::new(),
        }
    }
}

#[async_trait::async_trait]
impl DecisionClient for ScriptedNativeDecisionClient {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        cancel: CancellationToken,
    ) -> Result<DecisionResponse, DecisionError> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.requests.lock().unwrap().push(request.clone());
        if self.hook_pause.load(Ordering::SeqCst) == idx {
            self.hook_entered.notify_one();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(DecisionError::Cancelled),
                _ = self.hook_release.notified() => {}
            }
        }
        assert_eq!(request.questions.len(), 1);
        let q_id = request.questions.keys().next().unwrap().clone();
        if q_id == "goal_eval" {
            let question = serde_json::to_value(&request.questions[&q_id]).unwrap();
            let choices: Vec<_> = question["options"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o["label"].as_str().unwrap())
                .collect();
            assert_eq!(choices, ["completed", "incomplete"]);
        }
        let mut answers = std::collections::BTreeMap::new();
        let step = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected Decision");
        match step {
            NativeDecisionStep::Expect(expected_q, label) => {
                assert_eq!(q_id, expected_q, "unexpected decision question id");
                answers.insert(
                    q_id,
                    DecisionAnswer::Choice {
                        selected: label.into(),
                        probabilities: Default::default(),
                        confidence: Some(0.95),
                    },
                );
            }
            NativeDecisionStep::Refuse(reason) => {
                answers.insert(
                    q_id,
                    DecisionAnswer::Refused {
                        reason: reason.into(),
                    },
                );
            }
            NativeDecisionStep::Cancelled => return Err(DecisionError::Cancelled),
            NativeDecisionStep::Fail(_msg) => return Err(DecisionError::Timeout),
        }
        Ok(DecisionResponse {
            model: Some("native-judge".into()),
            backend: Some(DecisionBackendKind::Native),
            answers,
            usage: None,
        })
    }
}

fn build_coding_session_with_gen_decision(
    root: &std::path::Path,
    session_id: &str,
    main: Arc<ScriptedMainClient>,
    decision_gen: Option<Arc<ScriptedDecisionGenClient>>,
    limits: Limits,
    journal: Arc<MemoryJournal>,
) -> (Session, WasmAgent) {
    let bytes = coding_wasm_bytes();
    let host = Arc::new(NativeHost::new(root, ResourceLimits::default()).unwrap());
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "build",
    )
    .unwrap();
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
    let mut models = SessionModels::new(Model::from_client_with_identity(
        main,
        ModelIdentity {
            protocol: ModelProtocol::Generate(GenProtocol::OpenaiCompatible),
            model: "main-gen".into(),
            variant: None,
        },
    ));
    if let Some(dec_client) = decision_gen {
        models.roles = ModelRoles {
            functional_decision: Some(DecisionModel::Generate(Model::from_client_with_identity(
                dec_client,
                ModelIdentity {
                    protocol: ModelProtocol::Generate(GenProtocol::OpenaiCompatible),
                    model: "decision-gen".into(),
                    variant: None,
                },
            ))),
            ..Default::default()
        };
    }
    let session = Session::builder_models(models, runtime)
        .session_id(session_id)
        .host(host)
        .agent(agent.agents()[0].clone())
        .limits(limits)
        .permissions(PermissionConfig::default())
        .journal_arc(journal)
        .build()
        .unwrap();
    (session, agent)
}

fn build_coding_session_with_native_decision(
    root: &std::path::Path,
    session_id: &str,
    main: Arc<ScriptedMainClient>,
    native_decision: Arc<ScriptedNativeDecisionClient>,
    limits: Limits,
) -> (Session, WasmAgent) {
    let bytes = coding_wasm_bytes();
    let host = Arc::new(NativeHost::new(root, ResourceLimits::default()).unwrap());
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "build",
    )
    .unwrap();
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
    let session = Session::builder_arc(main, runtime)
        .session_id(session_id)
        .host(host)
        .agent(agent.agents()[0].clone())
        .decision_client(native_decision)
        .limits(limits)
        .permissions(PermissionConfig::default())
        .journal_arc(Arc::new(MemoryJournal::new()))
        .build()
        .unwrap();
    (session, agent)
}

async fn wait_for_completed_turns(
    turns: &mut tokio::sync::broadcast::Receiver<microcrab_session::CompletedTurn>,
    expected_count: usize,
) -> Vec<u64> {
    let mut ids = Vec::with_capacity(expected_count);
    for _ in 0..expected_count {
        let completed = tokio::time::timeout(Duration::from_secs(10), turns.recv())
            .await
            .expect("turn settled within deadline")
            .unwrap();
        ids.push(completed.turn);
    }
    ids
}

async fn assert_no_more_turns(
    turns: &mut tokio::sync::broadcast::Receiver<microcrab_session::CompletedTurn>,
) {
    let next = tokio::time::timeout(Duration::from_millis(200), turns.recv()).await;
    assert!(next.is_err(), "unexpected extra turn: {next:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn coding_goal_discovery_literal_objectives_last_in_batch_and_body_constraints() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("README.md"), "# demo\n").unwrap();
    let main = Arc::new(ScriptedMainClient::new(vec![
        text_response("Handled literal status."),
        text_response("Handled fix."),
        text_response("Handled the last goal."),
        tool_response("r1", "read", json!({"path": "README.md"})),
        text_response("Checked README under constraint."),
    ]));
    let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
        NativeDecisionStep::Expect("goal_eval", "completed"),
        NativeDecisionStep::Expect("goal_eval", "completed"),
        NativeDecisionStep::Expect("goal_eval", "completed"),
        NativeDecisionStep::Expect("goal_eval", "completed"),
    ]));
    let (session, agent) = build_coding_session_with_native_decision(
        dir.path(),
        "coding-discovery-r1",
        main.clone(),
        dec.clone(),
        Limits::default(),
    );

    assert!(
        agent.agents()[0]
            .lifecycle_events
            .contains(&LifecycleEventKind::OnTurnEnded)
    );
    assert!(
        agent.agents()[0]
            .lifecycle_events
            .contains(&LifecycleEventKind::BeforeTurnComplete)
    );
    let specs = session.list_slash_commands().await.unwrap();
    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].name, "goal");
    assert!(!specs[0].allow_while_busy);
    assert!(!specs[0].usage.contains("pause"));
    assert!(!specs[0].usage.contains("resume"));
    assert!(!specs[0].usage.contains("clear"));

    // Universal remains free of Slash commands.
    let uni_host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
    let uni_agent = WasmAgent::load(
        &universal_wasm_bytes(),
        WasmLimits::default(),
        uni_host.clone(),
    )
    .unwrap();
    let uni_rt = Runtime::new(vec![], Arc::new(DenyAll))
        .unwrap()
        .with_agent_binding(uni_agent.lifecycle())
        .unwrap();
    let universal = Session::builder_arc(main.clone(), uni_rt)
        .host(uni_host)
        .agent(uni_agent.agents()[0].clone())
        .journal_arc(Arc::new(MemoryJournal::new()))
        .build()
        .unwrap();
    assert!(universal.list_slash_commands().await.unwrap().is_empty());
    assert!(
        universal
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "build task".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .is_err()
    );
    universal.close().await.unwrap();

    session.start().await.unwrap();

    // Bare `/goal` when absent: ephemeral summary with 0 main/decision calls and 0 mutations.
    let bare = session
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: String::new(),
            }],
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(bare.stop_reason, TurnStopReason::DirectSlash);
    assert_eq!(bare.slash.unwrap().output, "No active Coding goal.");
    assert_eq!(dec.calls.load(Ordering::SeqCst), 0);

    for instruction in ["status", "fix"] {
        let result = session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: instruction.into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(result.stop_reason, TurnStopReason::ModelCompleted);
        let reqs = dec.requests.lock().unwrap();
        let DecisionInput::Json(input) = &reqs.last().unwrap().input else {
            panic!()
        };
        assert_eq!(input["goal_definition"]["objective"], instruction);
        assert_eq!(input["goal_definition"]["status"], "active");
        assert!(session.state().variables.get_all("coding.goal").is_none());
    }
    // Multiple commands in the same submission have one final objective.
    let competing = session
        .execute_agent_slash_batch(
            vec![
                SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Verify README.md".into(),
                },
                SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Verify Cargo.toml".into(),
                },
            ],
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(competing.stop_reason, TurnStopReason::ModelCompleted);
    assert_eq!(main.calls.load(Ordering::SeqCst), 3);
    assert_eq!(dec.calls.load(Ordering::SeqCst), 3);
    {
        let reqs = dec.requests.lock().unwrap();
        let DecisionInput::Json(input) = &reqs[2].input else {
            panic!()
        };
        assert_eq!(input["goal_definition"]["objective"], "Verify Cargo.toml");
    }
    let mut turns = session.subscribe_turns();
    let accepted = session
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "Check status and pause behavior in README.md".into(),
            }],
            Some(SessionInput::text(
                "Constraint: read-only check only, never edit files",
            )),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.stop_reason, TurnStopReason::ModelCompleted);
    assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![5]);
    assert_no_more_turns(&mut turns).await;
    assert_eq!(main.calls.load(Ordering::SeqCst), 5);
    assert_eq!(dec.calls.load(Ordering::SeqCst), 4);
    {
        let dec_reqs = dec.requests.lock().unwrap();
        let eval_payload = serde_json::to_string(&dec_reqs[3].input).unwrap();
        assert!(
            eval_payload.contains("Constraint: read-only check only, never edit files"),
            "expected trailing body constraint in goal_eval payload: {eval_payload}"
        );
    }
    assert!(session.state().variables.get_all("coding.goal").is_none());
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn coding_goal_generate_only_two_turn_loop_and_immediate_native_completion() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("alpha.txt"), "verified content\n").unwrap();

    let main = Arc::new(ScriptedMainClient::new(vec![
        tool_response("c1", "read", json!({"path": "alpha.txt"})),
        text_response("Read alpha.txt; still need glob check."),
        tool_response("c2", "glob", json!({"root": ".", "pattern": "*.txt"})),
        text_response("Verified alpha.txt via read and glob."),
    ]));
    let dec = Arc::new(ScriptedDecisionGenClient::new(vec![
        "incomplete",
        "completed",
    ]));
    let (session, _) = build_coding_session_with_gen_decision(
        dir.path(),
        "coding-gen-loop",
        main.clone(),
        Some(dec.clone()),
        Limits {
            max_consecutive_agent_wakes: 3,
            ..Limits::default()
        },
        Arc::new(MemoryJournal::new()),
    );
    session.start().await.unwrap();
    let mut turns = session.subscribe_turns();

    let started = session
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "Inspect alpha.txt and confirm workspace *.txt files".into(),
            }],
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(started.stop_reason, TurnStopReason::ModelCompleted);
    assert_eq!(wait_for_completed_turns(&mut turns, 2).await, vec![1, 2]);
    assert_no_more_turns(&mut turns).await;
    assert_eq!(main.calls.load(Ordering::SeqCst), 4);
    assert_eq!(dec.calls.load(Ordering::SeqCst), 2);

    {
        let dec_reqs = dec.requests.lock().unwrap();
        assert_eq!(dec_reqs.len(), 2);
        assert!(dec_reqs[0].tools.is_empty());
        assert!(
            dec_reqs[0]
                .system
                .contains("microcrab-decision-generated/v1")
        );
        let second = serde_json::to_string(&dec_reqs[1]).unwrap();
        assert!(second.contains("coding_tool"), "{second}");
        assert!(second.contains("glob"), "{second}");
    }
    assert!(session.state().variables.get_all("coding.goal").is_none());

    let main_rendered = serde_json::to_string(&*main.requests.lock().unwrap()).unwrap();
    assert!(!main_rendered.contains("\"coding.goal\""));
    session.close().await.unwrap();

    // Native immediate completion in Turn 1 (0 wakes).
    let dir2 = tempfile::tempdir().unwrap();
    std::fs::write(dir2.path().join("beta.txt"), "ok\n").unwrap();
    let main2 = Arc::new(ScriptedMainClient::new(vec![
        tool_response("n1", "read", json!({"path": "beta.txt"})),
        text_response("Beta verified immediately."),
    ]));
    let native_dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
        NativeDecisionStep::Expect("goal_eval", "completed"),
    ]));
    let (session2, _) = build_coding_session_with_native_decision(
        dir2.path(),
        "coding-native-immediate",
        main2.clone(),
        native_dec.clone(),
        Limits {
            max_consecutive_agent_wakes: 3,
            ..Limits::default()
        },
    );
    session2.start().await.unwrap();
    let mut turns2 = session2.subscribe_turns();
    session2
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "Read and confirm beta.txt".into(),
            }],
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(wait_for_completed_turns(&mut turns2, 1).await, vec![1]);
    assert_no_more_turns(&mut turns2).await;
    assert_eq!(main2.calls.load(Ordering::SeqCst), 2);
    assert_eq!(native_dec.calls.load(Ordering::SeqCst), 1);
    assert!(session2.state().variables.get_all("coding.goal").is_none());
    session2.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn three_text_replies_are_deliveries_without_tools() {
    let dir = tempfile::tempdir().unwrap();
    let replies = ["174", "652", "913"];
    let main = Arc::new(ScriptedMainClient::new(replies.map(text_response).into()));
    let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
        NativeDecisionStep::Expect("goal_eval", "incomplete"),
        NativeDecisionStep::Expect("goal_eval", "incomplete"),
        NativeDecisionStep::Expect("goal_eval", "completed"),
    ]));
    let (session, _) = build_coding_session_with_native_decision(
        dir.path(),
        "goal-text-only",
        main.clone(),
        dec.clone(),
        Limits {
            max_consecutive_agent_wakes: 3,
            ..Limits::default()
        },
    );
    session.start().await.unwrap();
    let mut turns = session.subscribe_turns();
    let objective = "用三个独立回合各回复一个数字";
    session
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: String::new(),
            }],
            Some(SessionInput::text(objective)),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(wait_for_completed_turns(&mut turns, 3).await, vec![1, 2, 3]);
    assert_no_more_turns(&mut turns).await;
    assert_eq!(main.calls.load(Ordering::SeqCst), 3);
    assert_eq!(dec.calls.load(Ordering::SeqCst), 3);
    for (index, request) in dec.requests.lock().unwrap().iter().enumerate() {
        let DecisionInput::Json(input) = &request.input else {
            panic!()
        };
        assert_eq!(input["goal_definition"]["objective"], objective);
        assert_eq!(
            input["latest_turn"]["assistant_claim_untrusted"],
            replies[index]
        );
        assert_eq!(input["latest_turn"]["latest_tool_receipts"], json!([]));
        let previous: Vec<_> = input["history_segments"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["kind"] == "delivery")
            .map(|s| s["summary"].as_str().unwrap())
            .collect();
        assert_eq!(previous, replies[..index]);
    }
    assert!(session.state().variables.get_all("coding.goal").is_none());
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_generated_verdict_pauses_after_delivery_without_an_extra_turn() {
    let dir = tempfile::tempdir().unwrap();
    let main = Arc::new(ScriptedMainClient::new(vec![text_response(
        "Here is the draft",
    )]));
    let dec = Arc::new(ScriptedDecisionGenClient::new(vec!["ambiguous_objective"]));
    let (session, _) = build_coding_session_with_gen_decision(
        dir.path(),
        "invalid-goal-verdict",
        main.clone(),
        Some(dec.clone()),
        Limits::default(),
        Arc::new(MemoryJournal::new()),
    );
    session.start().await.unwrap();
    let mut turns = session.subscribe_turns();
    let result = session
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "draft".into(),
            }],
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(result.stop_reason, TurnStopReason::ModelCompleted);
    assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
    assert_no_more_turns(&mut turns).await;
    assert_eq!(main.calls.load(Ordering::SeqCst), 1);
    assert_eq!(dec.calls.load(Ordering::SeqCst), 1);
    let record = session
        .state()
        .variables
        .get_all("coding.goal")
        .unwrap()
        .clone();
    assert_eq!(record["objective"], "draft");
    assert_eq!(record["status"], "paused");
    assert!(!record["reason"].as_str().unwrap().is_empty());
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_and_ordinary_messages_do_not_restart_or_rejudge_a_goal() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("auth.rs"), "pub fn refresh() {}\n").unwrap();

    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            // The cancelled first call does not consume a reply.
            text_response("Stopped old work; 2 + 2 = 4."),
            tool_response("different-task", "read", json!({"path":"city.txt"})),
            text_response("The capital of France is Paris."),
            text_response("Current goal is paused on auth.rs."),
        ]));
        main.pause_on_call.store(1, Ordering::SeqCst);

        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![]));

        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m6-stop-transcript",
            main.clone(),
            dec.clone(),
            Limits {
                max_consecutive_agent_wakes: 4,
                ..Limits::default()
            },
        );
        let session = Arc::new(session);
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();

        // Turn 1: Start goal and cancel mid-flight.
        let slash_handle = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .execute_agent_slash_batch(
                        vec![SlashInvocation {
                            command: "goal".into(),
                            raw_args: "Audit auth.rs token refresh".into(),
                        }],
                        None,
                        CancellationToken::new(),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), main.paused.notified())
            .await
            .expect("Turn 1 reached provider");
        session.interrupt();
        let t1_res = slash_handle.await.unwrap();
        assert!(
            matches!(t1_res, Err(microcrab_session::Error::Cancelled)),
            "{t1_res:?}"
        );

        let g_after_stop = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        let goal_id = g_after_stop["id"].as_str().unwrap().to_owned();
        assert_eq!(dec.calls.load(Ordering::SeqCst), 0);

        // Turn 2: Direct stop message supersedes Turn 1 (`OnTurnEnded(Cancelled)` -> paused)
        // and is answered directly -> NO Turn 3.
        let t2 = session
            .submit(SessionInput::text(
                "Stop working on the goal and tell me what 2+2 is",
            ))
            .await
            .unwrap();
        assert_eq!(t2.stop_reason, TurnStopReason::ModelCompleted);
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        assert_no_more_turns(&mut turns).await;
        let g_t2 = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(g_t2["status"], "paused");
        assert_eq!(g_t2["id"], goal_id);

        // Unrelated tool calls must leave the entire paused record unchanged.
        std::fs::write(dir.path().join("city.txt"), "Paris").unwrap();
        let t3 = session
            .submit(SessionInput::text("Which city is listed in city.txt?"))
            .await
            .unwrap();
        assert_eq!(t3.stop_reason, TurnStopReason::ModelCompleted);
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![3]);
        assert_no_more_turns(&mut turns).await;
        let retained_t2 = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(
            retained_t2["status"],
            "paused",
            "dec_calls={}, goal={retained_t2:?}",
            dec.calls.load(Ordering::SeqCst)
        );

        assert_eq!(main.calls.load(Ordering::SeqCst), 4);
        assert_eq!(retained_t2, g_t2);

        // Turn 4: Natural-language inquiry (and bare `/goal`) -> read-only, stays paused, 0 wakes.
        let t4 = session
            .submit(SessionInput::text(
                "What is the status of the current goal?",
            ))
            .await
            .unwrap();
        assert_eq!(t4.stop_reason, TurnStopReason::ModelCompleted);
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![4]);
        assert_no_more_turns(&mut turns).await;
        let bare = session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: String::new(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(bare.stop_reason, TurnStopReason::DirectSlash);
        assert!(bare.slash.unwrap().output.contains("(paused)"));
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![5]);

        assert_eq!(dec.calls.load(Ordering::SeqCst), 0);
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_race_restart_fence_and_travel() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("target.txt"), "hi\n").unwrap();

    // 2. Client cannot spoof Agent-owned `coding.goal` while `goal_eval` is in-flight,
    //    and cancelling in-flight `goal_eval` preserves a recoverable paused goal (never completed).
    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            tool_response("s1", "read", json!({"path": "target.txt"})),
            text_response("Turn 1 work done"),
            text_response("Turn 2 unrelated reply"),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Cancelled,
        ]));
        dec.hook_pause.store(1, Ordering::SeqCst);
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m6-stale-race",
            main,
            dec.clone(),
            Limits::default(),
        );
        let session = Arc::new(session);
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        let slash_handle = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .execute_agent_slash_batch(
                        vec![SlashInvocation {
                            command: "goal".into(),
                            raw_args: "Inspect target.txt safely".into(),
                        }],
                        None,
                        CancellationToken::new(),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), dec.hook_entered.notified())
            .await
            .expect("BeforeTurnComplete paused inside goal_eval");

        // Caller `Client` cannot tamper with Agent-owned `coding.goal` mid-evaluation.
        let spoof_err = session
            .state_handle()
            .change(VariablesChange {
                scoped_set: vec![ScopedVariableSet {
                    name: "coding.goal".into(),
                    value: json!({
                        "id": "g_spoofed",
                        "definition_revision": 1,
                        "status": "paused",
                        "objective": "Spoofed goal",
                        "acceptance_conditions": "Spoofed goal",
                        "constraints": [],
                        "reason": "",
                        "blocker": "",
                        "input_watermark_epoch": 0,
                        "input_watermark_gen": 0,
                        "input_watermark_item": -1
                    }),
                    visibility: VariableVisibility::Invisible,
                    persistence: VariablePersistence::Persisted,
                    editors: None,
                }],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(spoof_err, microcrab_session::Error::VariableForbidden(_)),
            "unexpected error: {spoof_err:?}"
        );
        // Release in-flight judge with `DecisionError::Cancelled` (without trapping Wasmtime):
        // goal stays safely paused and Turn 2 unrelated keeps it paused with 0 wakes.
        dec.hook_release.notify_one();
        slash_handle.await.unwrap().unwrap();
        let retained = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_ne!(retained["id"], "g_spoofed");
        assert_eq!(retained["status"], "paused");
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);

        session
            .submit(SessionInput::text(
                "Turn 2 unrelated after in-flight cancel",
            ))
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(dec.calls.load(Ordering::SeqCst), 1);
        let retained_t2 = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(
            retained_t2["status"],
            "paused",
            "dec_calls={}, goal={retained_t2:?}",
            dec.calls.load(Ordering::SeqCst)
        );
        session.close().await.unwrap();
    }

    // A replacement while BeforeTurnComplete is awaiting the Judge must survive.
    //    `live_witness_matches` detects newer goal `id` and returns `stale_discarded` without deleting it.
    {
        let main = Arc::new(ScriptedMainClient::new(vec![text_response(
            "Turn 1 paused at wake limit",
        )]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m6-true-stale-discarded",
            main,
            dec,
            Limits {
                max_consecutive_agent_wakes: 0,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Old goal to be replaced mid-judge".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let cp = session.checkpoint().await.unwrap();
        session.close().await.unwrap();

        // Allow test Client co-editing on `coding.goal` in restored snapshot so a real concurrent update
        // can simulate replacement across the `session::decision` await boundary.
        let mut cp_json = serde_json::to_value(&cp).unwrap();
        cp_json["state"]["variable_metadata"]["coding.goal"]["editors"] =
            json!(["agent", "client"]);
        // Seed an authorized turn. A new slash would restore agent-only ownership.
        let goal = &mut cp_json["state"]["invisible_variables"]["coding.goal"];
        goal["status"] = json!("active");
        goal["authorized_turn_id"] = json!(2);
        goal["initial_slash_turn_consumed"] = json!(false);
        let patched_cp: microcrab_session::Recover = serde_json::from_value(cp_json).unwrap();

        let rmain = Arc::new(ScriptedMainClient::new(vec![text_response("Turn 2 reply")]));
        let rdec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "completed"),
        ]));
        rdec.hook_pause.store(1, Ordering::SeqCst);
        let bytes = coding_wasm_bytes();
        let rhost = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
        let ragent = WasmAgent::load_selected(
            &bytes,
            WasmLimits::default(),
            rhost.clone(),
            "coding",
            "build",
        )
        .unwrap();
        let rrt = Runtime::new(
            ragent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(DenyAll),
        )
        .unwrap()
        .with_agent_binding(ragent.lifecycle())
        .unwrap();
        let restored = Arc::new(
            Session::restore(
                Session::builder_arc(rmain, rrt)
                    .session_id("m6-true-stale-discarded")
                    .host(rhost)
                    .agent(ragent.agents()[0].clone())
                    .decision_client(rdec.clone())
                    .journal_arc(Arc::new(MemoryJournal::new())),
                patched_cp,
            )
            .await
            .unwrap(),
        );
        restored.start().await.unwrap();
        let mut rturns = restored.subscribe_turns();

        let submit_handle = tokio::spawn({
            let restored = restored.clone();
            async move {
                restored
                    .submit(SessionInput::text("Evaluate current progress"))
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), rdec.hook_entered.notified())
            .await
            .expect("goal_eval paused inside BeforeTurnComplete");

        restored
            .state_handle()
            .change(VariablesChange {
                set: [(
                    "coding.goal".into(),
                    json!({
                        "id": "g_newer_race",
                        "definition_revision": 2,
                        "status": "paused",
                        "objective": "Newer concurrent goal",
                        "acceptance_conditions": "Newer concurrent goal",
                        "constraints": [],
                        "reason": "",
                        "blocker": "",
                        "input_watermark_epoch": 0,
                        "input_watermark_gen": 0,
                        "input_watermark_item": 0
                    }),
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            })
            .await
            .unwrap();
        rdec.hook_release.notify_one();
        submit_handle.await.unwrap().unwrap();
        assert_eq!(wait_for_completed_turns(&mut rturns, 1).await, vec![2]);
        assert_no_more_turns(&mut rturns).await;
        let final_goal = restored
            .state()
            .variables
            .get_all("coding.goal")
            .expect("stale completion verdict must not delete newer goal")
            .clone();
        assert_eq!(final_goal["id"], "g_newer_race");
        assert_eq!(final_goal["status"], "paused");
        restored.close().await.unwrap();
    }

    // 3. Restart cancellation fence WITHOUT prior `OnTurnEnded` settlement
    //    + history travel (`recover(cp1)`) recovery.
    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            text_response("Turn 1 baseline"),
            text_response("Interrupted before completion"),
        ]));
        main.pause_on_call.store(2, Ordering::SeqCst);
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m6-fence-travel",
            main.clone(),
            dec.clone(),
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        let session = Arc::new(session);
        session.start().await.unwrap();
        session
            .submit(SessionInput::text("Turn 1 baseline"))
            .await
            .unwrap();
        let cp1 = session.checkpoint().await.unwrap();

        // Interrupt Turn 2 mid-provider so `coding.goal` persists as orphaned `active` (`authorized_turn_id = 2`)
        // without prior `OnTurnEnded` settlement.
        let orphan_handle = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .execute_agent_slash_batch(
                        vec![SlashInvocation {
                            command: "goal".into(),
                            raw_args: "Orphaned task across restart".into(),
                        }],
                        None,
                        CancellationToken::new(),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), main.paused.notified())
            .await
            .expect("Turn 2 reached provider");
        session.interrupt();
        let orphan_res = orphan_handle.await.unwrap();
        assert!(
            matches!(orphan_res, Err(microcrab_session::Error::Cancelled)),
            "{orphan_res:?}"
        );

        let cp2 = session.checkpoint().await.unwrap();
        assert_eq!(
            cp2.state.variables.get_all("coding.goal").unwrap()["status"],
            "active"
        );
        session.close().await.unwrap();

        // Reopen cp2 -> send unrelated user message -> Turn 3 -> fence must treat orphaned active goal as paused.
        let bytes = coding_wasm_bytes();
        let rhost = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
        let ragent = WasmAgent::load_selected(
            &bytes,
            WasmLimits::default(),
            rhost.clone(),
            "coding",
            "build",
        )
        .unwrap();
        let rrt = Runtime::new(
            ragent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(DenyAll),
        )
        .unwrap()
        .with_agent_binding(ragent.lifecycle())
        .unwrap();
        let rmain = Arc::new(ScriptedMainClient::new(vec![text_response(
            "After restart reply",
        )]));
        let rdec = Arc::new(ScriptedNativeDecisionClient::new(vec![]));
        let restored = Session::restore(
            Session::builder_arc(rmain, rrt)
                .session_id("m6-fence-travel")
                .host(rhost)
                .agent(ragent.agents()[0].clone())
                .decision_client(rdec.clone())
                .journal_arc(Arc::new(MemoryJournal::new())),
            cp2,
        )
        .await
        .unwrap();
        restored.start().await.unwrap();
        let mut rturns = restored.subscribe_turns();
        restored
            .submit(SessionInput::text("Hello after restart"))
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut rturns, 1).await, vec![3]);
        assert_no_more_turns(&mut rturns).await;
        assert_eq!(
            restored.state().variables.get_all("coding.goal").unwrap()["status"],
            "paused"
        );
        // Travel back to cp1 -> coding.goal is absent.
        restored.recover(cp1).await.unwrap();
        assert!(restored.state().variables.get_all("coding.goal").is_none());
        restored.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn p1_review_sees_user_slash_and_body_without_generated_directive() {
    use microcrab_session::policy::{
        AskReply, Decision, PermissionError, PermissionFeatures, PermissionRequest, PolicySnapshot,
        SessionPermission,
    };
    struct WaitingAsk;
    #[async_trait::async_trait]
    impl SessionPermission for WaitingAsk {
        async fn evaluate(
            &self,
            policy: &PolicySnapshot,
            request: &PermissionRequest,
        ) -> Result<Decision, PermissionError> {
            microcrab_session::policy::evaluate(policy, request)
                .map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))
        }
        fn features(&self) -> PermissionFeatures {
            PermissionFeatures {
                interactive_ask: true,
                remembered_grants: false,
                live_edit: false,
            }
        }
        async fn ask(&self, _: &PermissionRequest) -> Result<AskReply, PermissionError> {
            std::future::pending().await
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
    let agent = WasmAgent::load_selected(
        &coding_wasm_bytes(),
        WasmLimits::default(),
        host.clone(),
        "coding",
        "build",
    )
    .unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(WaitingAsk),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let main = Arc::new(ScriptedMainClient::new(vec![
        tool_response("read_once", "read", json!({"path": "target.txt"})),
        text_response("Review denied."),
    ]));
    let judge = Arc::new(ScriptedNativeDecisionClient::new(vec![
        NativeDecisionStep::Expect("action_review", "deny_scope_exceeded"),
        NativeDecisionStep::Expect("goal_eval", "completed"),
    ]));
    let session = Session::builder_arc(main.clone(), runtime)
        .session_id("slash-review")
        .host(host)
        .agent(agent.agents()[0].clone())
        .decision_client(judge.clone())
        .permissions(PermissionConfig {
            review: true,
            overrides: vec![Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact("read".into())),
                args: vec![],
                action: Action::Ask,
            }],
            ..Default::default()
        })
        .journal_arc(Arc::new(MemoryJournal::new()))
        .build()
        .unwrap();
    session.start().await.unwrap();
    session
        .execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "Inspect target.txt".into(),
            }],
            Some(SessionInput::text("Read only.")),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    session.close().await.unwrap();
    let requests = judge.requests.lock().unwrap();
    let review = requests
        .iter()
        .find(|r| r.questions.contains_key("action_review"))
        .unwrap();
    let DecisionInput::Json(input) = &review.input else {
        panic!("expected review input")
    };
    assert_eq!(
        input["latest_direct_user_text"],
        "/goal Inspect target.txt\nRead only."
    );
    assert!(main.requests.lock().unwrap()[0].items.iter().any(|item|
        matches!(item, ContentItem::User {parts, ..} if parts.iter().any(|p|
            matches!(p, microcrab_protocol::InputPart::Text {text} if text.contains("Start persistent Coding goal"))
        ))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn replacement_is_literal_and_judge_failures_pause_without_reusing_receipts() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("target.txt"), "hi\n").unwrap();

    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            tool_response("r1", "read", json!({"path": "target.txt"})),
            text_response("Read target.txt"),
            text_response("Continuing with zero new tool calls"),
            text_response("Timeout case"),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Refuse("policy uncertainty"),
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
            NativeDecisionStep::Fail("judge timeout"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "coding-r4-refusal",
            main,
            dec.clone(),
            Limits {
                max_consecutive_agent_wakes: 0,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();

        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Inspect target.txt safely".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
        let g1 = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(g1["status"], "paused");
        assert!(
            g1["reason"]
                .as_str()
                .unwrap()
                .contains("policy uncertainty")
        );

        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "pause".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        {
            let reqs = dec.requests.lock().unwrap();
            let DecisionInput::Json(ref eval_input) = reqs[1].input else {
                panic!("expected Json DecisionInput");
            };
            assert_eq!(eval_input["latest_turn"]["latest_tool_receipts"], json!([]));
            let hist_str = serde_json::to_string(&eval_input["history_segments"]).unwrap();
            assert!(!hist_str.contains("target.txt"));
            assert_ne!(eval_input["goal_definition"]["id"], g1["id"]);
            assert_eq!(eval_input["goal_definition"]["objective"], "pause");
        }

        // Replacement + Judge timeout preserves recoverable goal and records reason.
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Inspect replacement timeout case".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![3]);
        let g2 = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(g2["status"], "paused");
        assert!(g2["reason"].as_str().unwrap().contains("timed out"));
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn coding_goal_exercises_every_core_wake_veto_reason() {
    let dir = tempfile::tempdir().unwrap();

    // 1. MaxWakeupsReached (`max_consecutive_agent_wakes = 0`).
    {
        let main = Arc::new(ScriptedMainClient::new(vec![text_response("partial work")]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "veto-max-wakes",
            main,
            dec,
            Limits {
                max_consecutive_agent_wakes: 0,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        let started = session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Run work with zero wakes".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(started.stop_reason, TurnStopReason::ModelCompleted);
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(
            session.last_wake_evaluation().unwrap().veto,
            Some(WakeVetoReason::MaxWakeupsReached)
        );
        session.close().await.unwrap();
    }

    // 2. BudgetExceeded (tight `max_context_bytes`).
    {
        let main = Arc::new(ScriptedMainClient::new(vec![text_response("partial")]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "veto-budget",
            main,
            dec,
            Limits {
                max_context_bytes: 550,
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Check tight context ceiling".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(
            session.last_wake_evaluation().unwrap().veto,
            Some(WakeVetoReason::BudgetExceeded)
        );
        session.close().await.unwrap();
    }

    // 3. InboxPreempted (arriving queued user message beats wake).
    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            text_response("turn 1 done"),
            text_response("preempted user reply"),
        ]));
        main.pause_on_call.store(1, Ordering::SeqCst);
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "veto-inbox",
            main.clone(),
            dec,
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        let session = Arc::new(session);
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        let mut wake_evals = session.subscribe_wake_evaluations();
        let slash_handle = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .execute_agent_slash_batch(
                        vec![SlashInvocation {
                            command: "goal".into(),
                            raw_args: "Exercise inbox preemption".into(),
                        }],
                        None,
                        CancellationToken::new(),
                    )
                    .await
            }
        });
        let eval_watcher = tokio::spawn(async move {
            loop {
                if let Some(ev) = wake_evals.borrow_and_update().clone()
                    && ev.turn_id == 1
                {
                    return ev;
                }
                wake_evals.changed().await.unwrap();
            }
        });
        tokio::time::timeout(Duration::from_secs(5), main.paused.notified())
            .await
            .expect("Turn 1 reached provider");
        session
            .queue_submission(
                "user interruption".into(),
                "op-preempt".into(),
                false,
                false,
            )
            .unwrap();
        main.release.notify_one();
        slash_handle.await.unwrap().unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 2).await, vec![1, 2]);
        let eval_t1 = tokio::time::timeout(Duration::from_secs(5), eval_watcher)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(eval_t1.veto, Some(WakeVetoReason::InboxPreempted));
        session.close().await.unwrap();
    }

    // 4. StuckDetected (two consecutive identical zero-tool `incomplete` outputs).
    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            text_response("no tools used here"),
            text_response("  no tools used here  "),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "veto-stuck",
            main,
            dec,
            Limits {
                max_consecutive_agent_wakes: 5,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Detect repeated zero-tool output".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 2).await, vec![1, 2]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(
            session.last_wake_evaluation().unwrap().veto,
            Some(WakeVetoReason::StuckDetected)
        );
        session.close().await.unwrap();
    }

    // 5. Cancelled (`session.interrupt()` during active Turn 1).
    {
        let main = Arc::new(ScriptedMainClient::new(vec![text_response("cancelled")]));
        main.pause_on_call.store(1, Ordering::SeqCst);
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "veto-cancelled",
            main.clone(),
            dec.clone(),
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        let session = Arc::new(session);
        session.start().await.unwrap();
        let slash_handle = tokio::spawn({
            let session = session.clone();
            async move {
                session
                    .execute_agent_slash_batch(
                        vec![SlashInvocation {
                            command: "goal".into(),
                            raw_args: "Cancel mid turn safely".into(),
                        }],
                        None,
                        CancellationToken::new(),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), main.paused.notified())
            .await
            .expect("Turn 1 reached provider");
        session.interrupt();
        let outcome = slash_handle.await.unwrap();
        assert!(
            matches!(outcome, Err(microcrab_session::Error::Cancelled)),
            "got {outcome:?}"
        );
        assert_eq!(dec.calls.load(Ordering::SeqCst), 0);
        // Superseding with an unrelated turn fires `OnTurnEnded(Cancelled)` -> fences active -> paused.
        let mut turns = session.subscribe_turns();
        session
            .submit(SessionInput::text("Follow-up after interrupt"))
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        assert_no_more_turns(&mut turns).await;
        let retained_t2 = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(
            retained_t2["status"],
            "paused",
            "dec_calls={}, goal={retained_t2:?}",
            dec.calls.load(Ordering::SeqCst)
        );
        session.close().await.unwrap();
    }
}

type MainClientHandler = Arc<dyn Fn(usize, &Content) -> Response + Send + Sync>;

struct CallbackMainClient {
    calls: AtomicUsize,
    handler: MainClientHandler,
}

#[async_trait::async_trait]
impl Client for CallbackMainClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn microcrab_session::Auditor,
        _vars: &dyn VariableView,
        _cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        Ok((self.handler)(idx, content))
    }
}

fn allow_shell_and_job_permissions() -> PermissionConfig {
    PermissionConfig {
        overrides: vec![
            Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact(SHELL_TOOL.into())),
                args: Vec::new(),
                action: Action::Allow,
            },
            Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact("job".into())),
                args: Vec::new(),
                action: Action::Allow,
            },
            Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact("apply_patch".into())),
                args: Vec::new(),
                action: Action::Allow,
            },
        ],
        ..PermissionConfig::default()
    }
}

fn build_coding_session_with_callback_client(
    root: &std::path::Path,
    session_id: &str,
    main: Arc<dyn Client>,
    native_decision: Arc<ScriptedNativeDecisionClient>,
    limits: Limits,
) -> Session {
    let bytes = coding_wasm_bytes();
    let host = Arc::new(NativeHost::new(root, ResourceLimits::default()).unwrap());
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "build",
    )
    .unwrap();
    let mut tools: Vec<ToolRegistration> = agent
        .tools()
        .into_iter()
        .map(ToolRegistration::Wasm)
        .collect();
    tools.push(ToolRegistration::Builtin(
        microcrab_session::runtime::BuiltinTool::Job,
    ));
    let runtime = Runtime::new(tools, Arc::new(DenyAll))
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
    let models = SessionModels::new(Model::from_client_with_identity(
        main,
        ModelIdentity {
            protocol: ModelProtocol::Generate(GenProtocol::OpenaiCompatible),
            model: "main-gen".into(),
            variant: None,
        },
    ));
    Session::builder_models(models, runtime)
        .session_id(session_id)
        .host(host)
        .agent(agent.agents()[0].clone())
        .decision_client(native_decision)
        .limits(limits)
        .permissions(allow_shell_and_job_permissions())
        .journal_arc(Arc::new(MemoryJournal::new()))
        .build()
        .unwrap()
}

fn extract_latest_job_handle(content: &Content, session_id: &str) -> Option<String> {
    content.items.iter().rev().find_map(|item| {
        let ContentItem::Tool { content, .. } = item else {
            return None;
        };
        if let Ok(parsed) = serde_json::from_str::<Value>(content)
            && let Some(eid) = parsed.get("execution_id").and_then(Value::as_u64)
        {
            return Some(format!("{session_id}/{eid}"));
        }
        None
    })
}

const SHELL_TOOL: &str = if cfg!(windows) { "pwsh" } else { "bash" };

#[tokio::test(flavor = "multi_thread")]
async fn m7_goal_evidence_provenance_r3_pre_mutation_and_readonly_completion() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("other.txt"), "unrelated\n").unwrap();
    std::fs::write(dir.path().join("lib.rs"), "pub fn ok() {}\n").unwrap();
    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            tool_response("r_miss", "read", json!({"path": "missing.txt"})),
            tool_response("g_ok", "glob", json!({"root": ".", "pattern": "*.rs"})),
            text_response("Turn 1 complete claim"),
            tool_response("r_other", "read", json!({"path": "other.txt"})),
            text_response("Turn 2 unrelated check"),
            tool_response(
                "w_create",
                "write",
                json!({"path": "missing.txt", "content": "fixed content\n"}),
            ),
            tool_response("r_fixed", "read", json!({"path": "missing.txt"})),
            text_response("Created and read missing.txt"),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
            NativeDecisionStep::Expect("goal_eval", "completed"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m7-r3-proof",
            main,
            dec.clone(),
            Limits {
                max_consecutive_agent_wakes: 5,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();

        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Inspect and ensure missing.txt exists".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 3).await, vec![1, 2, 3]);
        {
            let reqs = dec.requests.lock().unwrap();
            for req in &reqs[..2] {
                let DecisionInput::Json(input) = &req.input else {
                    panic!()
                };
                assert!(
                    !input["latest_turn"]["unresolved_failures"]
                        .as_array()
                        .unwrap()
                        .is_empty()
                );
            }
        }
        assert_no_more_turns(&mut turns).await;
        let g_end = session.state().variables.get_all("coding.goal").cloned();
        assert!(
            g_end.is_none(),
            "expected m7-r3-proof completion, got {g_end:?}"
        );
        session.close().await.unwrap();
    }

    // The Judge can accept read-only analysis without a shell call.

    {
        std::fs::write(dir.path().join("src.txt"), "FIXME: check token\n").unwrap();
        let main = Arc::new(ScriptedMainClient::new(vec![
            tool_response("gr1", "grep", json!({"root": ".", "pattern": "FIXME"})),
            tool_response("r1", "read", json!({"path": "src.txt"})),
            text_response("Found FIXME via grep and read."),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "completed"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m7-readonly",
            main,
            dec.clone(),
            Limits::default(),
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Find FIXME occurrences across workspace".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
        assert!(session.state().variables.get_all("coding.goal").is_none());
        {
            let reqs = dec.requests.lock().unwrap();
            let req_str = serde_json::to_string(&reqs[0].input).unwrap();
            assert!(req_str.contains("\"coding_tool\""), "{req_str}");
            assert!(req_str.contains("\"grep\""), "{req_str}");
        }
        session.close().await.unwrap();
    }

    // The Judge sees tool history before and after a mutation.
    {
        let secret_token = "SECRET_TOKEN_SHOULD_NOT_PERSIST_998877";
        let main = Arc::new(ScriptedMainClient::new(vec![
            tool_response(
                "sh1",
                SHELL_TOOL,
                json!({"command": format!("echo {secret_token} > $null; echo pre_ok")}),
            ),
            tool_response(
                "p1",
                "apply_patch",
                json!({
                    "patch": "*** Begin Patch\n*** Add File: edited.txt\n+updated\n*** End Patch",
                    "preconditions": [{"path": "edited.txt", "expected": "missing"}]
                }),
            ),
            text_response("Patched after check."),
            tool_response("sh2", SHELL_TOOL, json!({"command": "echo post_ok"})),
            text_response("Verified after patch."),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
            NativeDecisionStep::Expect("goal_eval", "completed"), // Post-mutation shell succeeds -> completed!
        ]));
        let (session, _) = {
            let bytes = coding_wasm_bytes();
            let host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
            let agent = WasmAgent::load_selected(
                &bytes,
                WasmLimits::default(),
                host.clone(),
                "coding",
                "build",
            )
            .unwrap();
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
            let s = Session::builder_arc(main, runtime)
                .session_id("m7-pre-mut-shell")
                .host(host)
                .agent(agent.agents()[0].clone())
                .decision_client(dec.clone())
                .limits(Limits {
                    max_consecutive_agent_wakes: 3,
                    ..Limits::default()
                })
                .permissions(allow_shell_and_job_permissions())
                .journal_arc(Arc::new(MemoryJournal::new()))
                .build()
                .unwrap();
            (s, agent)
        };
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Edit edited.txt and verify post-edit shell".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 2).await, vec![1, 2]);
        assert_no_more_turns(&mut turns).await;
        let g_end = session.state().variables.get_all("coding.goal").cloned();
        assert!(
            g_end.is_none(),
            "m7-pre-mut-shell expected completion, got {g_end:?}"
        );
        let dec_dump = serde_json::to_string(&*dec.requests.lock().unwrap()).unwrap();
        assert!(
            !dec_dump.contains(secret_token),
            "raw shell command/secret leaked into Judge request: {dec_dump}"
        );
        assert!(
            dec_dump.contains("\"source\":\"coding_tool\""),
            "{dec_dump}"
        );
        assert!(dec_dump.contains("\"outcome\":\"exit_0\""), "{dec_dump}");
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn background_job_receipts_and_three_strike_limit() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("README.md"), "# demo\n").unwrap();

    // 1. Background `shell` job (`background_job_started`) settled via Core `job` (`wait`) -> completes!
    {
        let sess_id = "m7-bg-job";
        let bg_cmd = if cfg!(windows) {
            "Start-Sleep -Milliseconds 400; Write-Output bg_ok"
        } else {
            "sleep 0.4; printf 'bg_ok\\n'"
        };
        let main = Arc::new(CallbackMainClient {
            calls: AtomicUsize::new(0),
            handler: Arc::new(move |idx, content| match idx {
                0 => tool_response("bg1", SHELL_TOOL, json!({"command": bg_cmd, "yield_ms": 0})),
                1 => text_response("Started background job."),
                2 => {
                    let handle = extract_latest_job_handle(content, sess_id).unwrap_or_else(|| {
                        panic!(
                            "background job handle in content: {}",
                            serde_json::to_string(content).unwrap_or_default()
                        )
                    });
                    tool_response("jw1", "job", json!({"action": "wait", "id": handle}))
                }
                _ => text_response("Background job settled via job wait."),
            }),
        });
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
            NativeDecisionStep::Expect("goal_eval", "completed"), // Settled via Core `job` -> completes!
        ]));
        let session = build_coding_session_with_callback_client(
            dir.path(),
            sess_id,
            main,
            dec.clone(),
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Run background job and verify terminal success".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 2).await, vec![1, 2]);
        assert_no_more_turns(&mut turns).await;
        assert!(session.state().variables.get_all("coding.goal").is_none());
        {
            let reqs = dec.requests.lock().unwrap();
            let t2_str = serde_json::to_string(&reqs[1].input).unwrap();
            assert!(t2_str.contains("\"session_tool\""), "{t2_str}");
            assert!(t2_str.contains("\"job\""), "{t2_str}");
        }
        session.close().await.unwrap();
    }
    // Three incomplete verdicts block further wakes. A replacement gets a fresh streak.
    {
        let main = Arc::new(ScriptedMainClient::new(vec![
            tool_response("s1", "read", json!({"path": "README.md"})),
            text_response("Attempt 1"),
            tool_response("s2", "read", json!({"path": "README.md"})),
            text_response("Attempt 2"),
            tool_response("s3", "read", json!({"path": "README.md"})),
            text_response("Attempt 3"),
            text_response("User resolved."),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"), // strike 1
            NativeDecisionStep::Expect("goal_eval", "incomplete"), // strike 2
            NativeDecisionStep::Expect("goal_eval", "incomplete"), // strike 3 -> BLOCKED!
            NativeDecisionStep::Expect("goal_eval", "completed"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m7-three-strikes",
            main,
            dec,
            Limits {
                max_consecutive_agent_wakes: 6,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();

        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Three strike non-passing block test".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        // Turn 1 -> Wake Turn 2 -> Wake Turn 3 (3rd strike -> blocked, NO Turn 4).
        assert_eq!(wait_for_completed_turns(&mut turns, 3).await, vec![1, 2, 3]);
        assert_no_more_turns(&mut turns).await;
        let blocked = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(blocked["status"], "blocked", "{blocked:?}");
        assert_eq!(blocked["eval_non_pass_streak"], 3);

        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "new instruction".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![4]);
        assert!(session.state().variables.get_all("coding.goal").is_none());
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn m7_latest_to_oldest_utf8_truncation_and_wake_byte_boundaries_r5() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("README.md"), "# demo\n").unwrap();

    // 1. Over-budget history truncation (> 24_576 bytes): keep mandatory objective/constraints & latest K segments,
    // dropping older segments cleanly (`truncated_older_segments > 0`).
    {
        let mut segs = Vec::new();
        for i in 1..=40usize {
            let marker = if i == 1 {
                "OLDEST_SEGMENT_MARKER_001"
            } else if i == 40 {
                "NEWEST_SEGMENT_MARKER_040"
            } else {
                "MIDDLE_SEGMENT"
            };
            segs.push(json!({
                "seq": i,
                "turn_id": i,
                "source": "coding_tool",
                "tool": "read",
                "kind": "inspect",
                "scope": format!("file_{i}.rs"),
                "outcome": "ok",
                "summary": format!("{marker}_{}", "中文字符".repeat(180))
            }));
        }

        let main2 = Arc::new(ScriptedMainClient::new(vec![text_response("t1 paused")]));
        let dec2 = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
        ]));
        let (s2, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m7-trunc-cp",
            main2,
            dec2,
            Limits {
                max_consecutive_agent_wakes: 0,
                ..Limits::default()
            },
        );
        s2.start().await.unwrap();
        let mut t2 = s2.subscribe_turns();
        s2.execute_agent_slash_batch(
            vec![SlashInvocation {
                command: "goal".into(),
                raw_args: "MANDATORY_OBJ_TOKEN: retain continuous history safely".into(),
            }],
            Some(SessionInput::text(
                "MANDATORY_CONSTRAINT_TOKEN: never drop constraints",
            )),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(wait_for_completed_turns(&mut t2, 1).await, vec![1]);
        let cp = s2.checkpoint().await.unwrap();
        s2.close().await.unwrap();

        let mut cp_json = serde_json::to_value(&cp).unwrap();
        cp_json["state"]["invisible_variables"]["coding.goal"]["history_segments"] = json!(segs);
        cp_json["state"]["invisible_variables"]["coding.goal"]["next_segment_seq"] = json!(41);
        // Seed an authorized evaluation to isolate the history budget from admission.
        let goal = &mut cp_json["state"]["invisible_variables"]["coding.goal"];
        goal["status"] = json!("active");
        goal["authorized_turn_id"] = json!(2);
        goal["initial_slash_turn_consumed"] = json!(false);
        let patched_cp: microcrab_session::Recover = serde_json::from_value(cp_json).unwrap();

        let bytes = coding_wasm_bytes();
        let rhost = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
        let ragent = WasmAgent::load_selected(
            &bytes,
            WasmLimits::default(),
            rhost.clone(),
            "coding",
            "build",
        )
        .unwrap();
        let rrt = Runtime::new(
            ragent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(DenyAll),
        )
        .unwrap()
        .with_agent_binding(ragent.lifecycle())
        .unwrap();
        let rmain = Arc::new(ScriptedMainClient::new(vec![text_response(
            "Verified with retained history",
        )]));
        let rdec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "completed"),
        ]));
        let restored = Session::restore(
            Session::builder_arc(rmain, rrt)
                .session_id("m7-trunc-cp")
                .host(rhost)
                .agent(ragent.agents()[0].clone())
                .decision_client(rdec.clone())
                .journal_arc(Arc::new(MemoryJournal::new())),
            patched_cp,
        )
        .await
        .unwrap();
        restored.start().await.unwrap();
        let mut rturns = restored.subscribe_turns();
        restored
            .submit(SessionInput::text("LATEST_USER_DECLARATION_MARKER"))
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut rturns, 1).await, vec![2]);
        {
            let reqs = rdec.requests.lock().unwrap();
            let DecisionInput::Json(ref input_json) = reqs[0].input else {
                panic!("expected Json input");
            };
            let total = input_json["history_window"]["total_segments"]
                .as_u64()
                .unwrap();
            let retained = input_json["history_window"]["retained_segments"]
                .as_u64()
                .unwrap();
            let truncated = input_json["history_window"]["truncated_older_segments"]
                .as_u64()
                .unwrap();
            assert_eq!(total, 40);
            assert!(retained > 0 && retained < 40, "retained={retained}");
            assert_eq!(retained + truncated, total);
            let serialized = serde_json::to_string(input_json).unwrap();
            assert!(serialized.contains("MANDATORY_OBJ_TOKEN"), "{serialized}");
            assert!(
                serialized.contains("MANDATORY_CONSTRAINT_TOKEN"),
                "{serialized}"
            );
            assert!(
                serialized.contains("LATEST_USER_DECLARATION_MARKER"),
                "{serialized}"
            );
            assert!(
                serialized.contains("NEWEST_SEGMENT_MARKER_040"),
                "{serialized}"
            );
            assert!(
                !serialized.contains("OLDEST_SEGMENT_MARKER_001"),
                "{serialized}"
            );
        }
        restored.close().await.unwrap();
    }

    // 2. R5 UTF-8 byte limits on wake prompt: 700 CJK chars (2100 B, ok) and > 4096 UTF-8 bytes
    // (1350 CJK chars -> pauses cleanly on UTF-8 boundary without mid-codepoint split or panic).
    {
        let cjk_700 = "汉".repeat(700);
        let main = Arc::new(ScriptedMainClient::new(vec![
            text_response("partial"),
            tool_response("r_cjk", "read", json!({"path": "README.md"})),
            text_response("done"),
        ]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
            NativeDecisionStep::Expect("goal_eval", "completed"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m7-r5-700cjk",
            main,
            dec,
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: cjk_700,
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 2).await, vec![1, 2]);
        assert!(session.state().variables.get_all("coding.goal").is_none());
        session.close().await.unwrap();
    }

    // Exact 4097+ UTF-8 bytes pauses cleanly instead of panicking or overflowing wake prompt limit.
    {
        let oversized_cjk = "测".repeat(1366); // 4098 UTF-8 bytes
        let main = Arc::new(ScriptedMainClient::new(vec![text_response("oversized")]));
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "incomplete"),
        ]));
        let (session, _) = build_coding_session_with_native_decision(
            dir.path(),
            "m7-r5-over4096",
            main,
            dec,
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: oversized_cjk,
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
        assert_no_more_turns(&mut turns).await;
        let paused = session
            .state()
            .variables
            .get_all("coding.goal")
            .unwrap()
            .clone();
        assert_eq!(paused["status"], "paused", "{paused:?}");
        assert!(
            paused["reason"].as_str().unwrap().contains("4096"),
            "{paused:?}"
        );
        session.close().await.unwrap();
    }

    // The Judge sees a cancelled job and owns the verdict even with unresolved failures.
    {
        let sess_id = "m7-bg-job-cancelled";
        let bg_cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 5; Write-Output never"
        } else {
            "sleep 5; printf 'never\\n'"
        };
        let main = Arc::new(CallbackMainClient {
            calls: AtomicUsize::new(0),
            handler: Arc::new(move |idx, content| match idx {
                0 => tool_response(
                    "bg_c1",
                    SHELL_TOOL,
                    json!({"command": bg_cmd, "yield_ms": 0}),
                ),
                1 => {
                    let handle = extract_latest_job_handle(content, sess_id)
                        .expect("background handle in Turn 1");
                    tool_response("jc1", "job", json!({"action": "cancel", "id": handle}))
                }
                2 => text_response("Cancelled job."),
                _ => panic!("unexpected verification wake"),
            }),
        });
        let dec = Arc::new(ScriptedNativeDecisionClient::new(vec![
            NativeDecisionStep::Expect("goal_eval", "completed"),
        ]));
        let session = build_coding_session_with_callback_client(
            dir.path(),
            sess_id,
            main,
            dec.clone(),
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
        );
        session.start().await.unwrap();
        let mut turns = session.subscribe_turns();
        session
            .execute_agent_slash_batch(
                vec![SlashInvocation {
                    command: "goal".into(),
                    raw_args: "Run job and ensure non-cancelled completion".into(),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
        assert_no_more_turns(&mut turns).await;
        assert!(session.state().variables.get_all("coding.goal").is_none());
        {
            let reqs = dec.requests.lock().unwrap();
            let DecisionInput::Json(input) = &reqs[0].input else {
                panic!()
            };
            assert!(
                !input["latest_turn"]["unresolved_failures"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
        }
        session.close().await.unwrap();
    }
}
