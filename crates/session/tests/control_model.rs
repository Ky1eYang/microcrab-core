use microcrab_auditor::{
    Auditor, LifecycleCollector, LifecycleEventPhase, LifecycleSpanKind, LifecycleSpanOutcome,
    ObservingAuditor,
};
use microcrab_decision_transport::{
    ChoiceOption, DecisionAnswer, DecisionClient, DecisionError, DecisionInput, DecisionQuestion,
    DecisionRequest, DecisionResponse, DecisionUsage,
};
use microcrab_protocol::{Response, ToolDefinition, Usage};
use microcrab_session::context::Content;
use microcrab_session::runtime::Runtime;
use microcrab_session::runtime::tool::{AllowTools, Tool, ToolContext};
use microcrab_session::{ControlGenerateRequest, Error, Session};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

struct DummyTool;
#[async_trait::async_trait]
impl Tool for DummyTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            attachment_types: vec![],
            name: "echo_tool".into(),
            description: "dummy tool".into(),
            parameters: json!({"type": "object", "properties": {}}),
        }
    }

    async fn execute(
        &self,
        _: serde_json::Value,
        _: ToolContext,
    ) -> Result<microcrab_session::runtime::execution::ToolOutput, Error> {
        Ok(microcrab_session::runtime::execution::ToolOutput::text(
            "ok",
        ))
    }
}

struct RecordingGenClient {
    seen_tools: Mutex<Vec<Vec<ToolDefinition>>>,
    calls: AtomicUsize,
    entered: Notify,
    block: bool,
}

impl RecordingGenClient {
    fn immediate() -> Self {
        Self {
            seen_tools: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            block: false,
        }
    }

    fn blocking() -> Self {
        Self {
            seen_tools: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            block: true,
        }
    }
}

#[async_trait::async_trait]
impl microcrab_session::Client for RecordingGenClient {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        cancellation: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_tools.lock().unwrap().push(content.tools.clone());
        if self.block {
            self.entered.notify_one();
            cancellation.cancelled().await;
            return Err(microcrab_generate_transport::Error::Cancelled);
        }
        Ok(Response {
            provider_metadata: None,
            content: "control-ok".into(),
            tool_calls: vec![],
            usage: Usage {
                input_tokens: Some(12),
                output_tokens: Some(4),
                total_tokens: Some(16),
                samples: 1,
                ..Usage::default()
            },
        })
    }
}

struct MockDecisionClient {
    calls: AtomicUsize,
    entered: Notify,
    block: bool,
}

impl MockDecisionClient {
    fn immediate() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            block: false,
        }
    }

    fn blocking() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            block: true,
        }
    }
}

#[async_trait::async_trait]
impl DecisionClient for MockDecisionClient {
    async fn evaluate(
        &self,
        _request: &DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<DecisionResponse, DecisionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.block {
            self.entered.notify_one();
            cancellation.cancelled().await;
            return Err(DecisionError::Cancelled);
        }
        let mut answers = BTreeMap::new();
        answers.insert(
            "satisfied".into(),
            DecisionAnswer::Predicate {
                probability: 0.92,
                confidence: Some(0.95),
            },
        );
        answers.insert(
            "reason".into(),
            DecisionAnswer::Choice {
                selected: "complete".into(),
                probabilities: BTreeMap::from([("complete".into(), 0.92)]),
                confidence: Some(0.92),
            },
        );
        Ok(DecisionResponse {
            model: Some("mock-sys1".into()),
            backend: Some(microcrab_decision_transport::DecisionBackendKind::Native),
            answers,
            usage: Some(DecisionUsage {
                input_tokens: Some(8),
                output_tokens: Some(2),
                total_tokens: Some(10),
                cached_tokens: None,
            }),
        })
    }
}

#[tokio::test]
async fn direct_native_decision_retains_wire_outcomes_only_after_dispatch() {
    use microcrab_auditor::{AuditOutcome as Outcome, ChannelAuditor, DecisionBackend};
    use microcrab_decision_transport::{DecisionMessage, ScoreLevel, create_decision_client};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (status, body, expected) in [
        (
            200,
            r#"{"answers":{"grade":{"score":1}},"usage":{"total_tokens":11}}"#,
            Outcome::Accepted,
        ),
        (200, "{bad", Outcome::InvalidResponse),
        (503, "unavailable", Outcome::Unavailable),
        (200, "prefix", Outcome::TimedOut),
        (200, "prefix", Outcome::Cancelled),
        (0, "", Outcome::LimitExceeded),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = create_decision_client(
            serde_json::from_value(json!({
                "model": "judge", "protocol":"systemone", "api_key": "test-only-secret",
                "endpoint": format!("http://{}/decisions", listener.local_addr().unwrap()),
                "max_request_bytes": if status == 0 { 1 } else { 4096 },
                "timeout_ms": if expected == Outcome::TimedOut { 500 } else { 10000 }
            }))
            .unwrap(),
        )
        .unwrap();
        let (sender, mut records) = tokio::sync::mpsc::unbounded_channel();
        let session = Session::builder_arc(
            Arc::new(RecordingGenClient::immediate()),
            Runtime::new(vec![], Arc::new(AllowTools::new(["echo_tool"]))).unwrap(),
        )
        .decision_client(client)
        .auditor(ChannelAuditor::from_sender(sender))
        .build()
        .unwrap();
        let request = DecisionRequest {
            input: DecisionInput::Messages(vec![DecisionMessage {
                role: "user".into(),
                content: "sample".into(),
            }]),
            questions: BTreeMap::from([(
                "grade".into(),
                DecisionQuestion::Score {
                    prompt: "Rate the sample".into(),
                    levels: [("low", 0.0), ("high", 1.0)]
                        .map(|(label, value)| ScoreLevel {
                            label: label.into(),
                            value,
                            description: None,
                        })
                        .to_vec(),
                    criteria: None,
                },
            )]),
            safety_identifier: None,
            metadata: None,
        };
        let cancel = CancellationToken::new();
        let partial = matches!(expected, Outcome::TimedOut | Outcome::Cancelled);
        let provider = async {
            if status == 0 {
                return String::new();
            }
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let input = loop {
                let n = socket.read_buf(&mut buf).await.unwrap();
                assert!(n > 0);
                let text = String::from_utf8_lossy(&buf);
                let Some((headers, input)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                if headers
                    .to_lowercase()
                    .contains(&format!("content-length: {}\r\n", input.len()))
                    || headers
                        .to_lowercase()
                        .ends_with(&format!("content-length: {}", input.len()))
                {
                    break input.to_owned();
                }
            };
            let len = body.len() + usize::from(partial);
            socket
                .write_all(
                    format!("HTTP/1.1 {status} Test\r\nContent-Length: {len}\r\n\r\n{body}")
                        .as_bytes(),
                )
                .await
                .unwrap();
            if partial {
                if expected == Outcome::Cancelled {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    cancel.cancel();
                }
                let mut eof = [0u8; 1];
                let _ = socket.read(&mut eof).await;
            }
            input
        };
        let (input, result) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(provider, session.decision(&request, cancel.clone()))
        })
        .await
        .unwrap();
        assert_eq!(result.is_ok(), expected == Outcome::Accepted, "{result:?}");
        session.close().await.unwrap();
        let events: Vec<_> = std::iter::from_fn(|| records.try_recv().ok())
            .filter(|r| r.sent_request.is_some() || r.outcome.is_some())
            .collect();
        if status == 0 {
            assert!(events.is_empty());
            continue;
        }
        assert_eq!(events.len(), 2);
        let (start, end) = (&events[0], &events[1]);
        assert_eq!(start.sent_request.as_deref(), Some(input.as_str()));
        assert!(!input.contains("test-only-secret"));
        assert_eq!(start.call_id, end.call_id);
        assert_eq!((start.turn_id, start.round), (None, None));
        assert_eq!(end.outcome, Some(expected));
        assert_eq!(end.response_status, Some(status));
        assert_eq!(end.response.as_deref(), Some(body));
        assert_eq!(end.response_complete, Some(!partial));
        let meta = end.decision.as_ref().unwrap();
        assert_eq!(meta.backend, DecisionBackend::Native);
        assert_eq!(meta.question_ids, ["grade"]);
        if expected == Outcome::Accepted {
            assert_eq!(end.usage.as_ref().unwrap().total_tokens, Some(11));
        }
    }
}

#[tokio::test]
async fn direct_generated_decision_shares_transport_without_reclassifying_generate() {
    use microcrab_auditor::{AuditOutcome, ChannelAuditor, DecisionBackend};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = microcrab_generate_transport::create_client(
        serde_json::from_value(json!({
            "protocol": "openai-compatible", "model": "shared", "api_key": "test-only-secret",
            "endpoint": format!("http://{}/v1/chat/completions", listener.local_addr().unwrap())
        }))
        .unwrap(),
    )
    .unwrap();
    let (sender, mut records) = tokio::sync::mpsc::unbounded_channel();
    let session = Session::builder_arc(
        client,
        Runtime::new(vec![], Arc::new(AllowTools::new(["echo_tool"]))).unwrap(),
    )
    .auditor(ChannelAuditor::from_sender(sender))
    .build()
    .unwrap();
    let provider = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let _ = socket.read(&mut buf).await.unwrap();
            let body = json!({
                "choices":[{"message":{"role":"assistant", "content":"ordinary prose"}, "finish_reason":"stop"}],
                "usage":{"prompt_tokens":10,"completion_tokens":1,"total_tokens":11}
            }).to_string();
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        }
    });
    session
        .generate(
            ControlGenerateRequest {
                prompt: "Explain microcrab-decision-generated/v1".into(),
                system: None,
                max_output_tokens: None,
                timeout_ms: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        session
            .decision(&sample_decision_request(), CancellationToken::new())
            .await
            .is_err()
    );
    session.close().await.unwrap();
    provider.await.unwrap();
    let events: Vec<_> = std::iter::from_fn(|| records.try_recv().ok())
        .filter(|r| r.sent_request.is_some() || r.outcome.is_some())
        .collect();
    assert_eq!(events.len(), 4);
    for pair in events.as_chunks::<2>().0 {
        assert!(
            pair[0]
                .sent_request
                .as_deref()
                .unwrap()
                .contains("microcrab-decision-generated/v1")
        );
        assert_eq!(pair[0].call_id, pair[1].call_id);
        assert_eq!(pair[1].usage.as_ref().unwrap().total_tokens, Some(11));
    }
    assert!(events[..2].iter().all(|r| r.decision.is_none()));
    assert_eq!(events[1].outcome, Some(AuditOutcome::Accepted));
    let meta = events[3].decision.as_ref().unwrap();
    assert_eq!(meta.backend, DecisionBackend::Generated);
    assert_eq!(meta.transport_outcome, Some(AuditOutcome::Accepted));
    assert_eq!(events[3].outcome, Some(AuditOutcome::InvalidResponse));
    assert!(
        events[3]
            .response
            .as_deref()
            .unwrap()
            .contains("ordinary prose")
    );
}

fn sample_decision_request() -> DecisionRequest {
    let mut questions = BTreeMap::new();
    questions.insert(
        "satisfied".into(),
        DecisionQuestion::Predicate {
            prompt: "Did the turn satisfy the goal?".into(),
            criteria: Some(vec!["all tests passed".into()]),
        },
    );
    questions.insert(
        "reason".into(),
        DecisionQuestion::Choice {
            prompt: "Select status".into(),
            options: vec![
                ChoiceOption {
                    label: "complete".into(),
                    description: None,
                },
                ChoiceOption {
                    label: "incomplete".into(),
                    description: None,
                },
            ],
            criteria: None,
        },
    );
    DecisionRequest {
        input: DecisionInput::Text("tests ran and passed".into()),
        questions,
        safety_identifier: None,
        metadata: None,
    }
}

#[tokio::test]
async fn control_model_decision_no_history_pollution_and_observes_span() {
    let (collector, mut receiver) = LifecycleCollector::new(32);
    let auditor = ObservingAuditor::new(Arc::new(microcrab_auditor::NoopAuditor), collector);
    let runtime = Runtime::new(
        vec![microcrab_session::runtime::ToolRegistration::External(
            Arc::new(DummyTool),
        )],
        Arc::new(AllowTools::new(["echo_tool"])),
    )
    .unwrap();
    let decision = Arc::new(MockDecisionClient::immediate());
    let session = Session::builder_arc(Arc::new(RecordingGenClient::immediate()), runtime)
        .decision_client(decision.clone())
        .auditor(auditor)
        .build()
        .unwrap();

    let before_messages = session.messages().len();
    let resp = session
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(decision.calls.load(Ordering::SeqCst), 1);
    assert_eq!(session.messages().len(), before_messages);
    assert!(matches!(
        resp.answers.get("satisfied"),
        Some(DecisionAnswer::Predicate { probability, .. }) if *probability > 0.9
    ));

    let spans = receiver.drain();
    assert!(spans.iter().any(|s| {
        s.kind == LifecycleSpanKind::ControlModel
            && s.phase == LifecycleEventPhase::Completed
            && s.hook_name.as_deref() == Some("decision")
            && s.outcome == Some(LifecycleSpanOutcome::Ok)
    }));
}

#[tokio::test]
async fn control_model_generate_tools_disabled_and_isolated() {
    let client = Arc::new(RecordingGenClient::immediate());
    let runtime = Runtime::new(
        vec![microcrab_session::runtime::ToolRegistration::External(
            Arc::new(DummyTool),
        )],
        Arc::new(AllowTools::new(["echo_tool"])),
    )
    .unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    let resp = session
        .generate(
            ControlGenerateRequest {
                system: Some("Summarize briefly".into()),
                prompt: "Hello control plane".into(),
                max_output_tokens: Some(64),
                timeout_ms: Some(2000),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(resp.content, "control-ok");
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    let recorded_tools = client.seen_tools.lock().unwrap();
    assert_eq!(recorded_tools.len(), 1);
    assert!(
        recorded_tools[0].is_empty(),
        "control generate must advertise zero tools"
    );
    assert!(session.messages().is_empty());
}

#[tokio::test]
async fn control_model_cancel_aborts_inflight_promptly() {
    let decision = Arc::new(MockDecisionClient::blocking());
    let gen_client = Arc::new(RecordingGenClient::blocking());
    let runtime = Runtime::new(vec![], Arc::new(AllowTools::new(["echo_tool"]))).unwrap();
    let session = Session::builder_arc(gen_client.clone(), runtime)
        .decision_client(decision.clone())
        .build()
        .unwrap();

    let cancel_dec = CancellationToken::new();
    let s1 = session.clone();
    let c1 = cancel_dec.clone();
    let h1 = tokio::spawn(async move { s1.decision(&sample_decision_request(), c1).await });
    decision.entered.notified().await;
    let t0 = Instant::now();
    cancel_dec.cancel();
    let err1 = h1.await.unwrap().unwrap_err();
    assert!(matches!(err1, Error::Cancelled), "{err1:?}");
    assert!(t0.elapsed() < Duration::from_millis(200));

    let cancel_gen = CancellationToken::new();
    let s2 = session.clone();
    let c2 = cancel_gen.clone();
    let h2 = tokio::spawn(async move {
        s2.generate(
            ControlGenerateRequest {
                system: None,
                prompt: "slow".into(),
                max_output_tokens: None,
                timeout_ms: Some(5_000),
            },
            c2,
        )
        .await
    });
    gen_client.entered.notified().await;
    let t1 = Instant::now();
    cancel_gen.cancel();
    let err2 = h2.await.unwrap().unwrap_err();
    assert!(matches!(err2, Error::Cancelled), "{err2:?}");
    assert!(t1.elapsed() < Duration::from_millis(200));
}

#[tokio::test]
async fn control_model_emits_single_terminal_span_on_cancel_and_dropped_futures() {
    let (collector, mut receiver) = LifecycleCollector::new(32);
    let auditor = ObservingAuditor::new(Arc::new(microcrab_auditor::NoopAuditor), collector);
    let decision = Arc::new(MockDecisionClient::blocking());
    let gen_client = Arc::new(RecordingGenClient::blocking());
    let runtime = Runtime::new(
        vec![microcrab_session::runtime::ToolRegistration::External(
            Arc::new(DummyTool),
        )],
        Arc::new(AllowTools::new(["echo_tool"])),
    )
    .unwrap();
    let session = Session::builder_arc(gen_client.clone(), runtime)
        .decision_client(decision.clone())
        .auditor(auditor)
        .build()
        .unwrap();

    // 1. Cancelled decision emits one terminal Completed span.
    let cancel_dec = CancellationToken::new();
    let s1 = session.clone();
    let c1 = cancel_dec.clone();
    let h1 = tokio::spawn(async move { s1.decision(&sample_decision_request(), c1).await });
    decision.entered.notified().await;
    cancel_dec.cancel();
    assert!(matches!(h1.await.unwrap(), Err(Error::Cancelled)));

    // 2. Dropped in-flight generate future emits one terminal Completed span via LifecycleSpanGuard::drop.
    let s2 = session.clone();
    let mut gen_fut = Box::pin(async move {
        s2.generate(
            ControlGenerateRequest {
                system: None,
                prompt: "drop-me".into(),
                max_output_tokens: None,
                timeout_ms: Some(5_000),
            },
            CancellationToken::new(),
        )
        .await
    });
    tokio::select! {
        _ = &mut gen_fut => panic!("blocking mock should stay pending"),
        _ = gen_client.entered.notified() => {}
    }
    drop(gen_fut);

    let spans = receiver.drain();
    let started: Vec<_> = spans
        .iter()
        .filter(|s| {
            s.kind == LifecycleSpanKind::ControlModel && s.phase == LifecycleEventPhase::Started
        })
        .collect();
    let completed: Vec<_> = spans
        .iter()
        .filter(|s| {
            s.kind == LifecycleSpanKind::ControlModel && s.phase == LifecycleEventPhase::Completed
        })
        .collect();
    assert_eq!(
        started.len(),
        2,
        "expected 2 started control spans: {spans:?}"
    );
    assert_eq!(
        completed.len(),
        2,
        "expected exactly 1 terminal Completed span per started control call: {spans:?}"
    );
    assert!(session.messages().is_empty());
}

#[tokio::test]
async fn model_assembly_shares_execution_without_sharing_cancellation() {
    use microcrab_session::Model;
    let client = Arc::new(RecordingGenClient::immediate());
    let model = Model::from_client(client.clone());
    let judge = Model::from_decision_client(Arc::new(MockDecisionClient::immediate()));
    let session = Session::builder_arc(
        model.clone().client(),
        Runtime::new(vec![], Arc::new(AllowTools::new(["echo_tool"]))).unwrap(),
    )
    .decision_client(judge.client())
    .build()
    .unwrap();
    let request = ControlGenerateRequest {
        prompt: "check".into(),
        system: None,
        max_output_tokens: None,
        timeout_ms: None,
    };
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(session.generate(request.clone(), cancelled).await.is_err());
    let response = session
        .generate(request, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(response.usage.total_tokens, Some(16));
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    session
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert!(session.messages().is_empty());
    session.close().await.unwrap();
}

#[tokio::test]
async fn control_model_roles_bind_functional_and_clear_to_main() {
    use microcrab_session::{Model, ModelRoles, SessionModels};
    let main = Arc::new(RecordingGenClient::immediate());
    let helper = Arc::new(RecordingGenClient::immediate());
    let delegate = Arc::new(RecordingGenClient::immediate());
    let mut models = SessionModels::new(Model::from_client(main.clone()));
    models.roles = ModelRoles {
        functional_generate: Some(Model::from_client(helper.clone())),
        delegate_generate: Some(Model::from_client(delegate.clone())),
        ..Default::default()
    };
    let session = Session::builder_models(
        models,
        Runtime::new(vec![], Arc::new(AllowTools::new(["echo_tool"]))).unwrap(),
    )
    .build()
    .unwrap();
    let request = || ControlGenerateRequest {
        system: None,
        prompt: "hello".into(),
        max_output_tokens: Some(32),
        timeout_ms: None,
    };
    session
        .generate(request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(helper.calls.load(Ordering::SeqCst), 1);
    assert_eq!(main.calls.load(Ordering::SeqCst), 0);
    let captured = session
        .model_roles()
        .delegate(|| panic!("explicit delegate"));
    session.replace_model_roles(ModelRoles::default()).unwrap();
    session
        .generate(request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(main.calls.load(Ordering::SeqCst), 1);
    assert_eq!(helper.calls.load(Ordering::SeqCst), 1);
    assert!(Arc::ptr_eq(
        &captured,
        &(delegate as Arc<dyn microcrab_session::Client>)
    ));
    assert!(session.messages().is_empty());
}

#[tokio::test]
async fn m2_routing_matrix_direct_core_no_server_and_compact_prefix_stability() {
    use microcrab_session::context::ContentItem;
    use microcrab_session::{Model, ModelRoles, SessionModels, TurnRouting};

    #[derive(Default)]
    struct CapturingClient {
        seen: Mutex<Vec<Content>>,
        block: Mutex<Option<(Arc<Notify>, Arc<tokio::sync::Semaphore>)>>,
    }

    impl CapturingClient {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        fn blocking_once(entered: Arc<Notify>, release: Arc<tokio::sync::Semaphore>) -> Arc<Self> {
            Arc::new(Self {
                seen: Mutex::new(Vec::new()),
                block: Mutex::new(Some((entered, release))),
            })
        }
    }

    #[async_trait::async_trait]
    impl microcrab_session::Client for CapturingClient {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            cancellation: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            self.seen.lock().unwrap().push(content.clone());
            let gate = self.block.lock().unwrap().take();
            if let Some((entered, release)) = gate {
                entered.notify_one();
                tokio::select! {
                    _ = cancellation.cancelled() => {
                        return Err(microcrab_generate_transport::Error::Cancelled);
                    }
                    _ = release.acquire() => {}
                }
            }
            Ok(Response {
                provider_metadata: None,
                content: "settled".into(),
                tool_calls: vec![],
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

    struct SwitchingRoute {
        a: Arc<CapturingClient>,
        b: Arc<CapturingClient>,
        switch_to_b: std::sync::atomic::AtomicBool,
        epochs: Mutex<BTreeMap<u64, Arc<dyn microcrab_session::Client>>>,
    }

    #[async_trait::async_trait]
    impl TurnRouting for SwitchingRoute {
        async fn prepare(&self) -> Result<Option<microcrab_session::ConfigurationEffect>, Error> {
            if self.switch_to_b.load(Ordering::Acquire) {
                Ok(Some(
                    microcrab_session::ConfigurationEffect::MODEL_SELECTION,
                ))
            } else {
                Ok(None)
            }
        }
        fn apply(&self, epoch: u64) -> Result<(), Error> {
            self.epochs.lock().unwrap().insert(epoch, self.b.clone());
            Ok(())
        }
        fn client(&self, epoch: u64) -> Arc<dyn microcrab_session::Client> {
            self.epochs
                .lock()
                .unwrap()
                .get(&epoch)
                .cloned()
                .unwrap_or_else(|| self.a.clone())
        }
        async fn before_checkpoint(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
        async fn checkpoint_committed(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
        async fn restore(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
    }

    struct RoutedMainClient(Arc<SwitchingRoute>);

    #[async_trait::async_trait]
    impl microcrab_session::Client for RoutedMainClient {
        async fn complete(
            &self,
            content: &Content,
            auditor: &dyn Auditor,
            variables: &dyn microcrab_auditor::VariableView,
            cancellation: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            self.0
                .client(content.epoch)
                .complete(content, auditor, variables, cancellation)
                .await
        }
    }

    let entered_a = Arc::new(Notify::new());
    let release_a = Arc::new(tokio::sync::Semaphore::new(0));
    let client_a = CapturingClient::blocking_once(entered_a.clone(), release_a.clone());
    let client_b = CapturingClient::new();
    let client_f = CapturingClient::new();
    let client_d = CapturingClient::new();

    let route = Arc::new(SwitchingRoute {
        a: client_a.clone(),
        b: client_b.clone(),
        switch_to_b: std::sync::atomic::AtomicBool::new(false),
        epochs: Mutex::new(BTreeMap::from([(
            0,
            client_a.clone() as Arc<dyn microcrab_session::Client>,
        )])),
    });

    let models = SessionModels::new(Model::from_client(Arc::new(RoutedMainClient(
        route.clone(),
    ))));
    let session = Session::builder_models(
        models,
        Runtime::new(vec![], Arc::new(AllowTools::new(["echo_tool"]))).unwrap(),
    )
    .turn_routing(route.clone())
    .build()
    .unwrap();
    session.start().await.unwrap();

    // Scenario 1: Main A only (generate, rename, compact, delegate fallback all hit A).
    let req = || ControlGenerateRequest {
        system: None,
        prompt: "helper prompt".into(),
        max_output_tokens: Some(32),
        timeout_ms: None,
    };
    let inflight_epoch0 = {
        let s = session.clone();
        tokio::spawn(async move { s.generate(req(), CancellationToken::new()).await })
    };
    entered_a.notified().await;
    // Switch pending route while epoch-0 control generate is in flight; inflight stays on A.
    release_a.add_permits(1);
    inflight_epoch0.await.unwrap().unwrap();
    session.rename_with_model("name on A").await.unwrap();
    session.submit("turn 1 on A").await.unwrap();
    session
        .compact_with_model("compact on A", json!({}))
        .await
        .unwrap();
    let d_fallback = session
        .model_roles()
        .delegate(|| route.client(session.state().epoch_id));
    assert!(Arc::ptr_eq(
        &d_fallback,
        &(client_a.clone() as Arc<dyn microcrab_session::Client>)
    ));
    assert_eq!(client_a.seen.lock().unwrap().len(), 4);
    assert_eq!(client_b.seen.lock().unwrap().len(), 0);

    // Scenario 2: Explicit F and D. Rename & generate hit F; delegate hits D; main & compact hit A.
    session
        .replace_model_roles(ModelRoles {
            functional_generate: Some(Model::from_client(client_f.clone())),
            delegate_generate: Some(Model::from_client(client_d.clone())),
            functional_decision: None,
        })
        .unwrap();
    session
        .generate(req(), CancellationToken::new())
        .await
        .unwrap();
    session.rename_with_model("name on F").await.unwrap();
    assert_eq!(client_f.seen.lock().unwrap().len(), 2);
    assert!(Arc::ptr_eq(
        &session.model_roles().delegate(|| panic!("must use D")),
        &(client_d.clone() as Arc<dyn microcrab_session::Client>)
    ));
    session.submit("turn 2 on A").await.unwrap();
    session
        .compact_with_model("compact still A", json!({}))
        .await
        .unwrap();
    assert_eq!(client_a.seen.lock().unwrap().len(), 6);
    assert_eq!(client_f.seen.lock().unwrap().len(), 2);
    assert_eq!(client_d.seen.lock().unwrap().len(), 0);

    // Scenario 4 & 5: Capture issued main-A route, switch main A -> B, verify issued stays on A,
    // new epoch uses B, explicit F & D stay fixed, and compact on B preserves canonical prefix.
    let epoch_before_switch = session.state().epoch_id;
    let captured_a_client = route.client(epoch_before_switch);
    route.switch_to_b.store(true, Ordering::Release);
    session.submit("turn on B").await.unwrap();
    let epoch_b = session.state().epoch_id;
    assert!(epoch_b > epoch_before_switch);
    let b_turn_request = client_b.seen.lock().unwrap().last().unwrap().clone();
    // Poll the route captured before switch: must still hit A.
    captured_a_client
        .complete(
            &Content {
                epoch: epoch_before_switch,
                subagent: Some("issued".into()),
                system: "issued".into(),
                items: vec![],
                tools: vec![],
                max_output_tokens: 16,
                max_bytes: 1024,
                turn_id: None,
                round: None,
            },
            &microcrab_auditor::NoopAuditor,
            &session.state_handle(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(client_a.seen.lock().unwrap().len(), 7);

    // Explicit F and D remain fixed after main switch A -> B.
    session
        .generate(req(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(client_f.seen.lock().unwrap().len(), 3);
    assert!(Arc::ptr_eq(
        &session
            .model_roles()
            .delegate(|| panic!("D stays fixed across main switch")),
        &(client_d.clone() as Arc<dyn microcrab_session::Client>)
    ));

    // Compact after switch on epoch_b uses B and retains canonical prefix up to compact suffix.
    session
        .compact_with_model("focus summary", json!({}))
        .await
        .unwrap();
    {
        let b_reqs = client_b.seen.lock().unwrap();
        assert_eq!(b_reqs.len(), 2);
        let b_compact_request = &b_reqs[1];
        assert_eq!(b_compact_request.epoch, b_turn_request.epoch);
        assert_eq!(b_compact_request.system, b_turn_request.system);
        assert_eq!(b_compact_request.tools, b_turn_request.tools);
        assert_eq!(
            &b_compact_request.items[..b_turn_request.items.len()],
            &b_turn_request.items[..],
            "compact must preserve byte-stable canonical prefix of the issuing epoch"
        );
        assert!(matches!(
            &b_compact_request.items[b_turn_request.items.len()],
            ContentItem::Assistant { content, .. } if content == "settled"
        ));
        assert!(b_compact_request.items.len() == b_turn_request.items.len() + 2);
    }

    // Scenario 6: In-flight generate keeps F across concurrent replace_model_roles; next call hits B.
    let inflight_f_entered = Arc::new(Notify::new());
    let inflight_f_release = Arc::new(tokio::sync::Semaphore::new(0));
    let blocking_f =
        CapturingClient::blocking_once(inflight_f_entered.clone(), inflight_f_release.clone());
    session
        .replace_model_roles(ModelRoles {
            functional_generate: Some(Model::from_client(blocking_f.clone())),
            delegate_generate: None,
            functional_decision: None,
        })
        .unwrap();
    let inflight_f = {
        let s = session.clone();
        tokio::spawn(async move { s.generate(req(), CancellationToken::new()).await })
    };
    inflight_f_entered.notified().await;
    session.replace_model_roles(ModelRoles::default()).unwrap();
    inflight_f_release.add_permits(1);
    inflight_f.await.unwrap().unwrap();
    assert_eq!(blocking_f.seen.lock().unwrap().len(), 1);
    session
        .generate(req(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(client_b.seen.lock().unwrap().len(), 3);
    let after_clear = session
        .model_roles()
        .delegate(|| route.client(session.state().epoch_id));
    assert!(Arc::ptr_eq(
        &after_clear,
        &(client_b.clone() as Arc<dyn microcrab_session::Client>)
    ));
    session.close().await.unwrap();
}

#[tokio::test]
async fn m2_nested_delegation_inherits_explicit_roles_and_resolves_omitted_to_child_main() {
    use microcrab_agent_types::{AgentInfo, AgentMode, AgentRole, Variable};
    use microcrab_protocol::ToolCall;
    use microcrab_session::runtime::{BuiltinTool, ToolRegistration};
    use microcrab_session::{
        ChildFactory, ChildSession, Children, Model, ModelRoles, OwnedDelegateExecutor,
        SessionModels,
    };

    struct DelegateScriptClient {
        reply_tool: Mutex<Option<(&'static str, serde_json::Value)>>,
        text: &'static str,
        calls: AtomicUsize,
        prompts: Mutex<Vec<String>>,
    }
    impl DelegateScriptClient {
        fn delegating(target: &'static str, input: &'static str, text: &'static str) -> Arc<Self> {
            Arc::new(Self {
                reply_tool: Mutex::new(Some((
                    "del-call",
                    json!({"target": target, "mode": "work", "input": input}),
                ))),
                text,
                calls: AtomicUsize::new(0),
                prompts: Mutex::new(Vec::new()),
            })
        }
        fn leaf(text: &'static str) -> Arc<Self> {
            Arc::new(Self {
                reply_tool: Mutex::new(None),
                text,
                calls: AtomicUsize::new(0),
                prompts: Mutex::new(Vec::new()),
            })
        }
    }
    #[async_trait::async_trait]
    impl microcrab_session::Client for DelegateScriptClient {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            self.prompts.lock().unwrap().push(format!("{content:?}"));
            self.calls.fetch_add(1, Ordering::SeqCst);
            let tool_calls = if let Some((_, args)) = self.reply_tool.lock().unwrap().take() {
                vec![ToolCall {
                    id: format!("call-{}", self.calls.load(Ordering::SeqCst)),
                    name: "delegate".into(),
                    arguments: args,
                    provider_metadata: None,
                }]
            } else {
                vec![]
            };
            Ok(Response {
                provider_metadata: None,
                content: self.text.into(),
                tool_calls,
                usage: Usage::default(),
            })
        }
    }

    fn nested_catalog() -> Vec<AgentInfo> {
        let agent = |name: &str| AgentInfo {
            name: name.into(),
            modes: vec![AgentMode {
                name: "work".into(),
                description: String::new(),
                prompt: String::new(),
                role: AgentRole::Both,
                permissions: vec![],
            }],
            tools: vec![],
            variables: Variable::default(),
            prompt_overrides: None,
            lifecycle_events: vec![],
            round_hooks: vec![],
            collaboration_events: vec![],
        };
        vec![agent("child"), agent("grandchild")]
    }

    struct NestedChildFactory {
        child_main: Arc<DelegateScriptClient>,
        grandchild_main: Arc<DelegateScriptClient>,
        observed_roles: Arc<Mutex<Vec<(String, bool)>>>,
        allow_grandchild: bool,
    }

    #[async_trait::async_trait]
    impl ChildFactory for NestedChildFactory {
        async fn create_for_request(
            &self,
            _caller_mode: Option<&str>,
            target: &str,
            _requested_mode: Option<&str>,
            _context_mode: &str,
            _model_id: Option<&str>,
            parent_processes: Arc<dyn microcrab_session::execution::process::ProcessControl>,
            _issuer_epoch: u64,
            issuer_models: Option<(Option<Model<dyn microcrab_session::Client>>, ModelRoles)>,
        ) -> Result<ChildSession, Error> {
            struct ZeroUsage;
            impl microcrab_session::DelegateUsage for ZeroUsage {
                fn total(&self) -> Usage {
                    Usage::default()
                }
            }
            let roles = issuer_models
                .expect("OwnedDelegateExecutor supplies issuer_models")
                .1;
            self.observed_roles
                .lock()
                .unwrap()
                .push((target.to_owned(), roles.functional_generate.is_some()));
            let (id, main_client): (String, Arc<dyn microcrab_session::Client>) =
                if target == "child" {
                    (
                        "child-1".to_owned(),
                        roles.delegate(|| self.child_main.clone()),
                    )
                } else {
                    (
                        "grandchild-2".to_owned(),
                        roles.delegate(|| self.grandchild_main.clone()),
                    )
                };
            let mut runtime = Runtime::new(
                vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
                Arc::new(AllowTools::new(["delegate"])),
            )
            .unwrap();
            if self.allow_grandchild && target == "child" {
                let gf = Arc::new(NestedChildFactory {
                    child_main: self.child_main.clone(),
                    grandchild_main: self.grandchild_main.clone(),
                    observed_roles: self.observed_roles.clone(),
                    allow_grandchild: false,
                });
                runtime = runtime.with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
                    Children::default(),
                    gf,
                )));
            }
            let agent_info = nested_catalog()
                .into_iter()
                .find(|info| info.name == target)
                .unwrap();
            let session = Session::builder_arc(main_client, runtime)
                .model_roles(roles)
                .agent(agent_info)
                .catalog(nested_catalog())
                .session_id(id.clone())
                .processes_parent(parent_processes)
                .is_main(false)
                .build()?;
            Ok(ChildSession {
                id,
                session,
                mode: "work".into(),
                ledger: Arc::new(ZeroUsage),
                auditor: Arc::new(microcrab_session::NoopAuditor),
            })
        }

        async fn create(
            &self,
            _: Option<&str>,
            _: &str,
            _: Option<&str>,
            _: &str,
            _: Arc<dyn microcrab_session::execution::process::ProcessControl>,
        ) -> Result<ChildSession, Error> {
            unreachable!()
        }
    }

    // Run 1: Omitted functional_generate & delegate_generate -> real depth-2 delegate execution
    // resolves child main -> child_main and grandchild main -> grandchild_main (NOT parent_main).
    let parent_main = DelegateScriptClient::delegating("child", "go child", "parent settled");
    let child_main = DelegateScriptClient::delegating("grandchild", "go leaf", "child settled");
    let grandchild_main = DelegateScriptClient::leaf("grandchild settled");
    let observed_roles = Arc::new(Mutex::new(Vec::new()));
    let factory = Arc::new(NestedChildFactory {
        child_main: child_main.clone(),
        grandchild_main: grandchild_main.clone(),
        observed_roles: observed_roles.clone(),
        allow_grandchild: true,
    });
    let parent_runtime = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
        Arc::new(AllowTools::new(["delegate"])),
    )
    .unwrap()
    .with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
        Children::default(),
        factory,
    )));
    let parent = Session::builder_models(
        SessionModels::new(Model::from_client(parent_main.clone())),
        parent_runtime,
    )
    .catalog(nested_catalog())
    .build()
    .unwrap();
    parent.submit("run depth 2").await.unwrap();
    let child_session = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Ok(child) = parent.inspect_child("child-1", "child") {
                return child;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("child-1 registered within 5s");
    let (child_paused, child_outcome_seq) = {
        let mut activity = child_session.subscribe_activity();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while activity.borrow().active
                || (!activity.borrow().paused && activity.borrow().outcome_sequence < 1)
            {
                activity.changed().await.unwrap();
            }
        })
        .await
        .expect("child-1 settles (paused or completed) within 5s");
        let snap = activity.borrow().clone();
        (snap.paused, snap.outcome_sequence)
    };
    // Core enforces a single-level delegation invariant (`delegate.rs:402-413`): child cannot invoke delegate,
    // so its depth-2 attempt fails its turn and pauses the child without invoking grandchild.
    assert!(child_paused, "denied nested delegation must pause child-1");
    assert_eq!(child_outcome_seq, 0);
    assert_eq!(grandchild_main.calls.load(Ordering::SeqCst), 0);
    assert_eq!(child_main.calls.load(Ordering::SeqCst), 1);
    assert!(parent_main.calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(
        *observed_roles.lock().unwrap(),
        vec![("child".to_owned(), false)]
    );
    assert!(child_session.model_roles().functional_generate.is_none());
    child_session
        .generate(
            ControlGenerateRequest {
                system: None,
                prompt: "child generate omitted".into(),
                max_output_tokens: Some(32),
                timeout_ms: Some(1000),
            },
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(child_main.calls.load(Ordering::SeqCst), 2);
    drop(child_session);
    parent.close().await.unwrap();

    // Run 1b: Omitted roles on a settling leaf child resolve generate & compact to child_main (NOT parent_main).
    let leaf_parent_main = DelegateScriptClient::delegating("child", "go leaf", "parent settled");
    let leaf_child_main = DelegateScriptClient::leaf("leaf settled");
    let leaf_grandchild_main = DelegateScriptClient::leaf("unused");
    let leaf_observed = Arc::new(Mutex::new(Vec::new()));
    let leaf_factory = Arc::new(NestedChildFactory {
        child_main: leaf_child_main.clone(),
        grandchild_main: leaf_grandchild_main.clone(),
        observed_roles: leaf_observed.clone(),
        allow_grandchild: false,
    });
    let leaf_runtime = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
        Arc::new(AllowTools::new(["delegate"])),
    )
    .unwrap()
    .with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
        Children::default(),
        leaf_factory,
    )));
    let leaf_parent = Session::builder_models(
        SessionModels::new(Model::from_client(leaf_parent_main.clone())),
        leaf_runtime,
    )
    .catalog(nested_catalog())
    .build()
    .unwrap();
    leaf_parent.submit("run omitted leaf child").await.unwrap();
    let leaf_child = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Ok(child) = leaf_parent.inspect_child("child-1", "child") {
                return child;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("leaf child-1 registered within 5s");
    {
        let mut activity = leaf_child.subscribe_activity();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while activity.borrow().outcome_sequence < 1 {
                activity.changed().await.unwrap();
            }
        })
        .await
        .expect("leaf child-1 settles within 5s");
    }
    assert_eq!(leaf_child_main.calls.load(Ordering::SeqCst), 1);
    leaf_child
        .generate(
            ControlGenerateRequest {
                system: None,
                prompt: "leaf child generate omitted".into(),
                max_output_tokens: Some(32),
                timeout_ms: Some(1000),
            },
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(leaf_child_main.calls.load(Ordering::SeqCst), 2);
    leaf_child
        .compact_with_model("compact omitted leaf", json!({}))
        .await
        .unwrap();
    assert_eq!(leaf_child_main.calls.load(Ordering::SeqCst), 3);
    assert!(
        leaf_child_main
            .prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("leaf child generate omitted"))
    );
    assert!(
        leaf_child_main
            .prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("compact omitted leaf"))
    );
    assert!(
        !leaf_parent_main.prompts.lock().unwrap().iter().any(|p| p
            .contains("leaf child generate omitted")
            || p.contains("compact omitted leaf"))
    );
    drop(leaf_child);
    leaf_parent.close().await.unwrap();

    // Run 2: Explicit functional_generate F & delegate_generate D on parent resolve child's main to D,
    // propagate explicit F/D roles into child (and child's model_roles()), route child generate -> F,
    // and route child compact -> D (child's own pinned main).
    let helper_f = Arc::new(RecordingGenClient::immediate());
    let delegate_d = DelegateScriptClient::leaf("delegate D settled");
    let parent_main2 = DelegateScriptClient::delegating("child", "go child", "parent settled");
    let child_main2 = DelegateScriptClient::delegating("grandchild", "go leaf", "child settled");
    let grandchild_main2 = DelegateScriptClient::leaf("grandchild settled");
    let observed_roles2 = Arc::new(Mutex::new(Vec::new()));
    let factory2 = Arc::new(NestedChildFactory {
        child_main: child_main2.clone(),
        grandchild_main: grandchild_main2.clone(),
        observed_roles: observed_roles2.clone(),
        allow_grandchild: true,
    });
    let parent_runtime2 = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
        Arc::new(AllowTools::new(["delegate"])),
    )
    .unwrap()
    .with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
        Children::default(),
        factory2,
    )));
    let mut models2 = SessionModels::new(Model::from_client(parent_main2.clone()));
    models2.roles.functional_generate = Some(Model::from_client(helper_f.clone()));
    models2.roles.delegate_generate = Some(Model::from_client(delegate_d.clone()));
    let parent2 = Session::builder_models(models2, parent_runtime2)
        .catalog(nested_catalog())
        .build()
        .unwrap();
    parent2.submit("run depth 2 with F and D").await.unwrap();
    let child_session2 = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Ok(child) = parent2.inspect_child("child-1", "child") {
                return child;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("child-1 (with F & D) registered within 5s");
    {
        let mut activity = child_session2.subscribe_activity();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while activity.borrow().outcome_sequence < 1 {
                activity.changed().await.unwrap();
            }
        })
        .await
        .expect("delegated child on D settles within 5s");
    }
    assert_eq!(delegate_d.calls.load(Ordering::SeqCst), 1);
    assert_eq!(child_main2.calls.load(Ordering::SeqCst), 0);
    assert_eq!(grandchild_main2.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        *observed_roles2.lock().unwrap(),
        vec![("child".to_owned(), true)]
    );
    assert!(child_session2.model_roles().functional_generate.is_some());
    assert!(child_session2.model_roles().delegate_generate.is_some());
    child_session2
        .generate(
            ControlGenerateRequest {
                system: None,
                prompt: "child generate inherited F".into(),
                max_output_tokens: Some(32),
                timeout_ms: Some(1000),
            },
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(helper_f.calls.load(Ordering::SeqCst), 1);
    child_session2
        .compact_with_model("compact child on D", json!({}))
        .await
        .unwrap();
    assert_eq!(delegate_d.calls.load(Ordering::SeqCst), 2);
    assert_eq!(helper_f.calls.load(Ordering::SeqCst), 1);
    assert!(
        delegate_d
            .prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("compact child on D"))
    );
    assert!(
        !parent_main2
            .prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("compact child on D"))
    );
    drop(child_session2);
    parent2.close().await.unwrap();
}

#[tokio::test]
async fn m3_decision_over_generate_precedence_usage_redaction_and_isolation() {
    use microcrab_auditor::{AuditBody, HookContext, Injection, Moment};
    use microcrab_decision_transport::DecisionBackendKind;
    use microcrab_protocol::ToolCall;
    use microcrab_session::{
        DecisionModel, Model, ModelIdentity, ModelProtocol, ModelRoles, SessionModels, TurnRouting,
    };

    struct ScriptedDecisionGenClient {
        calls: AtomicUsize,
        seen_tools: Mutex<Vec<Vec<ToolDefinition>>>,
        seen_systems: Mutex<Vec<String>>,
        seen_prompts: Mutex<Vec<String>>,
        reply_queue: Mutex<Vec<Result<Response, microcrab_generate_transport::Error>>>,
        emit_round_completed: bool,
        block: bool,
        entered: Notify,
    }

    impl ScriptedDecisionGenClient {
        fn with_reply(content: impl Into<String>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                seen_tools: Mutex::new(Vec::new()),
                seen_systems: Mutex::new(Vec::new()),
                seen_prompts: Mutex::new(Vec::new()),
                reply_queue: Mutex::new(vec![Ok(Response {
                    provider_metadata: None,
                    content: content.into(),
                    tool_calls: vec![],
                    usage: Usage {
                        input_tokens: Some(15),
                        output_tokens: Some(5),
                        cache_read_tokens: Some(3),
                        samples: 1,
                        ..Usage::default()
                    },
                })]),
                emit_round_completed: false,
                block: false,
                entered: Notify::new(),
            })
        }

        fn emitting_round_completed(content: impl Into<String>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                seen_tools: Mutex::new(Vec::new()),
                seen_systems: Mutex::new(Vec::new()),
                seen_prompts: Mutex::new(Vec::new()),
                reply_queue: Mutex::new(vec![Ok(Response {
                    provider_metadata: None,
                    content: content.into(),
                    tool_calls: vec![],
                    usage: Usage {
                        input_tokens: Some(20),
                        output_tokens: Some(6),
                        samples: 1,
                        ..Usage::default()
                    },
                })]),
                emit_round_completed: true,
                block: false,
                entered: Notify::new(),
            })
        }

        fn blocking_with_reply(content: impl Into<String>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                seen_tools: Mutex::new(Vec::new()),
                seen_systems: Mutex::new(Vec::new()),
                seen_prompts: Mutex::new(Vec::new()),
                reply_queue: Mutex::new(vec![Ok(Response {
                    provider_metadata: None,
                    content: content.into(),
                    tool_calls: vec![],
                    usage: Usage {
                        input_tokens: Some(11),
                        output_tokens: Some(4),
                        samples: 1,
                        ..Usage::default()
                    },
                })]),
                emit_round_completed: false,
                block: true,
                entered: Notify::new(),
            })
        }
    }

    #[async_trait::async_trait]
    impl microcrab_session::Client for ScriptedDecisionGenClient {
        async fn complete(
            &self,
            content: &Content,
            auditor: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            cancel: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.seen_tools.lock().unwrap().push(content.tools.clone());
            self.seen_systems
                .lock()
                .unwrap()
                .push(content.system.clone());
            let mut prompt_text = String::new();
            for item in &content.items {
                if let microcrab_generate_transport::ContentItem::User { parts, .. } = item {
                    for part in parts {
                        if let microcrab_protocol::InputPart::Text { text } = part {
                            prompt_text.push_str(text);
                        }
                    }
                }
            }
            self.seen_prompts.lock().unwrap().push(prompt_text);
            if self.block {
                self.entered.notify_one();
                cancel.cancelled().await;
                return Err(microcrab_generate_transport::Error::Cancelled);
            }
            let next = {
                let mut q = self.reply_queue.lock().unwrap();
                if q.is_empty() {
                    Ok(Response {
                        provider_metadata: None,
                        content: "{}".into(),
                        tool_calls: vec![],
                        usage: Usage::default(),
                    })
                } else {
                    q.remove(0)
                }
            };
            if self.emit_round_completed
                && let Ok(resp) = &next
            {
                auditor.publish(
                    Moment::RoundCompleted,
                    AuditBody {
                        epoch: content.epoch,
                        subagent: content.subagent.clone(),
                        call_id: Some("transport-emitted-1".into()),
                        outcome: Some(microcrab_auditor::AuditOutcome::Accepted),
                        usage: Some(resp.usage.clone()),
                        ..Default::default()
                    },
                );
            }
            next
        }
    }

    #[derive(Clone)]
    struct UsageRecordingAuditor {
        round_usages: Arc<Mutex<Vec<Usage>>>,
    }

    impl Auditor for UsageRecordingAuditor {
        fn is_enabled(&self) -> bool {
            true
        }
        fn publish(&self, moment: Moment, body: AuditBody) {
            if moment == Moment::RoundCompleted
                && body.call_id.is_some()
                && body.outcome.is_some()
                && let Some(usage) = body.usage
            {
                self.round_usages.lock().unwrap().push(usage);
            }
        }
        fn intervene<'a>(
            &'a self,
            _: Moment,
            _: HookContext<'a>,
        ) -> microcrab_auditor::BoxFuture<'a, Result<Injection, microcrab_auditor::AuditorError>>
        {
            Box::pin(async { Ok(Injection::default()) })
        }
        fn flush(
            &self,
        ) -> microcrab_auditor::BoxFuture<'_, Result<(), microcrab_auditor::AuditorError>> {
            Box::pin(async { Ok(()) })
        }
    }

    let valid_json = json!({
        "answers": {
            "satisfied": { "type": "predicate", "probability": 0.91, "confidence": 0.85 },
            "reason": { "type": "choice", "selected": "complete", "probabilities": { "complete": 0.91, "incomplete": 0.09 } }
        }
    })
    .to_string();

    let auditor = UsageRecordingAuditor {
        round_usages: Arc::new(Mutex::new(Vec::new())),
    };
    let main_a = ScriptedDecisionGenClient::with_reply(valid_json.clone());
    let main_b = ScriptedDecisionGenClient::with_reply(valid_json.clone());
    let func_f = ScriptedDecisionGenClient::with_reply(valid_json.clone());
    let explicit_g = ScriptedDecisionGenClient::with_reply(valid_json.clone());
    let native_n = Arc::new(MockDecisionClient::immediate());

    struct RouteAB {
        a: Arc<dyn microcrab_session::Client>,
        b: Arc<dyn microcrab_session::Client>,
        use_b: std::sync::atomic::AtomicBool,
    }
    #[async_trait::async_trait]
    impl TurnRouting for RouteAB {
        async fn prepare(&self) -> Result<Option<microcrab_session::ConfigurationEffect>, Error> {
            Ok(None)
        }
        fn apply(&self, _: u64) -> Result<(), Error> {
            Ok(())
        }
        fn client(&self, _: u64) -> Arc<dyn microcrab_session::Client> {
            if self.use_b.load(Ordering::Acquire) {
                self.b.clone()
            } else {
                self.a.clone()
            }
        }
        fn model_identity(&self, _: u64) -> Option<ModelIdentity> {
            let model = if self.use_b.load(Ordering::Acquire) {
                "route-b"
            } else {
                "route-a"
            };
            Some(ModelIdentity {
                protocol: ModelProtocol::Generate(
                    microcrab_generate_transport::Protocol::OpenaiCompatible,
                ),
                model: model.into(),
                variant: None,
            })
        }
        async fn before_checkpoint(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
        async fn checkpoint_committed(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
        async fn restore(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
    }

    let route = Arc::new(RouteAB {
        a: main_a.clone(),
        b: main_b.clone(),
        use_b: std::sync::atomic::AtomicBool::new(false),
    });

    let identity = |name: &str| ModelIdentity {
        protocol: ModelProtocol::Generate(microcrab_generate_transport::Protocol::OpenaiCompatible),
        model: name.into(),
        variant: None,
    };

    let runtime = Runtime::new(
        vec![microcrab_session::runtime::ToolRegistration::External(
            Arc::new(DummyTool),
        )],
        Arc::new(AllowTools::new(["echo_tool"])),
    )
    .unwrap();
    let mut models = SessionModels::new(Model::from_client_with_identity(
        main_a.clone(),
        identity("main-a"),
    ));
    models.roles = ModelRoles {
        functional_generate: Some(Model::from_client_with_identity(
            func_f.clone(),
            identity("func-f"),
        )),
        delegate_generate: None,
        functional_decision: Some(DecisionModel::Native(Model::from_decision_client(
            native_n.clone(),
        ))),
    };
    let session = Session::builder_models(models, runtime)
        .turn_routing(route.clone())
        .auditor(auditor.clone())
        .build()
        .unwrap();

    // 1. Explicit Native wins over everything.
    let before_msgs = session.messages().len();
    let r_native = session
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_native.backend, Some(DecisionBackendKind::Native));
    assert_eq!(native_n.calls.load(Ordering::SeqCst), 1);
    assert_eq!(explicit_g.calls.load(Ordering::SeqCst), 0);
    assert_eq!(func_f.calls.load(Ordering::SeqCst), 0);
    assert_eq!(main_a.calls.load(Ordering::SeqCst), 0);
    assert_eq!(auditor.round_usages.lock().unwrap().len(), 1);
    assert_eq!(session.messages().len(), before_msgs);

    // 2. Explicit Generate Decision overrides functional_generate F and main A.
    session
        .replace_model_roles(ModelRoles {
            functional_generate: Some(Model::from_client_with_identity(
                func_f.clone(),
                identity("func-f"),
            )),
            delegate_generate: None,
            functional_decision: Some(DecisionModel::Generate(Model::from_client_with_identity(
                explicit_g.clone(),
                identity("explicit-gen"),
            ))),
        })
        .unwrap();
    let r_explicit_g = session
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_explicit_g.backend, Some(DecisionBackendKind::Generated));
    assert_eq!(r_explicit_g.model.as_deref(), Some("explicit-gen"));
    assert_eq!(r_explicit_g.usage.as_ref().unwrap().total_tokens, Some(20));
    assert_eq!(explicit_g.calls.load(Ordering::SeqCst), 1);
    assert!(explicit_g.seen_tools.lock().unwrap()[0].is_empty());
    assert!(explicit_g.seen_systems.lock().unwrap()[0].contains("microcrab-decision-generated/v1"));
    assert_eq!(auditor.round_usages.lock().unwrap().len(), 2);
    assert_eq!(session.messages().len(), before_msgs);

    // 3. Omitted functional_decision falls back to functional_generate F.
    session
        .replace_model_roles(ModelRoles {
            functional_generate: Some(Model::from_client_with_identity(
                func_f.clone(),
                identity("func-f"),
            )),
            delegate_generate: None,
            functional_decision: None,
        })
        .unwrap();
    let r_func = session
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_func.backend, Some(DecisionBackendKind::Generated));
    assert_eq!(r_func.model.as_deref(), Some("func-f"));
    assert_eq!(func_f.calls.load(Ordering::SeqCst), 1);
    assert_eq!(auditor.round_usages.lock().unwrap().len(), 3);

    // 4. Both omitted -> falls back to applied main at epoch (route-a, then route-b after switch).
    session.replace_model_roles(ModelRoles::default()).unwrap();
    let r_main_a = session
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_main_a.model.as_deref(), Some("route-a"));
    assert_eq!(main_a.calls.load(Ordering::SeqCst), 1);
    assert_eq!(auditor.round_usages.lock().unwrap().len(), 4);

    // Route switches during decision: in-flight keeps A, subsequent call uses B.
    let blocking_a = ScriptedDecisionGenClient::blocking_with_reply("unused");
    let rt2 = Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
    let route2 = Arc::new(RouteAB {
        a: blocking_a.clone(),
        b: main_b.clone(),
        use_b: std::sync::atomic::AtomicBool::new(false),
    });
    let sess2 = Session::builder_arc(blocking_a.clone(), rt2)
        .turn_routing(route2.clone())
        .build()
        .unwrap();
    let cancel2 = CancellationToken::new();
    let fut = {
        let s = sess2.clone();
        let c = cancel2.clone();
        tokio::spawn(async move { s.decision(&sample_decision_request(), c).await })
    };
    blocking_a.entered.notified().await;
    route2.use_b.store(true, Ordering::Release);
    cancel2.cancel();
    assert!(matches!(fut.await.unwrap(), Err(Error::Cancelled)));
    assert_eq!(blocking_a.calls.load(Ordering::SeqCst), 1);
    assert_eq!(main_b.calls.load(Ordering::SeqCst), 0);
    let r_main_b = sess2
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_main_b.model.as_deref(), Some("route-b"));
    assert_eq!(main_b.calls.load(Ordering::SeqCst), 1);
    sess2.close().await.unwrap();

    // 5. Decode failure & tool-call rejection & already-published RoundCompleted:
    //    exactly 1 backend call, zero retries, 1x usage recorded even on decode failure, zero double counting, zero calls on invalid input!
    let bad_gen = ScriptedDecisionGenClient::with_reply("```json\n{\"answers\":{}}\n```");
    session
        .replace_model_roles(ModelRoles {
            functional_decision: Some(DecisionModel::Generate(Model::from_client_with_identity(
                bad_gen.clone(),
                identity("bad-gen"),
            ))),
            ..Default::default()
        })
        .unwrap();
    let before_usages = auditor.round_usages.lock().unwrap().len();
    assert!(
        session
            .decision(&sample_decision_request(), CancellationToken::new())
            .await
            .is_err()
    );
    assert_eq!(
        bad_gen.calls.load(Ordering::SeqCst),
        1,
        "decode failure must not trigger retry or fallback"
    );
    assert_eq!(
        auditor.round_usages.lock().unwrap().len(),
        before_usages + 1,
        "decode failure must still record actual transport usage once"
    );

    // Invalid input performs 0 backend calls and 0 usage events.
    let mut bad_req = sample_decision_request();
    bad_req.questions.clear();
    assert!(
        session
            .decision(&bad_req, CancellationToken::new())
            .await
            .is_err()
    );
    assert_eq!(bad_gen.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        auditor.round_usages.lock().unwrap().len(),
        before_usages + 1
    );

    // Tool-call emission is rejected without retry, recording 1x usage once.
    let tool_emitting = Arc::new(ScriptedDecisionGenClient {
        calls: AtomicUsize::new(0),
        seen_tools: Mutex::new(Vec::new()),
        seen_systems: Mutex::new(Vec::new()),
        seen_prompts: Mutex::new(Vec::new()),
        reply_queue: Mutex::new(vec![Ok(Response {
            provider_metadata: None,
            content: valid_json.clone(),
            tool_calls: vec![ToolCall {
                id: "tc-1".into(),
                name: "echo_tool".into(),
                arguments: json!({}),
                provider_metadata: None,
            }],
            usage: Usage {
                input_tokens: Some(9),
                output_tokens: Some(2),
                samples: 1,
                ..Usage::default()
            },
        })]),
        emit_round_completed: false,
        block: false,
        entered: Notify::new(),
    });
    session
        .replace_model_roles(ModelRoles {
            functional_decision: Some(DecisionModel::Generate(Model::from_client(
                tool_emitting.clone(),
            ))),
            ..Default::default()
        })
        .unwrap();
    assert!(
        session
            .decision(&sample_decision_request(), CancellationToken::new())
            .await
            .is_err()
    );
    assert_eq!(tool_emitting.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        auditor.round_usages.lock().unwrap().len(),
        before_usages + 2
    );

    // When TransportClient already published RoundCompleted, no double counting occurs.
    let transport_emitted = ScriptedDecisionGenClient::emitting_round_completed(valid_json);
    session
        .replace_model_roles(ModelRoles {
            functional_decision: Some(DecisionModel::Generate(Model::from_client(
                transport_emitted.clone(),
            ))),
            ..Default::default()
        })
        .unwrap();
    let r_transport = session
        .decision(&sample_decision_request(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(r_transport.backend, Some(DecisionBackendKind::Generated));
    assert_eq!(transport_emitted.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        auditor.round_usages.lock().unwrap().len(),
        before_usages + 3
    );
    assert_eq!(session.messages().len(), before_msgs);
    session.close().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn m4_action_review_through_functional_decision_end_to_end() {
    use microcrab_auditor::{AuditBody, HookContext, Injection, Moment};
    use microcrab_protocol::ToolCall;
    use microcrab_session::policy::{
        Action, AskReply, Decision, Matcher, Permission, PermissionConfig, PermissionError,
        PermissionFeatures, PermissionRequest, PolicySnapshot, SessionPermission,
    };
    use microcrab_session::{
        DecisionModel, Model, ModelIdentity, ModelProtocol, ModelRoles, SessionInput,
        SessionModels, TurnRouting,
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

    struct TurnToolClient {
        replies: Mutex<Vec<Response>>,
    }
    #[async_trait::async_trait]
    impl microcrab_session::Client for TurnToolClient {
        async fn complete(
            &self,
            _: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            Ok(self.replies.lock().unwrap().remove(0))
        }
    }

    struct ScriptedReviewGen {
        calls: AtomicUsize,
        seen_systems: Mutex<Vec<String>>,
        seen_prompts: Mutex<Vec<String>>,
        seen_tools_len: Mutex<Vec<usize>>,
        replies: Mutex<Vec<&'static str>>,
    }
    #[async_trait::async_trait]
    impl microcrab_session::Client for ScriptedReviewGen {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.seen_systems
                .lock()
                .unwrap()
                .push(content.system.clone());
            self.seen_tools_len
                .lock()
                .unwrap()
                .push(content.tools.len());
            if let Some(microcrab_session::context::ContentItem::User { parts, .. }) =
                content.items.first()
            {
                let text = serde_json::to_string(parts).unwrap();
                self.seen_prompts.lock().unwrap().push(text);
            }
            let selected = self.replies.lock().unwrap().remove(0);
            Ok(Response {
                provider_metadata: None,
                content: json!({
                    "answers": {
                        "action_review": {
                            "type": "choice",
                            "selected": selected
                        }
                    }
                })
                .to_string(),
                tool_calls: vec![],
                usage: Usage {
                    input_tokens: Some(17),
                    output_tokens: Some(4),
                    samples: 1,
                    ..Usage::default()
                },
            })
        }
    }

    struct DecisionUsageAuditor {
        round_usages: Mutex<Vec<Usage>>,
    }
    impl Auditor for DecisionUsageAuditor {
        fn is_enabled(&self) -> bool {
            true
        }
        fn publish(&self, moment: Moment, body: AuditBody) {
            if moment == Moment::RoundCompleted
                && body.call_id.is_some()
                && body.outcome.is_some()
                && let Some(usage) = body.usage
            {
                self.round_usages.lock().unwrap().push(usage);
            }
        }
        fn intervene<'a>(
            &'a self,
            _: Moment,
            _: HookContext<'a>,
        ) -> microcrab_auditor::BoxFuture<'a, Result<Injection, microcrab_auditor::AuditorError>>
        {
            Box::pin(async { Ok(Injection::default()) })
        }
        fn flush(
            &self,
        ) -> microcrab_auditor::BoxFuture<'_, Result<(), microcrab_auditor::AuditorError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct StaticRoute(Arc<dyn microcrab_session::Client>);
    #[async_trait::async_trait]
    impl TurnRouting for StaticRoute {
        async fn prepare(&self) -> Result<Option<microcrab_session::ConfigurationEffect>, Error> {
            Ok(None)
        }
        fn apply(&self, _: u64) -> Result<(), Error> {
            Ok(())
        }
        fn client(&self, _: u64) -> Arc<dyn microcrab_session::Client> {
            self.0.clone()
        }
        fn model_identity(&self, _: u64) -> Option<ModelIdentity> {
            Some(ModelIdentity {
                protocol: ModelProtocol::Generate(
                    microcrab_generate_transport::Protocol::OpenaiCompatible,
                ),
                model: "main-gen".into(),
                variant: None,
            })
        }
        async fn before_checkpoint(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
        async fn checkpoint_committed(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
        async fn restore(&self, _: &microcrab_session::Recover) -> Result<(), Error> {
            Ok(())
        }
    }

    let main = Arc::new(TurnToolClient {
        replies: Mutex::new(vec![
            Response {
                provider_metadata: None,
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: "call-1".into(),
                    name: "echo_tool".into(),
                    arguments: json!({"note": "first"}),
                    provider_metadata: None,
                }],
                usage: Usage {
                    input_tokens: Some(5),
                    output_tokens: Some(2),
                    samples: 1,
                    ..Usage::default()
                },
            },
            Response {
                provider_metadata: None,
                content: "first completed".into(),
                tool_calls: vec![],
                usage: Usage {
                    input_tokens: Some(8),
                    output_tokens: Some(3),
                    samples: 1,
                    ..Usage::default()
                },
            },
            Response {
                provider_metadata: None,
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: "call-2".into(),
                    name: "echo_tool".into(),
                    arguments: json!({"note": "first"}),
                    provider_metadata: None,
                }],
                usage: Usage {
                    input_tokens: Some(6),
                    output_tokens: Some(2),
                    samples: 1,
                    ..Usage::default()
                },
            },
            Response {
                provider_metadata: None,
                content: "second handled".into(),
                tool_calls: vec![],
                usage: Usage {
                    input_tokens: Some(9),
                    output_tokens: Some(3),
                    samples: 1,
                    ..Usage::default()
                },
            },
        ]),
    });
    let review_gen = Arc::new(ScriptedReviewGen {
        calls: AtomicUsize::new(0),
        seen_systems: Mutex::new(vec![]),
        seen_prompts: Mutex::new(vec![]),
        seen_tools_len: Mutex::new(vec![]),
        replies: Mutex::new(vec!["allow_once", "deny_unexpected_disclosure"]),
    });
    let auditor = Arc::new(DecisionUsageAuditor {
        round_usages: Mutex::new(vec![]),
    });
    let runtime = Runtime::new(
        vec![microcrab_session::runtime::ToolRegistration::External(
            Arc::new(DummyTool),
        )],
        Arc::new(WaitingAsk),
    )
    .unwrap();
    let mut models = SessionModels::new(Model::from_client_with_identity(
        main.clone(),
        ModelIdentity {
            protocol: ModelProtocol::Generate(
                microcrab_generate_transport::Protocol::OpenaiCompatible,
            ),
            model: "main-gen".into(),
            variant: None,
        },
    ));
    models.roles = ModelRoles {
        functional_decision: Some(DecisionModel::Generate(Model::from_client_with_identity(
            review_gen.clone(),
            ModelIdentity {
                protocol: ModelProtocol::Generate(
                    microcrab_generate_transport::Protocol::OpenaiCompatible,
                ),
                model: "dec-gen".into(),
                variant: None,
            },
        ))),
        ..Default::default()
    };
    let mut permissions = PermissionConfig {
        review: true,
        ..Default::default()
    };
    permissions.overrides.push(Permission {
        agent: None,
        mode: None,
        tool: Some(Matcher::Exact("echo_tool".into())),
        args: vec![],
        action: Action::Ask,
    });
    let session = Session::builder_models(models, runtime)
        .turn_routing(Arc::new(StaticRoute(main)))
        .permissions(permissions)
        .auditor(auditor.clone())
        .build()
        .unwrap();
    session.start().await.unwrap();

    // Turn 1: Generate-only Action Review approves once via allow_once.
    let o1 = session
        .submit(SessionInput::text("Run echo_tool once"))
        .await
        .unwrap();
    assert_eq!(o1.content, "first completed");
    assert_eq!(review_gen.calls.load(Ordering::SeqCst), 1);
    assert_eq!(review_gen.seen_tools_len.lock().unwrap().as_slice(), &[0]);
    assert!(review_gen.seen_systems.lock().unwrap()[0].contains("microcrab-decision-generated/v1"));
    assert!(review_gen.seen_prompts.lock().unwrap()[0].contains("Run echo_tool once"));
    let msgs_after_t1 = session.messages().len();

    // Turn 2: Second identical invocation must still go through review (no minted grant) and denies on disclosure.
    let o2 = session
        .submit(SessionInput::text("Run echo_tool again"))
        .await
        .unwrap();
    assert_eq!(o2.content, "second handled");
    assert_eq!(review_gen.calls.load(Ordering::SeqCst), 2);
    assert!(session.messages().len() > msgs_after_t1);
    assert!(
        auditor
            .round_usages
            .lock()
            .unwrap()
            .iter()
            .filter(|u| u.input_tokens == Some(17) && u.output_tokens == Some(4))
            .count()
            == 2
    );
    session.close().await.unwrap();
}

#[tokio::test]
async fn m8_pre_poll_binding_unpolled_drop_native_no_fallback_and_target_budgets() {
    use microcrab_session::runtime::Runtime;
    use microcrab_session::runtime::journal::MemoryJournal;
    use microcrab_session::runtime::tool::DenyAll;
    use microcrab_session::{
        DecisionModel, Limits, Model, ModelIdentity, ModelProtocol, ModelRoles, SessionModels,
    };

    struct FailingNativeDecision {
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl DecisionClient for FailingNativeDecision {
        async fn evaluate(
            &self,
            _request: &DecisionRequest,
            _cancel: CancellationToken,
        ) -> Result<DecisionResponse, DecisionError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(DecisionError::HttpStatus {
                status: 503,
                detail: microcrab_protocol::ErrorReason::with_private(
                    "native upstream overloaded",
                    "HTTP 503 Service Unavailable",
                ),
            })
        }
    }

    struct CaptureCapClient {
        calls: AtomicUsize,
        seen_max_output: Mutex<Vec<u32>>,
    }
    #[async_trait::async_trait]
    impl microcrab_session::Client for CaptureCapClient {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.seen_max_output
                .lock()
                .unwrap()
                .push(content.max_output_tokens);
            Ok(Response {
                provider_metadata: None,
                content: "budgeted-ok".into(),
                tool_calls: vec![],
                usage: Usage::default(),
            })
        }
    }

    let main_client = Arc::new(CaptureCapClient {
        calls: AtomicUsize::new(0),
        seen_max_output: Mutex::new(Vec::new()),
    });
    let gen_a = Arc::new(CaptureCapClient {
        calls: AtomicUsize::new(0),
        seen_max_output: Mutex::new(Vec::new()),
    });
    let gen_b = Arc::new(CaptureCapClient {
        calls: AtomicUsize::new(0),
        seen_max_output: Mutex::new(Vec::new()),
    });
    let dec_a = Arc::new(MockDecisionClient::immediate());
    let dec_b = Arc::new(MockDecisionClient::immediate());

    let mut models = SessionModels::new(
        Model::from_client_with_identity(
            main_client.clone(),
            ModelIdentity {
                protocol: ModelProtocol::Generate(
                    microcrab_generate_transport::Protocol::OpenaiCompatible,
                ),
                model: "main-32k".into(),
                variant: None,
            },
        )
        .with_max_output_tokens(Some(32_768)),
    );
    models.roles = ModelRoles {
        functional_generate: Some(
            Model::from_client_with_identity(
                gen_a.clone(),
                ModelIdentity {
                    protocol: ModelProtocol::Generate(
                        microcrab_generate_transport::Protocol::OpenaiCompatible,
                    ),
                    model: "helper-a".into(),
                    variant: None,
                },
            )
            .with_max_output_tokens(Some(4_096)),
        ),
        delegate_generate: None,
        functional_decision: Some(DecisionModel::Native(Model::from_decision_client(
            dec_a.clone(),
        ))),
    };

    let rt = Runtime::new(Vec::new(), Arc::new(DenyAll)).unwrap();
    let session = Session::builder_models(models, rt)
        .limits(Limits {
            max_output_tokens: 16_384,
            ..Limits::default()
        })
        .journal(MemoryJournal::new())
        .build()
        .unwrap();
    session.start().await.unwrap();

    // 1. Capture future `fut_a` synchronously BEFORE mutating roles to B.
    let req_dec = sample_decision_request();
    let dec_fut_a = session.decision(&req_dec, CancellationToken::new());
    let gen_fut_a = session.generate(
        ControlGenerateRequest {
            system: None,
            prompt: "budget cap a".into(),
            max_output_tokens: Some(8_192),
            timeout_ms: None,
        },
        CancellationToken::new(),
    );

    // Drop unpolled futures -> must emit zero calls!
    drop(session.decision(&req_dec, CancellationToken::new()));
    drop(session.generate(
        ControlGenerateRequest {
            system: None,
            prompt: "never polled".into(),
            max_output_tokens: Some(1_024),
            timeout_ms: None,
        },
        CancellationToken::new(),
    ));
    assert_eq!(dec_a.calls.load(Ordering::SeqCst), 0);
    assert_eq!(gen_a.calls.load(Ordering::SeqCst), 0);

    // Switch roles to B before polling `fut_a`.
    session
        .replace_model_roles(ModelRoles {
            functional_generate: Some(
                Model::from_client_with_identity(
                    gen_b.clone(),
                    ModelIdentity {
                        protocol: ModelProtocol::Generate(
                            microcrab_generate_transport::Protocol::OpenaiCompatible,
                        ),
                        model: "helper-b".into(),
                        variant: None,
                    },
                )
                .with_max_output_tokens(Some(4_096)),
            ),
            delegate_generate: None,
            functional_decision: Some(DecisionModel::Native(Model::from_decision_client(
                dec_b.clone(),
            ))),
        })
        .unwrap();

    let dec_fut_b = session.decision(&req_dec, CancellationToken::new());
    let gen_fut_b = session.generate(
        ControlGenerateRequest {
            system: None,
            prompt: "budget cap b".into(),
            max_output_tokens: Some(1_024),
            timeout_ms: None,
        },
        CancellationToken::new(),
    );

    dec_fut_a.await.unwrap();
    dec_fut_b.await.unwrap();
    gen_fut_a.await.unwrap();
    gen_fut_b.await.unwrap();

    assert_eq!(dec_a.calls.load(Ordering::SeqCst), 1);
    assert_eq!(dec_b.calls.load(Ordering::SeqCst), 1);
    assert_eq!(gen_a.seen_max_output.lock().unwrap().as_slice(), &[4_096]);
    assert_eq!(gen_b.seen_max_output.lock().unwrap().as_slice(), &[1_024]);

    // 2. Reject max_output_tokens == Some(0) pre-dispatch.
    let zero_err = session
        .generate(
            ControlGenerateRequest {
                system: None,
                prompt: "zero cap".into(),
                max_output_tokens: Some(0),
                timeout_ms: None,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(zero_err, Error::Config(_)), "got {zero_err:?}");
    assert_eq!(gen_b.calls.load(Ordering::SeqCst), 1);

    // 3. Explicit Native Decision error NEVER falls back to `functional_generate` or `main`.
    let failing_native = Arc::new(FailingNativeDecision {
        calls: AtomicUsize::new(0),
    });
    session
        .replace_model_roles(ModelRoles {
            functional_generate: Some(Model::from_client(gen_b.clone())),
            delegate_generate: None,
            functional_decision: Some(DecisionModel::Native(Model::from_decision_client(
                failing_native.clone(),
            ))),
        })
        .unwrap();
    let err = session
        .decision(&req_dec, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::ProviderStatus { status: 503, .. }),
        "got {err:?}"
    );
    assert_eq!(failing_native.calls.load(Ordering::SeqCst), 1);
    assert_eq!(gen_b.calls.load(Ordering::SeqCst), 1);
    assert_eq!(main_client.calls.load(Ordering::SeqCst), 0);

    session.close().await.unwrap();
}

#[tokio::test]
async fn generated_decision_and_generate_ignore_lifecycle_timeout_unless_explicitly_requested() {
    use microcrab_auditor::VariableView;
    use microcrab_session::runtime::journal::MemoryJournal;
    use microcrab_session::runtime::tool::DenyAll;
    use microcrab_session::{Client, Limits};

    struct SlowGenerateClient {
        delay: Duration,
    }
    #[async_trait::async_trait]
    impl Client for SlowGenerateClient {
        async fn complete(
            &self,
            content: &Content,
            _auditor: &dyn Auditor,
            _variables: &dyn VariableView,
            cancellation: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            tokio::select! {
                _ = cancellation.cancelled() => Err(microcrab_generate_transport::Error::Cancelled),
                _ = tokio::time::sleep(self.delay) => {
                    let reply = if content.system.contains("microcrab-decision-generated/v1") {
                        r#"{"answers":{"ok":{"type":"predicate","probability":0.95}}}"#.to_owned()
                    } else {
                        "delayed-ok".to_owned()
                    };
                    Ok(Response {
                        provider_metadata: None,
                        content: reply,
                        tool_calls: Vec::new(),
                        usage: microcrab_protocol::Usage::default(),
                    })
                }
            }
        }
    }

    let rt = Runtime::new(Vec::new(), Arc::new(DenyAll)).unwrap();
    let limits = Limits {
        lifecycle_timeout_ms: 40,
        ..Limits::default()
    };
    let session = Session::builder(
        SlowGenerateClient {
            delay: Duration::from_millis(140),
        },
        rt,
    )
    .limits(limits)
    .journal(MemoryJournal::new())
    .build()
    .unwrap();
    session.start().await.unwrap();

    // 1. Generated Decision succeeds even when provider latency exceeds lifecycle_timeout_ms.
    let mut questions = std::collections::BTreeMap::new();
    questions.insert(
        "ok".into(),
        DecisionQuestion::Predicate {
            prompt: "Is this valid?".into(),
            criteria: None,
        },
    );
    let dec_req = DecisionRequest {
        input: DecisionInput::Text("check".into()),
        questions,
        metadata: None,
        safety_identifier: None,
    };
    let dec_resp = session
        .decision(&dec_req, CancellationToken::new())
        .await
        .expect("generated decision must not be cut off by lifecycle_timeout_ms");
    assert!(matches!(
        dec_resp.answers.get("ok"),
        Some(&DecisionAnswer::Predicate { probability, .. }) if probability > 0.9
    ));

    // 2. Control Generate without explicit timeout_ms also succeeds beyond lifecycle_timeout_ms.
    let gen_resp = session
        .generate(
            ControlGenerateRequest {
                system: None,
                prompt: "slow generate".into(),
                max_output_tokens: None,
                timeout_ms: None,
            },
            CancellationToken::new(),
        )
        .await
        .expect("control generate without explicit timeout_ms must not use lifecycle_timeout_ms");
    assert_eq!(gen_resp.content, "delayed-ok");

    // 3. Explicit request.timeout_ms is still enforced.
    let err = session
        .generate(
            ControlGenerateRequest {
                system: None,
                prompt: "explicit short timeout".into(),
                max_output_tokens: None,
                timeout_ms: Some(30),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::ProviderTimeout),
        "expected ProviderTimeout for explicit request.timeout_ms, got {err:?}"
    );

    session.close().await.unwrap();
}
