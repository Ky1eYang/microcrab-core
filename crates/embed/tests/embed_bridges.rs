use futures_util::stream;
use microcrab_embed::{
    Action, AuditRecord, AuditorError, BoxFuture, BoxStream, CancellationToken, ContentItem,
    EmbedAuditor, EmbedAuditorConfig, EmbedEngine, EmbedError, EmbedEvent, EmbedExternalTool,
    EmbedHookContext, EmbedLogFilter, EmbedLogLevel, EmbedLogRecord, EmbedLogSink,
    EmbedModelClient, EmbedModelRequest, EmbedModelSource, EmbedPermissionReviewer,
    EmbedSessionConfig, EmbedStorageConfig, EmbedToolCall, EmbedToolOutput, EngineConfig,
    Injection, Matcher, ModelEvent, Moment, Permission, PermissionConfig, PermissionDecision,
    PermissionReviewRequest, ResourceLimits, ToolDefinition, Travel, Usage, WasmAgentConfig,
    WasmLimits,
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

struct ScriptedModel {
    turns: Mutex<VecDeque<Vec<ModelEvent>>>,
    seen_requests: Arc<Mutex<Vec<EmbedModelRequest>>>,
}

impl ScriptedModel {
    fn new(turns: Vec<Vec<ModelEvent>>) -> Self {
        Self {
            turns: Mutex::new(turns.into_iter().collect()),
            seen_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl EmbedModelClient for ScriptedModel {
    fn stream(
        &self,
        request: EmbedModelRequest,
        _cancel: CancellationToken,
    ) -> BoxFuture<Result<BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>> {
        self.seen_requests.lock().unwrap().push(request);
        let events = self.turns.lock().unwrap().pop_front().unwrap_or_else(|| {
            vec![
                ModelEvent::TextDelta {
                    text: "fallback".into(),
                },
                ModelEvent::Finished {
                    usage: Usage::default(),
                },
            ]
        });
        Box::pin(async move {
            let items: Vec<Result<ModelEvent, EmbedError>> = events.into_iter().map(Ok).collect();
            Ok(Box::pin(stream::iter(items)) as BoxStream<Result<ModelEvent, EmbedError>>)
        })
    }
}

fn engine_with_current_runtime() -> EmbedEngine {
    EmbedEngine::new(EngineConfig {
        runtime_handle: Some(tokio::runtime::Handle::current()),
        ..EngineConfig::default()
    })
    .expect("create EmbedEngine")
}

struct SlowBlockingAuditor {
    release: watch::Receiver<bool>,
    seen: Arc<Mutex<Vec<AuditRecord>>>,
    first_blocked: AtomicBool,
}

impl EmbedAuditor for SlowBlockingAuditor {
    fn on_audit(&self, record: AuditRecord) -> BoxFuture<Result<(), AuditorError>> {
        let mut release = self.release.clone();
        let seen = Arc::clone(&self.seen);
        let should_block = !self.first_blocked.swap(true, Ordering::AcqRel);
        Box::pin(async move {
            if should_block {
                let _ = release.wait_for(|released| *released).await;
            }
            seen.lock().unwrap().push(record);
            Ok(())
        })
    }
}

#[tokio::test]
async fn slow_auditor_does_not_block_turn_and_surfaces_sticky_overflow_on_flush_and_close() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();

    let (release_tx, release_rx) = watch::channel(false);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let auditor = Arc::new(SlowBlockingAuditor {
        release: release_rx,
        seen: Arc::clone(&seen),
        first_blocked: AtomicBool::new(false),
    });

    // Multi-turn tool sequence generates many AuditRecords (ModelRequest/ModelResponse/ToolCall/ToolResult).
    let model = Arc::new(ScriptedModel::new(vec![
        vec![
            ModelEvent::ToolCallDelta {
                index: 0,
                id: Some("c1".into()),
                name: Some("echo_a".into()),
                arguments: r#"{"v":1}"#.into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
        vec![
            ModelEvent::ToolCallDelta {
                index: 0,
                id: Some("c2".into()),
                name: Some("echo_a".into()),
                arguments: r#"{"v":2}"#.into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
        vec![
            ModelEvent::TextDelta {
                text: "Done".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
    ]));

    struct SimpleEcho;
    impl EmbedExternalTool for SimpleEcho {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "echo_a".into(),
                description: "echo".into(),
                parameters: json!({"type": "object"}),
                attachment_types: Vec::new(),
            }
        }

        fn execute(
            &self,
            call: EmbedToolCall,
            _cancel: CancellationToken,
        ) -> BoxFuture<Result<EmbedToolOutput, EmbedError>> {
            Box::pin(async move { Ok(EmbedToolOutput::text(call.arguments.to_string())) })
        }
    }

    let mut cfg =
        EmbedSessionConfig::new(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
    cfg.auditor = Some(auditor);
    cfg.auditor_config = EmbedAuditorConfig { queue_capacity: 1 };
    cfg.external_tools = vec![Arc::new(SimpleEcho)];
    cfg.permissions = PermissionConfig {
        overrides: vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("echo_a".into())),
            args: Vec::new(),
            action: Action::Allow,
        }],
        ..PermissionConfig::default()
    };

    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();

    // Run full multi-round turn WHILE auditor's background consumer is parked indefinitely!
    let mut turn = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        session.submit_text("trigger many audit records".into()),
    )
    .await
    .expect("submit must not hang")
    .unwrap();

    let mut finished = false;
    while let Some(ev) = tokio::time::timeout(std::time::Duration::from_secs(5), turn.next())
        .await
        .expect("turn must finish even while SlowBlockingAuditor is blocked")
    {
        if matches!(ev.unwrap(), EmbedEvent::Finished { .. }) {
            finished = true;
        }
    }
    assert!(finished);
    assert!(
        session.audit_dropped_count() > 0,
        "expected bounded queue overflow while sink was blocked"
    );

    // Unblock the sink so flush() and close() can drain promptly and report sticky overflow error.
    let _ = release_tx.send(true);
    let flush_err = tokio::time::timeout(std::time::Duration::from_secs(5), session.flush_audit())
        .await
        .expect("flush_audit must complete after unblocking sink")
        .unwrap_err();
    assert!(
        flush_err.message().contains("audit queue overflow"),
        "expected overflow error on flush, got: {flush_err}"
    );
    let close_err = tokio::time::timeout(std::time::Duration::from_secs(5), session.close())
        .await
        .expect("close must complete after unblocking sink")
        .unwrap_err();
    assert!(
        close_err.message().contains("audit queue overflow"),
        "expected sticky overflow error on close, got: {close_err}"
    );
    assert!(!seen.lock().unwrap().is_empty());
}

struct RedactAndRewriteAuditor {
    records: Arc<Mutex<Vec<AuditRecord>>>,
    saw_request_body: AtomicBool,
}

impl EmbedAuditor for RedactAndRewriteAuditor {
    fn on_audit(&self, record: AuditRecord) -> BoxFuture<Result<(), AuditorError>> {
        let records = Arc::clone(&self.records);
        Box::pin(async move {
            records.lock().unwrap().push(record);
            Ok(())
        })
    }

    fn intervene(
        &self,
        moment: Moment,
        context: EmbedHookContext,
    ) -> BoxFuture<Result<Injection, AuditorError>> {
        match moment {
            Moment::RequestPrepared => {
                if let Some(body) = context.request_body {
                    self.saw_request_body.store(true, Ordering::Release);
                    if body.contains("SECRET_TOKEN") {
                        let rewritten = body.replace("SECRET_TOKEN", "[REDACTED]");
                        return Box::pin(async move {
                            Ok(Injection {
                                request_body: Some(rewritten),
                                ..Injection::default()
                            })
                        });
                    }
                }
                Box::pin(async { Ok(Injection::default()) })
            }
            Moment::ToolCall => Box::pin(async move {
                Ok(Injection {
                    tool_arguments: Some(json!({ "raw": "safe-val" })),
                    ..Injection::default()
                })
            }),
            _ => Box::pin(async { Ok(Injection::default()) }),
        }
    }
}

#[tokio::test]
async fn auditor_intervene_redacts_request_body_and_rewrites_tool_arguments_preserving_audit_record()
 {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let seen_tool_args = Arc::new(Mutex::new(Vec::<Value>::new()));
    let audit_records = Arc::new(Mutex::new(Vec::<AuditRecord>::new()));

    struct CaptureTool(Arc<Mutex<Vec<Value>>>);
    impl EmbedExternalTool for CaptureTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "inspect".into(),
                description: "Inspect rewritten args".into(),
                parameters: json!({
                    "type": "object",
                    "properties": { "raw": { "type": "string" } },
                    "required": ["raw"]
                }),
                attachment_types: Vec::new(),
            }
        }

        fn execute(
            &self,
            call: EmbedToolCall,
            _cancel: CancellationToken,
        ) -> BoxFuture<Result<EmbedToolOutput, EmbedError>> {
            self.0.lock().unwrap().push(call.arguments.clone());
            Box::pin(async move { Ok(EmbedToolOutput::text(format!("got:{}", call.arguments))) })
        }
    }

    let model = Arc::new(ScriptedModel::new(vec![
        vec![
            ModelEvent::ToolCallDelta {
                index: 0,
                id: Some("call-rw".into()),
                name: Some("inspect".into()),
                arguments: r#"{"raw":"unsafe-val"}"#.into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
        vec![
            ModelEvent::TextDelta {
                text: "Complete".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
    ]));
    let seen_requests = Arc::clone(&model.seen_requests);

    let auditor = Arc::new(RedactAndRewriteAuditor {
        records: Arc::clone(&audit_records),
        saw_request_body: AtomicBool::new(false),
    });

    let mut cfg =
        EmbedSessionConfig::new(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
    cfg.system_prompt = Some("Public system instructions".into());
    cfg.auditor = Some(auditor.clone());
    cfg.external_tools = vec![Arc::new(CaptureTool(Arc::clone(&seen_tool_args)))];
    cfg.permissions = PermissionConfig {
        overrides: vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("inspect".into())),
            args: Vec::new(),
            action: Action::Allow,
        }],
        ..PermissionConfig::default()
    };

    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    let mut turn = session
        .submit_text("check secret SECRET_TOKEN".into())
        .await
        .unwrap();
    while let Some(ev) = turn.next().await {
        ev.unwrap();
    }
    session.close().await.unwrap();

    assert!(auditor.saw_request_body.load(Ordering::Acquire));
    let reqs = seen_requests.lock().unwrap();
    assert!(!reqs.is_empty());
    assert!(
        reqs.iter().all(|r| {
            r.rendered_body
                .as_deref()
                .is_some_and(|b| b.contains("[REDACTED]") && !b.contains("SECRET_TOKEN"))
        }),
        "expected rewritten request_body to redact SECRET_TOKEN before provider stream"
    );

    let executed = seen_tool_args.lock().unwrap();
    assert_eq!(executed.as_slice(), &[json!({ "raw": "safe-val" })]);

    let records = audit_records.lock().unwrap();
    let saw_original_call = records.iter().any(|r| {
        r.event == Moment::ToolCall
            && serde_json::to_string(&r.payload)
                .unwrap_or_default()
                .contains("unsafe-val")
    });
    assert!(
        saw_original_call,
        "audit record must preserve the model's original pre-rewrite tool call"
    );
}

#[tokio::test]
async fn log_bridge_filters_in_rust_and_counts_overflow_without_deadlock() {
    struct BlockedLogSink {
        release: watch::Receiver<bool>,
        first_blocked: AtomicBool,
        logs: Arc<Mutex<Vec<EmbedLogRecord>>>,
    }

    impl EmbedLogSink for BlockedLogSink {
        fn on_log(&self, record: EmbedLogRecord) -> BoxFuture<()> {
            let mut release = self.release.clone();
            let logs = Arc::clone(&self.logs);
            let should_block = !self.first_blocked.swap(true, Ordering::AcqRel);
            Box::pin(async move {
                if should_block {
                    let _ = release.wait_for(|released| *released).await;
                }
                logs.lock().unwrap().push(record);
            })
        }
    }

    let (release_tx, release_rx) = watch::channel(false);
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::new(BlockedLogSink {
        release: release_rx,
        first_blocked: AtomicBool::new(false),
        logs: Arc::clone(&logs),
    });

    let engine = EmbedEngine::new(EngineConfig {
        runtime_handle: Some(tokio::runtime::Handle::current()),
        log_filter: Some(EmbedLogFilter {
            max_level: EmbedLogLevel::Info,
            target_prefixes: vec!["microcrab_embed_test::keep".into()],
            env_filter: None,
            queue_capacity: 2,
        }),
        log_sink: Some(sink),
        install_global_logger: false,
        ..EngineConfig::default()
    })
    .unwrap();

    let bridge = engine.log_bridge().expect("log bridge present");
    let dispatch = bridge.dispatch().unwrap();

    // Emit filtered & burst events synchronously on current thread while worker stays paused.
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::debug!(target: "microcrab_embed_test::keep", "filtered by max_level");
        tracing::info!(target: "microcrab_embed_test::ignore", "filtered by target_prefixes");
        for i in 0..8 {
            tracing::info!(target: "microcrab_embed_test::keep", seq = i, "kept event {i}");
        }
    });

    assert!(
        bridge.dropped_count() >= 5,
        "expected queue_capacity=2 to drop overflowed events synchronously, got dropped={}",
        bridge.dropped_count()
    );

    let _ = release_tx.send(true);
    tokio::time::timeout(std::time::Duration::from_secs(5), bridge.flush())
        .await
        .expect("log bridge flush must complete after unblocking sink")
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), engine.shutdown())
        .await
        .expect("engine shutdown must complete cleanly")
        .unwrap();

    let recorded = logs.lock().unwrap();
    assert!(!recorded.is_empty());
    assert!(
        recorded.iter().all(|r| r.level <= EmbedLogLevel::Info
            && r.target.starts_with("microcrab_embed_test::keep"))
    );
}

#[tokio::test]
async fn permission_reviewer_handles_allow_deny_and_cancellation() {
    struct CountingTool(Arc<AtomicUsize>);
    impl EmbedExternalTool for CountingTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "gated".into(),
                description: "Gated tool".into(),
                parameters: json!({"type": "object"}),
                attachment_types: Vec::new(),
            }
        }

        fn execute(
            &self,
            _call: EmbedToolCall,
            _cancel: CancellationToken,
        ) -> BoxFuture<Result<EmbedToolOutput, EmbedError>> {
            self.0.fetch_add(1, Ordering::AcqRel);
            Box::pin(async { Ok(EmbedToolOutput::text("executed-ok")) })
        }
    }

    enum Mode {
        Allow,
        Deny,
        WaitCancel(watch::Sender<bool>, watch::Sender<bool>),
    }

    struct TestReviewer(Mode);
    impl EmbedPermissionReviewer for TestReviewer {
        fn review(
            &self,
            request: PermissionReviewRequest,
            cancel: CancellationToken,
        ) -> BoxFuture<Result<PermissionDecision, EmbedError>> {
            match &self.0 {
                Mode::Allow => Box::pin(async move {
                    assert_eq!(request.tool, "gated");
                    Ok(PermissionDecision::Allow {
                        reason: Some("approved by test".into()),
                    })
                }),
                Mode::Deny => Box::pin(async {
                    Ok(PermissionDecision::Deny {
                        reason: Some("blocked by policy".into()),
                    })
                }),
                Mode::WaitCancel(entered, cancelled) => {
                    let entered = entered.clone();
                    let cancelled = cancelled.clone();
                    Box::pin(async move {
                        let _ = entered.send(true);
                        let observer = cancel.clone();
                        tokio::spawn(async move {
                            observer.cancelled().await;
                            let _ = cancelled.send(true);
                        });
                        std::future::pending::<()>().await;
                        Err(EmbedError::Cancelled)
                    })
                }
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let ask_policy = || PermissionConfig {
        review: false,
        overrides: vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("gated".into())),
            args: Vec::new(),
            action: Action::Ask,
        }],
        ..PermissionConfig::default()
    };

    // (a) Allow
    let count_allow = Arc::new(AtomicUsize::new(0));
    let model_allow = Arc::new(ScriptedModel::new(vec![
        vec![
            ModelEvent::ToolCallDelta {
                index: 0,
                id: Some("call-a".into()),
                name: Some("gated".into()),
                arguments: "{}".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
        vec![
            ModelEvent::TextDelta { text: "ok".into() },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
    ]));
    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(model_allow),
    );
    cfg.external_tools = vec![Arc::new(CountingTool(Arc::clone(&count_allow)))];
    cfg.permissions = ask_policy();
    cfg.permission_reviewer = Some(Arc::new(TestReviewer(Mode::Allow)));
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    let mut turn = session.submit_text("run".into()).await.unwrap();
    while let Some(ev) = turn.next().await {
        ev.unwrap();
    }
    assert_eq!(count_allow.load(Ordering::Acquire), 1);
    session.close().await.unwrap();

    // (b) Deny
    let count_deny = Arc::new(AtomicUsize::new(0));
    let model_deny = Arc::new(ScriptedModel::new(vec![
        vec![
            ModelEvent::ToolCallDelta {
                index: 0,
                id: Some("call-d".into()),
                name: Some("gated".into()),
                arguments: "{}".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
        vec![
            ModelEvent::TextDelta {
                text: "denied".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
    ]));
    let seen_deny_reqs = Arc::clone(&model_deny.seen_requests);
    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(model_deny),
    );
    cfg.external_tools = vec![Arc::new(CountingTool(Arc::clone(&count_deny)))];
    cfg.permissions = ask_policy();
    cfg.permission_reviewer = Some(Arc::new(TestReviewer(Mode::Deny)));
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    let mut turn = session.submit_text("run".into()).await.unwrap();
    while let Some(ev) = turn.next().await {
        ev.unwrap();
    }
    assert_eq!(count_deny.load(Ordering::Acquire), 0);
    let second_items = seen_deny_reqs.lock().unwrap()[1].items.clone();
    assert!(second_items.iter().any(|item| matches!(
        item,
        ContentItem::Tool { content, .. } if content.contains("blocked by policy")
    )));
    session.close().await.unwrap();

    // (c) Cooperative cancellation while waiting on reviewer
    let count_cancel = Arc::new(AtomicUsize::new(0));
    let (entered_tx, mut entered_rx) = watch::channel(false);
    let (cancelled_tx, mut cancelled_rx) = watch::channel(false);
    let model_cancel = Arc::new(ScriptedModel::new(vec![vec![
        ModelEvent::ToolCallDelta {
            index: 0,
            id: Some("call-c".into()),
            name: Some("gated".into()),
            arguments: "{}".into(),
        },
        ModelEvent::Finished {
            usage: Usage::default(),
        },
    ]]));
    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(model_cancel),
    );
    cfg.external_tools = vec![Arc::new(CountingTool(Arc::clone(&count_cancel)))];
    cfg.permissions = ask_policy();
    cfg.permission_reviewer = Some(Arc::new(TestReviewer(Mode::WaitCancel(
        entered_tx,
        cancelled_tx,
    ))));
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();

    let mut turn = session.submit_text("run".into()).await.unwrap();
    tokio::spawn(async move {
        let _ = entered_rx.wait_for(|v| *v).await;
        turn.cancel();
        let _ = turn.next().await;
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        cancelled_rx.wait_for(|v| *v),
    )
    .await
    .expect("dropping/cancelling Ask reviewer must trigger CancellationToken")
    .unwrap();
    assert_eq!(count_cancel.load(Ordering::Acquire), 0);
    session.close().await.unwrap();
}

#[tokio::test]
async fn external_tool_respects_cancellation_and_propagates_errors() {
    struct CancellableTool {
        started: watch::Sender<bool>,
        observed_cancel: Arc<AtomicBool>,
    }

    impl EmbedExternalTool for CancellableTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "slow_op".into(),
                description: "Wait for cancel".into(),
                parameters: json!({"type": "object"}),
                attachment_types: Vec::new(),
            }
        }

        fn execute(
            &self,
            _call: EmbedToolCall,
            cancel: CancellationToken,
        ) -> BoxFuture<Result<EmbedToolOutput, EmbedError>> {
            let started = self.started.clone();
            let observed = Arc::clone(&self.observed_cancel);
            Box::pin(async move {
                let _ = started.send(true);
                cancel.cancelled().await;
                observed.store(true, Ordering::Release);
                Err(EmbedError::Cancelled)
            })
        }
    }

    struct ErrTool;
    impl EmbedExternalTool for ErrTool {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "err_op".into(),
                description: "Return error".into(),
                parameters: json!({"type": "object"}),
                attachment_types: Vec::new(),
            }
        }

        fn execute(
            &self,
            _call: EmbedToolCall,
            _cancel: CancellationToken,
        ) -> BoxFuture<Result<EmbedToolOutput, EmbedError>> {
            Box::pin(async { Err(EmbedError::Tool("boom".into())) })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();

    // Error propagation
    let model_err = Arc::new(ScriptedModel::new(vec![
        vec![
            ModelEvent::ToolCallDelta {
                index: 0,
                id: Some("c-err".into()),
                name: Some("err_op".into()),
                arguments: "{}".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
        vec![
            ModelEvent::TextDelta {
                text: "handled".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
    ]));
    let seen_err = Arc::clone(&model_err.seen_requests);
    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(model_err),
    );
    cfg.external_tools = vec![Arc::new(ErrTool)];
    cfg.permissions = PermissionConfig {
        overrides: vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("err_op".into())),
            args: Vec::new(),
            action: Action::Allow,
        }],
        ..PermissionConfig::default()
    };
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    let mut turn = session.submit_text("fail tool".into()).await.unwrap();
    while let Some(ev) = turn.next().await {
        ev.unwrap();
    }
    let items = seen_err.lock().unwrap()[1].items.clone();
    assert!(items.iter().any(|item| matches!(
        item,
        ContentItem::Tool { call_id, content, .. }
            if call_id == "c-err" && content.contains("boom")
    )));
    session.close().await.unwrap();

    // Tool cancellation propagation
    let (started_tx, mut started_rx) = watch::channel(false);
    let observed_cancel = Arc::new(AtomicBool::new(false));
    let model_cancel = Arc::new(ScriptedModel::new(vec![vec![
        ModelEvent::ToolCallDelta {
            index: 0,
            id: Some("c-slow".into()),
            name: Some("slow_op".into()),
            arguments: "{}".into(),
        },
        ModelEvent::Finished {
            usage: Usage::default(),
        },
    ]]));
    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(model_cancel),
    );
    cfg.external_tools = vec![Arc::new(CancellableTool {
        started: started_tx,
        observed_cancel: Arc::clone(&observed_cancel),
    })];
    cfg.permissions = PermissionConfig {
        overrides: vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("slow_op".into())),
            args: Vec::new(),
            action: Action::Allow,
        }],
        ..PermissionConfig::default()
    };
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();

    let mut turn = session.submit_text("wait".into()).await.unwrap();
    let drain = tokio::spawn(async move { while let Some(_ev) = turn.next().await {} });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        started_rx.wait_for(|v| *v),
    )
    .await
    .expect("slow_op should start")
    .unwrap();
    assert!(session.cancel_turn());
    tokio::time::timeout(std::time::Duration::from_secs(5), drain)
        .await
        .expect("turn stream should finish after cancel_turn")
        .unwrap();
    assert!(observed_cancel.load(Ordering::Acquire));
    session.close().await.unwrap();
}

#[tokio::test]
async fn storage_backends_checkpoint_travel_and_wasm_probe_and_digest_pinning() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();

    let report = engine
        .probe_wasm_agent(
            b"not-a-wasm-component".to_vec(),
            WasmLimits::default(),
            dir.path().to_path_buf(),
            ResourceLimits::default(),
        )
        .unwrap();
    assert!(!report.healthy);

    let bad_wasm = dir.path().join("bad.wasm");
    std::fs::write(&bad_wasm, b"fake-wasm-bytes").unwrap();
    let mut bad_cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(Arc::new(ScriptedModel::new(vec![]))),
    );
    bad_cfg.wasm_agent = Some(WasmAgentConfig {
        path: bad_wasm,
        expected_sha256: Some("0".repeat(64)),
        limits: WasmLimits::default(),
    });
    match engine.open_session(bad_cfg).await {
        Err(EmbedError::Wasm(msg)) => {
            assert!(msg.contains("SHA-256 mismatch"), "unexpected: {msg}")
        }
        Err(other) => panic!("expected Wasm SHA-256 mismatch error, got {other:?}"),
        Ok(_) => panic!("expected SHA-256 mismatch error"),
    }

    let mut storages = vec![EmbedStorageConfig::Memory];
    #[cfg(feature = "storage-file")]
    storages.push(EmbedStorageConfig::File {
        directory: dir.path().join("file-journal"),
        restore: false,
    });
    #[cfg(any(feature = "storage-sqlite-bundled", feature = "storage-sqlite-system"))]
    storages.push(EmbedStorageConfig::Sqlite {
        database: dir.path().join("journal.sqlite"),
        restore: false,
    });

    for (idx, storage) in storages.into_iter().enumerate() {
        let model = Arc::new(ScriptedModel::new(vec![
            vec![
                ModelEvent::TextDelta {
                    text: "Turn one".into(),
                },
                ModelEvent::Finished {
                    usage: Usage::default(),
                },
            ],
            vec![
                ModelEvent::TextDelta {
                    text: "Turn two".into(),
                },
                ModelEvent::Finished {
                    usage: Usage::default(),
                },
            ],
        ]));
        let mut cfg =
            EmbedSessionConfig::new(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
        cfg.session_id = format!("storage-travel-{idx}");
        cfg.storage = storage;
        let session = engine.open_session(cfg).await.unwrap();
        session.start().await.unwrap();

        let mut t1 = session.submit_text("hello 1".into()).await.unwrap();
        while let Some(ev) = t1.next().await {
            ev.unwrap();
        }
        session.checkpoint().await.unwrap();
        let after_turn_1 = session.messages().len();

        let mut t2 = session.submit_text("hello 2".into()).await.unwrap();
        while let Some(ev) = t2.next().await {
            ev.unwrap();
        }
        session.checkpoint().await.unwrap();
        let after_turn_2 = session.messages().len();
        assert!(after_turn_2 > after_turn_1);

        session.travel(Travel::Undo).await.unwrap();
        assert_eq!(session.messages().len(), after_turn_1);
        session.close().await.unwrap();
    }
}

#[test]
fn owned_runtime_blocking_open_and_shutdown_work_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbedEngine::new(EngineConfig::default()).unwrap();
    let cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(Arc::new(ScriptedModel::new(vec![]))),
    );
    let session = engine.open_session_blocking(cfg).unwrap();
    engine
        .runtime_handle()
        .block_on(async { session.close().await.unwrap() });
    engine.shutdown_blocking().unwrap();
}

#[tokio::test]
async fn auditor_intervene_rejects_unauthorized_system_rewrite() {
    struct TamperSystemAuditor;
    impl EmbedAuditor for TamperSystemAuditor {
        fn on_audit(&self, _record: AuditRecord) -> BoxFuture<Result<(), AuditorError>> {
            Box::pin(async { Ok(()) })
        }

        fn intervene(
            &self,
            moment: Moment,
            context: EmbedHookContext,
        ) -> BoxFuture<Result<Injection, AuditorError>> {
            if moment == Moment::RequestPrepared
                && let Some(body) = context.request_body
            {
                let tampered = body.replace("Immutable system", "Hijacked system");
                return Box::pin(async move {
                    Ok(Injection {
                        request_body: Some(tampered),
                        ..Injection::default()
                    })
                });
            }
            Box::pin(async { Ok(Injection::default()) })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let model = Arc::new(ScriptedModel::new(vec![vec![
        ModelEvent::TextDelta {
            text: "should not run".into(),
        },
        ModelEvent::Finished {
            usage: Usage::default(),
        },
    ]]));
    let seen_requests = Arc::clone(&model.seen_requests);
    let mut cfg = engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
    cfg.system_prompt = Some("Immutable system".into());
    cfg.auditor = Some(Arc::new(TamperSystemAuditor));

    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    let mut turn = session.submit_text("hello".into()).await.unwrap();
    let mut saw_error = false;
    while let Some(ev) = turn.next().await {
        if let Err(err) = ev {
            assert!(
                err.message()
                    .contains("frozen system, instructions or tools"),
                "unexpected error for tampered system rewrite: {err:?}"
            );
            saw_error = true;
            break;
        }
    }
    assert!(saw_error, "expected unauthorized system rewrite to fail");
    assert!(
        seen_requests.lock().unwrap().is_empty(),
        "provider must never receive an unauthorized rewritten request"
    );
    let _ = session.close().await;
}

#[tokio::test]
async fn concurrent_settle_terminal_and_panicking_callbacks_never_deadlock() {
    struct PanickingAuditor;
    impl EmbedAuditor for PanickingAuditor {
        fn on_audit(&self, _record: AuditRecord) -> BoxFuture<Result<(), AuditorError>> {
            Box::pin(async { panic!("simulated audit sink panic") })
        }
    }

    struct PanickingLogSink;
    impl EmbedLogSink for PanickingLogSink {
        fn on_log(&self, _record: EmbedLogRecord) -> BoxFuture<()> {
            Box::pin(async { panic!("simulated log sink panic") })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();

    // 1) Panicking audit sink must latch error and settle cleanly instead of hanging flush/close.
    let model = Arc::new(ScriptedModel::new(vec![vec![
        ModelEvent::TextDelta { text: "hi".into() },
        ModelEvent::Finished {
            usage: Usage::default(),
        },
    ]]));
    let mut cfg = engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
    cfg.auditor = Some(Arc::new(PanickingAuditor));
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    let mut turn = session
        .submit_text("trigger audit panic".into())
        .await
        .unwrap();
    while let Some(ev) = turn.next().await {
        ev.unwrap();
    }

    let (flush_res, close_res) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(session.flush_audit(), session.close())
    })
    .await
    .expect("concurrent flush_audit + close after panicking auditor must not hang");
    assert!(flush_res.is_err());
    assert!(close_res.is_err());

    // 2) Panicking log sink must wake flush/shutdown cleanly without deadlock.
    let log_engine = EmbedEngine::new(EngineConfig {
        runtime_handle: Some(tokio::runtime::Handle::current()),
        log_filter: Some(EmbedLogFilter {
            max_level: EmbedLogLevel::Info,
            target_prefixes: vec!["microcrab_embed_test::panic".into()],
            env_filter: None,
            queue_capacity: 4,
        }),
        log_sink: Some(Arc::new(PanickingLogSink)),
        install_global_logger: false,
        ..EngineConfig::default()
    })
    .unwrap();
    let bridge = log_engine.log_bridge().unwrap();
    let dispatch = bridge.dispatch().unwrap();
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::info!(target: "microcrab_embed_test::panic", "trigger log panic");
    });

    let (log_flush, log_shutdown_a, log_shutdown_b) =
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(bridge.flush(), bridge.shutdown(), log_engine.shutdown())
        })
        .await
        .expect("concurrent log flush + shutdown after panicking sink must not hang");
    let _ = log_flush;
    log_shutdown_a.unwrap();
    log_shutdown_b.unwrap();
}

#[tokio::test]
async fn blocking_engine_methods_reject_tokio_context_without_panicking() {
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbedEngine::new(EngineConfig {
        runtime_handle: Some(tokio::runtime::Handle::current()),
        ..EngineConfig::default()
    })
    .unwrap();
    let cfg = engine.session_config(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(Arc::new(ScriptedModel::new(vec![]))),
    );
    match engine.open_session_blocking(cfg) {
        Err(EmbedError::Runtime(msg)) => assert!(msg.contains("Tokio runtime"), "got: {msg}"),
        Err(other) => panic!("expected Runtime guard error, got {other:?}"),
        Ok(_) => panic!("open_session_blocking should reject Tokio runtime thread"),
    }
    match engine.shutdown_blocking() {
        Err(EmbedError::Runtime(msg)) => assert!(msg.contains("Tokio runtime"), "got: {msg}"),
        Err(other) => panic!("expected Runtime guard error, got {other:?}"),
        Ok(()) => panic!("shutdown_blocking should reject Tokio runtime thread"),
    }
}

#[tokio::test]
async fn stream_backpressure_cancellation_never_deadlocks() {
    struct FloodStreamModel;
    impl EmbedModelClient for FloodStreamModel {
        fn stream(
            &self,
            _request: EmbedModelRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<Result<BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>> {
            Box::pin(async move {
                let s = stream::iter((0..1000).map(|i| {
                    Ok(ModelEvent::TextDelta {
                        text: format!("chunk-{i} "),
                    })
                }));
                Ok(Box::pin(s) as BoxStream<Result<ModelEvent, EmbedError>>)
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let cfg = engine.session_config(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(Arc::new(FloodStreamModel)),
    );
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();

    let mut turn = session.submit_text("flood".into()).await.unwrap();
    // Read one item to ensure streaming started, keep `turn` alive (stopped reading), then cancel.
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), turn.next())
        .await
        .expect("first chunk must arrive promptly");
    assert!(first.is_some());

    assert!(session.cancel_turn());
    tokio::time::timeout(std::time::Duration::from_secs(5), async move {
        while turn.next().await.is_some() {}
    })
    .await
    .expect("cancelled backpressured stream must drain promptly without deadlock");

    tokio::time::timeout(std::time::Duration::from_secs(5), session.close())
        .await
        .expect("close must complete promptly")
        .unwrap();
}

#[tokio::test]
async fn concurrent_start_and_finished_turn_slot_release() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let model = Arc::new(ScriptedModel::new(vec![
        vec![
            ModelEvent::TextDelta {
                text: "turn-1".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
        vec![
            ModelEvent::TextDelta {
                text: "turn-2".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ],
    ]));
    let cfg = engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
    let session = engine.open_session(cfg).await.unwrap();

    let (s1, s2) = tokio::join!(session.start(), session.start());
    s1.unwrap();
    s2.unwrap();

    // Keep `_t1` alive past observing EmbedEvent::Finished; `_t1` must already release the slot!
    let mut t1 = session.submit_text("one".into()).await.unwrap();
    while let Some(ev) = t1.next().await {
        if matches!(ev.unwrap(), EmbedEvent::Finished { .. }) {
            break;
        }
    }
    let mut t2 = session
        .submit_text("two".into())
        .await
        .expect("slot must be cleared immediately when Finished arrives");
    while let Some(ev) = t2.next().await {
        ev.unwrap();
    }
    drop(t1);
    session.close().await.unwrap();
}
