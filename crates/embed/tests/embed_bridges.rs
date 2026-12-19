mod common;

use common::{ScriptedModel, engine_with_current_runtime};
use microcrab_embed::{
    Action, AuditRecord, AuditorError, BoxFuture, CancellationToken, ContentItem, EmbedAuditor,
    EmbedEngine, EmbedError, EmbedExternalTool, EmbedHookContext, EmbedModelSource,
    EmbedPermissionReviewer, EmbedSessionConfig, EmbedStorageConfig, EmbedToolCall,
    EmbedToolOutput, EngineConfig, Injection, Matcher, ModelEvent, Moment, Permission,
    PermissionConfig, PermissionDecision, PermissionReviewRequest, ResourceLimits, ToolDefinition,
    Travel, Usage, WasmAgentConfig, WasmLimits,
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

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

fn find_universal_wasm_path() -> std::path::PathBuf {
    if let Some(path) = std::env::var_os("MICROCRAB_UNIVERSAL_WASM") {
        return std::path::PathBuf::from(path);
    }
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
        let candidate = std::path::PathBuf::from(target_dir).join("universal.wasm");
        if candidate.is_file() {
            return candidate;
        }
    }
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "../../../target/root-build/core/universal.wasm",
        "../../target/universal.wasm",
        "../../../target/universal.wasm",
    ] {
        let candidate = manifest_dir.join(rel);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "universal.wasm not found; build it with `cargo xtask wasm agents -p microcrab-agent-universal --release`"
    );
}

#[tokio::test]
#[ignore = "requires prebuilt universal.wasm (set MICROCRAB_UNIVERSAL_WASM or build universal.wasm)"]
async fn universal_slash_catalog_is_empty_and_removed_commands_reject_before_admission() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let wasm_path = find_universal_wasm_path();

    let backends: Vec<(&str, EmbedStorageConfig, EmbedStorageConfig)> = vec![
        #[cfg(feature = "storage-file")]
        (
            "file",
            EmbedStorageConfig::File {
                directory: dir.path().join("file-slash"),
                restore: false,
            },
            EmbedStorageConfig::File {
                directory: dir.path().join("file-slash"),
                restore: true,
            },
        ),
        #[cfg(any(feature = "storage-sqlite-bundled", feature = "storage-sqlite-system"))]
        (
            "sqlite",
            EmbedStorageConfig::Sqlite {
                database: dir.path().join("sqlite-slash.sqlite"),
                restore: false,
            },
            EmbedStorageConfig::Sqlite {
                database: dir.path().join("sqlite-slash.sqlite"),
                restore: true,
            },
        ),
    ];
    assert!(
        !backends.is_empty(),
        "enable at least one durable storage feature"
    );

    for (label, initial_storage, restore_storage) in backends {
        let model = Arc::new(ScriptedModel::new(vec![vec![
            ModelEvent::TextDelta {
                text: "Baseline turn".into(),
            },
            ModelEvent::Finished {
                usage: Usage::default(),
            },
        ]]));
        let mut cfg =
            EmbedSessionConfig::new(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
        cfg.session_id = format!("embed-slash-{label}");
        cfg.storage = initial_storage;
        cfg.wasm_agent = Some(WasmAgentConfig {
            path: wasm_path.clone(),
            expected_sha256: None,
            limits: WasmLimits::default(),
        });

        let session = engine.open_session(cfg).await.unwrap();
        session.start().await.unwrap();

        let specs = session
            .list_slash_commands(CancellationToken::new())
            .await
            .unwrap();
        assert!(
            specs.is_empty(),
            "Universal must advertise no Guest slash commands for {label}: {specs:?}"
        );

        let err_goal = session
            .execute_slash_batch(
                vec![microcrab_embed::SlashInvocation {
                    command: "goal".into(),
                    raw_args: format!("verify {label}"),
                }],
                None,
                CancellationToken::new(),
            )
            .await
            .err()
            .expect("removed /goal must reject before turn admission");
        assert!(
            matches!(err_goal, EmbedError::Config(ref msg) if msg.contains("unknown agent slash command")),
            "{err_goal:?}"
        );

        let err_status_with_body = session
            .execute_slash_batch(
                vec![microcrab_embed::SlashInvocation {
                    command: "status".into(),
                    raw_args: String::new(),
                }],
                Some(microcrab_embed::SessionInput::text("also answer")),
                CancellationToken::new(),
            )
            .await
            .err()
            .expect("removed /status with body must reject before turn admission");
        assert!(
            matches!(err_status_with_body, EmbedError::Config(ref msg) if msg.contains("unknown agent slash command")),
            "{err_status_with_body:?}"
        );

        let mut baseline = session.submit_text("baseline".into()).await.unwrap();
        while let Some(ev) = baseline.next().await {
            ev.unwrap();
        }
        drop(baseline);
        session.checkpoint().await.unwrap();
        session.close().await.unwrap();

        let mut restore_cfg = EmbedSessionConfig::new(
            dir.path().to_path_buf(),
            EmbedModelSource::Custom(Arc::new(ScriptedModel::new(vec![]))),
        );
        restore_cfg.session_id = format!("embed-slash-{label}");
        restore_cfg.storage = restore_storage;
        restore_cfg.wasm_agent = Some(WasmAgentConfig {
            path: wasm_path.clone(),
            expected_sha256: None,
            limits: WasmLimits::default(),
        });
        let restored = engine.open_session(restore_cfg).await.unwrap();
        restored.start().await.unwrap();
        assert!(
            restored
                .list_slash_commands(CancellationToken::new())
                .await
                .unwrap()
                .is_empty()
        );
        restored.close().await.unwrap();
    }
}

#[tokio::test]
async fn embed_model_roles_route_functional_without_server_and_reject_duplicate_decision() {
    use microcrab_embed::{DecisionModel, EmbedDecisionClient, Model, ModelRoles};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let helper_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = helper_hits.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let body = r#"{"choices":[{"message":{"role":"assistant","content":"helper-http-ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let main_model = Arc::new(ScriptedModel::new(vec![vec![
        ModelEvent::TextDelta {
            text: "main answer".into(),
        },
        ModelEvent::Finished {
            usage: Usage::default(),
        },
    ]]));
    let helper_cfg = serde_json::json!({
        "protocol": "openai-compatible",
        "endpoint": format!("http://{addr}/v1/chat/completions"),
        "model": "helper-http",
        "api_key": "sentinel-helper"
    });
    let helper_model = Model::generate(
        serde_json::from_value(helper_cfg).unwrap(),
        Default::default(),
    )
    .unwrap()
    .into_generate();

    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(main_model.clone()),
    );
    cfg.roles = ModelRoles {
        functional_generate: Some(helper_model),
        delegate_generate: None,
        functional_decision: None,
    };
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    let response = session
        .generate(
            microcrab_embed::ControlGenerateRequest {
                system: None,
                prompt: "embed helper".into(),
                max_output_tokens: Some(32),
                timeout_ms: Some(5000),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(response.content, "helper-http-ok");
    assert_eq!(helper_hits.load(Ordering::SeqCst), 1);
    assert_eq!(main_model.seen_requests.lock().unwrap().len(), 0);
    let mut turn = session.submit_text("embed main".into()).await.unwrap();
    while let Some(ev) = turn.next().await {
        ev.unwrap();
    }
    drop(turn);
    assert_eq!(main_model.seen_requests.lock().unwrap().len(), 1);
    session.close().await.unwrap();
    server.abort();

    // Reject duplicate Functional Decision configuration (decision_client + roles.functional_decision).
    let mut dup_cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(main_model),
    );
    let decision_cfg = serde_json::json!({
        "endpoint": "https://example.invalid/decision",
        "model": "judge-1",
        "api_key": "sentinel"
    });
    let decision_model =
        Model::decision(serde_json::from_value(decision_cfg.clone()).unwrap()).unwrap();
    dup_cfg.decision_client =
        Some(EmbedDecisionClient::new(serde_json::from_value(decision_cfg).unwrap()).unwrap());
    dup_cfg.roles.functional_decision = Some(DecisionModel::Native(decision_model));
    let err = engine.open_session(dup_cfg).await.err().unwrap();
    assert!(
        matches!(err, EmbedError::Config(msg) if msg.contains("duplicate Functional Decision"))
    );
}

#[tokio::test]
async fn embed_generated_decision_only_model_evaluates_and_rejects_malformed_without_retry() {
    use microcrab_embed::{
        ChoiceOption, DecisionAnswer, DecisionBackendKind, DecisionInput, DecisionQuestion,
        DecisionRequest, Model, ModelRoles,
    };
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let return_bad = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hits_clone = hits.clone();
    let bad_clone = return_bad.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_clone.clone();
            let bad = bad_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let content = if bad.load(Ordering::Acquire) {
                    "```json\n{\"answers\":{}}\n```".to_owned()
                } else {
                    serde_json::json!({
                        "answers": {
                            "state": { "type": "choice", "selected": "ready", "probabilities": { "ready": 0.9, "pending": 0.1 } }
                        }
                    })
                    .to_string()
                };
                let body = serde_json::json!({
                    "choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 19, "completion_tokens": 7, "total_tokens": 26}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let model_cfg = serde_json::json!({
        "protocol": "openai-compatible",
        "endpoint": format!("http://{addr}/v1/chat/completions"),
        "model": "gen-only-model",
        "api_key": "sentinel-key"
    });
    let records = Arc::new(Mutex::new(Vec::new()));
    let auditor = Arc::new(RedactAndRewriteAuditor {
        records: records.clone(),
        saw_request_body: AtomicBool::new(false),
    });
    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Transport(serde_json::from_value(model_cfg.clone()).unwrap()),
    );
    cfg.auditor = Some(auditor.clone());
    cfg.roles = ModelRoles::default();
    assert!(cfg.decision_client.is_none());

    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();

    let req = DecisionRequest {
        input: DecisionInput::Text("check state".into()),
        questions: BTreeMap::from([(
            "state".into(),
            DecisionQuestion::Choice {
                prompt: "Current state".into(),
                options: vec![
                    ChoiceOption {
                        label: "ready".into(),
                        description: None,
                    },
                    ChoiceOption {
                        label: "pending".into(),
                        description: None,
                    },
                ],
                criteria: None,
            },
        )]),
        safety_identifier: None,
        metadata: None,
    };

    let ok = session
        .decision(req.clone(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(ok.backend, Some(DecisionBackendKind::Generated));
    assert_eq!(ok.model.as_deref(), Some("gen-only-model"));
    assert_eq!(ok.usage.as_ref().unwrap().total_tokens, Some(26));
    assert!(matches!(
        ok.answers.get("state"),
        Some(DecisionAnswer::Choice { selected, .. }) if selected == "ready"
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Explicit invalid generated JSON fails cleanly with 1 HTTP hit and no retry.
    return_bad.store(true, Ordering::Release);
    assert!(
        session
            .decision(req.clone(), CancellationToken::new())
            .await
            .is_err()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let _ = Model::from_client;
    session.close().await.unwrap();
    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Transport(serde_json::from_value(model_cfg).unwrap()),
    );
    cfg.auditor = Some(auditor);
    cfg.decision_client = Some(
        microcrab_embed::EmbedDecisionClient::new(
            serde_json::from_value(json!({
                "endpoint": format!("http://{addr}/v1/decisions"),
                "model": "native-judge", "protocol": "systemone"
            }))
            .unwrap(),
        )
        .unwrap(),
    );
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();
    // The fixture returns Generate JSON, invalid for native Decision.
    assert!(
        session
            .decision(req, CancellationToken::new())
            .await
            .is_err()
    );
    session.close().await.unwrap();
    server.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let records = records.lock().unwrap();
    let sent: Vec<_> = records
        .iter()
        .filter(|r| r.sent_request.is_some())
        .collect();
    let done: Vec<_> = records
        .iter()
        .filter(|r| r.outcome.is_some() && r.decision.is_some())
        .collect();
    assert_eq!((sent.len(), done.len()), (3, 3));
    for (i, (start, end)) in sent.iter().zip(done).enumerate() {
        assert_eq!(start.call_id, end.call_id);
        assert_eq!((start.turn_id, start.round), (None, None));
        let body = start.sent_request.as_deref().unwrap();
        assert!(!body.contains("sentinel-key"));
        assert_eq!(body.contains("microcrab-decision-generated/v1"), i != 2);
        let meta = serde_json::to_value(end.decision.as_ref().unwrap()).unwrap();
        assert_eq!(meta["backend"], if i == 2 { "native" } else { "generated" });
        assert_eq!(meta["question_ids"], json!(["state"]));
        assert_eq!(meta["transport_outcome"], "accepted");
        assert_eq!(
            serde_json::to_value(end.outcome).unwrap(),
            if i == 0 {
                "accepted"
            } else {
                "invalid_response"
            }
        );
        assert!(end.response.as_deref().unwrap().contains("choices"));
    }
}

#[tokio::test]
async fn embed_pre_poll_binding_unpolled_drop_and_native_no_fallback() {
    use microcrab_embed::{
        ChoiceOption, DecisionError, DecisionInput, DecisionModel, DecisionQuestion,
        DecisionRequest, DecisionResponse, Model, ModelRoles,
    };
    use std::collections::BTreeMap;

    struct CountingDecisionClient {
        calls: AtomicUsize,
        fail: bool,
    }
    #[async_trait::async_trait]
    impl microcrab_embed::DecisionClient for CountingDecisionClient {
        async fn evaluate(
            &self,
            _request: &DecisionRequest,
            _cancel: CancellationToken,
        ) -> Result<DecisionResponse, DecisionError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(DecisionError::Timeout);
            }
            Ok(DecisionResponse {
                model: Some("embed-native".into()),
                backend: Some(microcrab_embed::DecisionBackendKind::Native),
                answers: BTreeMap::from([(
                    "state".into(),
                    microcrab_embed::DecisionAnswer::Choice {
                        selected: "ready".into(),
                        probabilities: Default::default(),
                        confidence: Some(0.95),
                    },
                )]),
                usage: None,
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_with_current_runtime();
    let main_model = Arc::new(ScriptedModel::new(vec![]));
    let dec_a = Arc::new(CountingDecisionClient {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let dec_b = Arc::new(CountingDecisionClient {
        calls: AtomicUsize::new(0),
        fail: true,
    });

    let mut cfg = EmbedSessionConfig::new(
        dir.path().to_path_buf(),
        EmbedModelSource::Custom(main_model.clone()),
    );
    cfg.roles = ModelRoles {
        functional_generate: None,
        delegate_generate: None,
        functional_decision: Some(DecisionModel::Native(Model::from_decision_client(
            dec_a.clone(),
        ))),
    };
    let session = engine.open_session(cfg).await.unwrap();
    session.start().await.unwrap();

    let req = DecisionRequest {
        input: DecisionInput::Text("check readiness".into()),
        questions: BTreeMap::from([(
            "state".into(),
            DecisionQuestion::Choice {
                prompt: "State".into(),
                options: vec![
                    ChoiceOption {
                        label: "ready".into(),
                        description: None,
                    },
                    ChoiceOption {
                        label: "blocked".into(),
                        description: None,
                    },
                ],
                criteria: None,
            },
        )]),
        safety_identifier: None,
        metadata: None,
    };

    // Capture fut_a before switching roles to B, plus drop an unpolled future.
    let fut_a = session.decision(req.clone(), CancellationToken::new());
    drop(session.decision(req.clone(), CancellationToken::new()));
    assert_eq!(dec_a.calls.load(Ordering::SeqCst), 0);

    session
        .replace_model_roles(ModelRoles {
            functional_generate: None,
            delegate_generate: None,
            functional_decision: Some(DecisionModel::Native(Model::from_decision_client(
                dec_b.clone(),
            ))),
        })
        .unwrap();
    let fut_b = session.decision(req, CancellationToken::new());

    let res_a = fut_a.await.unwrap();
    assert_eq!(res_a.model.as_deref(), Some("embed-native"));
    let err_b = fut_b.await.unwrap_err();
    assert!(
        matches!(&err_b, EmbedError::Transport(msg) if msg.contains("timed out") || msg.contains("timeout")),
        "got {err_b:?}"
    );
    assert_eq!(dec_a.calls.load(Ordering::SeqCst), 1);
    assert_eq!(dec_b.calls.load(Ordering::SeqCst), 1);
    assert_eq!(main_model.seen_requests.lock().unwrap().len(), 0);

    // Pre-poll binding + unpolled drop for EmbedSession::generate.
    session
        .replace_model_roles(ModelRoles {
            functional_generate: Some(
                Model::generate(
                    microcrab_embed::TransportConfig {
                        protocol: microcrab_embed::Protocol::OpenaiCompatible,
                        auth: microcrab_embed::AuthMode::Bearer,
                        endpoint: "http://127.0.0.1:9/v1/chat/completions".into(),
                        model: "gen-a".into(),
                        api_key: Some("k".into()),
                        timeout_ms: 100,
                        max_request_bytes: None,
                        headers: Default::default(),
                    },
                    Default::default(),
                )
                .unwrap()
                .into_generate(),
            ),
            delegate_generate: None,
            functional_decision: None,
        })
        .unwrap();
    let gen_fut_a = session.generate(
        microcrab_embed::ControlGenerateRequest {
            system: None,
            prompt: "captured on a".into(),
            max_output_tokens: Some(64),
            timeout_ms: None,
        },
        CancellationToken::new(),
    );
    drop(session.generate(
        microcrab_embed::ControlGenerateRequest {
            system: None,
            prompt: "dropped unpolled".into(),
            max_output_tokens: Some(64),
            timeout_ms: None,
        },
        CancellationToken::new(),
    ));
    assert_eq!(main_model.seen_requests.lock().unwrap().len(), 0);
    session.replace_model_roles(ModelRoles::default()).unwrap();
    let _ = gen_fut_a.await.unwrap_err(); // hits closed port 9 on gen-a, confirming pre-poll capture; never calls main_model!
    assert_eq!(main_model.seen_requests.lock().unwrap().len(), 0);

    session.close().await.unwrap();
}
