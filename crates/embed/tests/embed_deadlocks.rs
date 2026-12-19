mod common;

use common::{ScriptedModel, engine_with_current_runtime};
use futures_util::stream;
use microcrab_embed::{
    Action, AuditRecord, AuditorError, BoxFuture, BoxStream, CancellationToken, EmbedAuditor,
    EmbedAuditorConfig, EmbedEngine, EmbedError, EmbedEvent, EmbedExternalTool, EmbedLogFilter,
    EmbedLogLevel, EmbedLogRecord, EmbedLogSink, EmbedModelClient, EmbedModelRequest,
    EmbedModelSource, EmbedSessionConfig, EmbedToolCall, EmbedToolOutput, EngineConfig, Matcher,
    ModelEvent, Permission, PermissionConfig, ToolDefinition, Usage,
};
use serde_json::json;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

const DEFAULT_DEADLOCK_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_WATCHDOG_GRACE: Duration = Duration::from_secs(3);

fn run_deadlock_test_async<F, Fut>(name: &'static str, make_future: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + 'static,
{
    run_deadlock_test_async_with_grace(
        name,
        DEFAULT_DEADLOCK_TIMEOUT,
        DEFAULT_WATCHDOG_GRACE,
        make_future,
    );
}

fn run_deadlock_test_async_with_grace<F, Fut>(
    name: &'static str,
    async_timeout: Duration,
    watchdog_grace: Duration,
    make_future: F,
) where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel::<std::thread::Result<()>>();
    // Intentionally detach the OS worker thread (do not `.join()`) so a synchronous lock or
    // executor starvation bug can never prevent the test runner from reporting a timeout panic.
    let _worker = std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build deadlock test Tokio runtime");
            let run_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                rt.block_on(async move {
                    // Keep the nested test future off the watchdog's OS stack. In debug
                    // builds select! otherwise moves the whole concurrent-start fixture.
                    let fut = Box::pin(make_future());
                    tokio::select! {
                        () = fut => {}
                        () = tokio::time::sleep(async_timeout) => {
                            panic!(
                                "deadlock timeout (async): `{name}` did not complete within {async_timeout:?}"
                            );
                        }
                    }
                });
            }));
            rt.shutdown_timeout(Duration::from_secs(1));
            if let Err(payload) = run_res {
                std::panic::resume_unwind(payload);
            }
        }));
        let _ = tx.send(outcome);
    });

    let hard_timeout = async_timeout + watchdog_grace;
    match rx.recv_timeout(hard_timeout) {
        Ok(Ok(())) => {}
        Ok(Err(payload)) => std::panic::resume_unwind(payload),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!(
                "deadlock timeout (watchdog): `{name}` blocked worker thread beyond {hard_timeout:?}"
            );
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!(
                "deadlock test worker for `{name}` terminated unexpectedly without reporting status"
            );
        }
    }
}

async fn await_within<T>(
    step: &'static str,
    duration: Duration,
    fut: impl Future<Output = T>,
) -> T {
    tokio::select! {
        out = fut => out,
        () = tokio::time::sleep(duration) => {
            panic!("deadlock timeout at step `{step}` after {duration:?}");
        }
    }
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

#[test]
fn slow_auditor_does_not_block_turn_and_surfaces_sticky_overflow_on_flush_and_close() {
    run_deadlock_test_async(
        "slow_auditor_does_not_block_turn_and_surfaces_sticky_overflow_on_flush_and_close",
        || async {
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

            let session = await_within(
                "open_session",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.open_session(cfg),
            )
            .await
            .unwrap();
            await_within("session.start", DEFAULT_DEADLOCK_TIMEOUT, session.start())
                .await
                .unwrap();

            // Run full multi-round turn WHILE auditor's background consumer is parked indefinitely!
            let mut turn = await_within(
                "submit_text",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("trigger many audit records".into()),
            )
            .await
            .unwrap();

            let mut finished = false;
            while let Some(ev) =
                await_within("turn.next", DEFAULT_DEADLOCK_TIMEOUT, turn.next()).await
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
            let flush_err = await_within(
                "flush_audit",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.flush_audit(),
            )
            .await
            .unwrap_err();
            assert!(
                flush_err.message().contains("audit queue overflow"),
                "expected overflow error on flush, got: {flush_err}"
            );
            let close_err =
                await_within("session.close", DEFAULT_DEADLOCK_TIMEOUT, session.close())
                    .await
                    .unwrap_err();
            assert!(
                close_err.message().contains("audit queue overflow"),
                "expected sticky overflow error on close, got: {close_err}"
            );
            assert!(!seen.lock().unwrap().is_empty());
        },
    );
}

#[test]
fn log_bridge_filters_in_rust_and_counts_overflow_without_deadlock() {
    run_deadlock_test_async(
        "log_bridge_filters_in_rust_and_counts_overflow_without_deadlock",
        || async {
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
            await_within("log_bridge.flush", DEFAULT_DEADLOCK_TIMEOUT, bridge.flush())
                .await
                .unwrap();
            await_within(
                "engine.shutdown",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.shutdown(),
            )
            .await
            .unwrap();

            let recorded = logs.lock().unwrap();
            assert!(!recorded.is_empty());
            assert!(recorded.iter().all(|r| r.level <= EmbedLogLevel::Info
                && r.target.starts_with("microcrab_embed_test::keep")));
        },
    );
}

#[test]
fn concurrent_settle_terminal_and_panicking_callbacks_never_deadlock() {
    run_deadlock_test_async(
        "concurrent_settle_terminal_and_panicking_callbacks_never_deadlock",
        || async {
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
            let mut cfg =
                engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
            cfg.auditor = Some(Arc::new(PanickingAuditor));
            let session = await_within(
                "open_session",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.open_session(cfg),
            )
            .await
            .unwrap();
            await_within("session.start", DEFAULT_DEADLOCK_TIMEOUT, session.start())
                .await
                .unwrap();
            let mut turn = await_within(
                "submit_text",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("trigger audit panic".into()),
            )
            .await
            .unwrap();
            while let Some(ev) =
                await_within("turn.next", DEFAULT_DEADLOCK_TIMEOUT, turn.next()).await
            {
                ev.unwrap();
            }

            let (flush_res, close_res) = await_within(
                "concurrent flush_audit + close",
                DEFAULT_DEADLOCK_TIMEOUT,
                async { tokio::join!(session.flush_audit(), session.close()) },
            )
            .await;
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

            let (log_flush, log_shutdown_a, log_shutdown_b) = await_within(
                "concurrent log flush + shutdown",
                DEFAULT_DEADLOCK_TIMEOUT,
                async { tokio::join!(bridge.flush(), bridge.shutdown(), log_engine.shutdown()) },
            )
            .await;
            let _ = log_flush;
            log_shutdown_a.unwrap();
            log_shutdown_b.unwrap();
        },
    );
}

#[test]
fn blocking_engine_methods_reject_tokio_context_without_panicking() {
    run_deadlock_test_async(
        "blocking_engine_methods_reject_tokio_context_without_panicking",
        || async {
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
                Err(EmbedError::Runtime(msg)) => {
                    assert!(msg.contains("Tokio runtime"), "got: {msg}")
                }
                Err(other) => panic!("expected Runtime guard error, got {other:?}"),
                Ok(_) => panic!("open_session_blocking should reject Tokio runtime thread"),
            }
            match engine.shutdown_blocking() {
                Err(EmbedError::Runtime(msg)) => {
                    assert!(msg.contains("Tokio runtime"), "got: {msg}")
                }
                Err(other) => panic!("expected Runtime guard error, got {other:?}"),
                Ok(()) => panic!("shutdown_blocking should reject Tokio runtime thread"),
            }
        },
    );
}

#[test]
fn stream_backpressure_cancellation_never_deadlocks() {
    run_deadlock_test_async(
        "stream_backpressure_cancellation_never_deadlocks",
        || async {
            struct FloodStreamModel;
            impl EmbedModelClient for FloodStreamModel {
                fn stream(
                    &self,
                    _request: EmbedModelRequest,
                    _cancel: CancellationToken,
                ) -> BoxFuture<Result<BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>>
                {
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
            let session = await_within(
                "open_session",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.open_session(cfg),
            )
            .await
            .unwrap();
            await_within("session.start", DEFAULT_DEADLOCK_TIMEOUT, session.start())
                .await
                .unwrap();

            let mut turn = await_within(
                "submit_text",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("flood".into()),
            )
            .await
            .unwrap();
            // Read one item to ensure streaming started, keep `turn` alive (stopped reading), then cancel.
            let first = await_within(
                "first backpressured chunk",
                DEFAULT_DEADLOCK_TIMEOUT,
                turn.next(),
            )
            .await;
            assert!(first.is_some());

            assert!(session.cancel_turn());
            await_within(
                "drain cancelled backpressured stream",
                DEFAULT_DEADLOCK_TIMEOUT,
                async move { while turn.next().await.is_some() {} },
            )
            .await;

            await_within("session.close", DEFAULT_DEADLOCK_TIMEOUT, session.close())
                .await
                .unwrap();
        },
    );
}

#[test]
fn concurrent_start_and_finished_turn_slot_release() {
    run_deadlock_test_async(
        "concurrent_start_and_finished_turn_slot_release",
        || async {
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
            let cfg =
                engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
            let session = await_within(
                "open_session",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.open_session(cfg),
            )
            .await
            .unwrap();

            let (s1, s2) = await_within("concurrent start", DEFAULT_DEADLOCK_TIMEOUT, async {
                tokio::join!(session.start(), session.start())
            })
            .await;
            s1.unwrap();
            s2.unwrap();

            // Keep `t1` alive past observing EmbedEvent::Finished; `t1` must already release the slot!
            let mut t1 = await_within(
                "submit_text one",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("one".into()),
            )
            .await
            .unwrap();
            while let Some(ev) = await_within("t1.next", DEFAULT_DEADLOCK_TIMEOUT, t1.next()).await
            {
                if matches!(ev.unwrap(), EmbedEvent::Finished { .. }) {
                    break;
                }
            }
            let mut t2 = await_within(
                "submit_text two",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("two".into()),
            )
            .await
            .expect("slot must be cleared immediately when Finished arrives");
            while let Some(ev) = await_within("t2.next", DEFAULT_DEADLOCK_TIMEOUT, t2.next()).await
            {
                ev.unwrap();
            }
            drop(t1);
            await_within("session.close", DEFAULT_DEADLOCK_TIMEOUT, session.close())
                .await
                .unwrap();
        },
    );
}

#[test]
fn finished_embed_turn_releases_settlement_for_submit_checkpoint_and_close() {
    run_deadlock_test_async(
        "finished_embed_turn_releases_settlement_for_submit_checkpoint_and_close",
        || async {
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
            let cfg =
                engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
            let session = await_within(
                "open_session",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.open_session(cfg),
            )
            .await
            .unwrap();
            await_within("start", DEFAULT_DEADLOCK_TIMEOUT, session.start())
                .await
                .unwrap();

            // Observe Finished, then keep `t1` alive past submit, checkpoint, and close.
            let mut t1 = await_within(
                "submit one",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("one".into()),
            )
            .await
            .unwrap();
            while let Some(ev) = await_within("t1.next", DEFAULT_DEADLOCK_TIMEOUT, t1.next()).await
            {
                if matches!(ev.unwrap(), EmbedEvent::Finished { .. }) {
                    break;
                }
            }
            // End-of-stream None also leaves ownership released.
            assert!(
                await_within("t1.eof", DEFAULT_DEADLOCK_TIMEOUT, t1.next())
                    .await
                    .is_none()
            );

            // Checkpoint, next submit, and bounded close must all succeed while `t1` stays alive.
            await_within("checkpoint", DEFAULT_DEADLOCK_TIMEOUT, session.checkpoint())
                .await
                .unwrap();
            let mut t2 = await_within(
                "submit two",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("two".into()),
            )
            .await
            .unwrap();
            while let Some(ev) = await_within("t2.next", DEFAULT_DEADLOCK_TIMEOUT, t2.next()).await
            {
                if matches!(ev.unwrap(), EmbedEvent::Finished { .. }) {
                    break;
                }
            }
            await_within("session.close", DEFAULT_DEADLOCK_TIMEOUT, session.close())
                .await
                .unwrap();
            drop(t2);
            drop(t1);
        },
    );
}

#[test]
fn error_or_dropped_embed_turn_releases_ownership_and_allows_recovery() {
    struct FailOnceModel {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl EmbedModelClient for FailOnceModel {
        fn stream(
            &self,
            _request: EmbedModelRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<Result<BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            Box::pin(async move {
                if n == 1 {
                    let items: Vec<Result<ModelEvent, EmbedError>> = vec![Err(
                        EmbedError::Transport("simulated stream failure".into()),
                    )];
                    Ok(Box::pin(stream::iter(items)) as BoxStream<Result<ModelEvent, EmbedError>>)
                } else {
                    let items: Vec<Result<ModelEvent, EmbedError>> = vec![
                        Ok(ModelEvent::TextDelta {
                            text: format!("ok-{n}"),
                        }),
                        Ok(ModelEvent::Finished {
                            usage: Usage::default(),
                        }),
                    ];
                    Ok(Box::pin(stream::iter(items)) as BoxStream<Result<ModelEvent, EmbedError>>)
                }
            })
        }
    }

    run_deadlock_test_async(
        "error_or_dropped_embed_turn_releases_ownership_and_allows_recovery",
        || async {
            let dir = tempfile::tempdir().unwrap();
            let engine = engine_with_current_runtime();
            let model = Arc::new(FailOnceModel {
                calls: std::sync::atomic::AtomicUsize::new(0),
            });
            let cfg =
                engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
            let session = await_within(
                "open_session",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.open_session(cfg),
            )
            .await
            .unwrap();
            await_within("start", DEFAULT_DEADLOCK_TIMEOUT, session.start())
                .await
                .unwrap();

            // 1. Stream yields Err; handle stays alive past checkpoint and next submit.
            let mut t_err = await_within(
                "submit err",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("fail-turn".into()),
            )
            .await
            .unwrap();
            let first = await_within("t_err.next", DEFAULT_DEADLOCK_TIMEOUT, t_err.next()).await;
            assert!(matches!(first, Some(Err(_))), "{first:?}");
            await_within(
                "checkpoint after err",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.checkpoint(),
            )
            .await
            .unwrap();

            // 2. Drop handle early without draining to Finished.
            let t_drop = await_within(
                "submit drop",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("drop-turn".into()),
            )
            .await
            .unwrap();
            drop(t_drop);

            let mut t_ok = await_within("submit recover", DEFAULT_DEADLOCK_TIMEOUT, async {
                loop {
                    match session.submit_text("ok-turn".into()).await {
                        Ok(turn) => break turn,
                        Err(EmbedError::Session(msg)) if msg.contains("busy") => {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        Err(other) => {
                            panic!("unexpected submit error after dropping turn: {other:?}")
                        }
                    }
                }
            })
            .await;
            while let Some(ev) =
                await_within("t_ok.next", DEFAULT_DEADLOCK_TIMEOUT, t_ok.next()).await
            {
                if matches!(ev.unwrap(), EmbedEvent::Finished { .. }) {
                    break;
                }
            }
            drop(t_err);
            await_within("session.close", DEFAULT_DEADLOCK_TIMEOUT, session.close())
                .await
                .unwrap();
            drop(t_ok);
        },
    );
}

#[test]
fn busy_slash_read_preserves_active_turn_cancellation_owner() {
    struct BlockingModel {
        entered: Arc<tokio::sync::Notify>,
    }

    impl EmbedModelClient for BlockingModel {
        fn stream(
            &self,
            _request: EmbedModelRequest,
            cancel: CancellationToken,
        ) -> BoxFuture<Result<BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>> {
            let entered = Arc::clone(&self.entered);
            Box::pin(async move {
                entered.notify_one();
                cancel.cancelled().await;
                Err(EmbedError::Cancelled)
            })
        }
    }

    run_deadlock_test_async(
        "busy_slash_read_preserves_active_turn_cancellation_owner",
        || async {
            let dir = tempfile::tempdir().unwrap();
            let engine = engine_with_current_runtime();
            let entered = Arc::new(tokio::sync::Notify::new());
            let model = Arc::new(BlockingModel {
                entered: Arc::clone(&entered),
            });
            let cfg =
                engine.session_config(dir.path().to_path_buf(), EmbedModelSource::Custom(model));
            let session = await_within(
                "open_session",
                DEFAULT_DEADLOCK_TIMEOUT,
                engine.open_session(cfg),
            )
            .await
            .unwrap();
            await_within("start", DEFAULT_DEADLOCK_TIMEOUT, session.start())
                .await
                .unwrap();

            let mut active = await_within(
                "submit active",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.submit_text("hold-busy".into()),
            )
            .await
            .unwrap();
            await_within(
                "provider entered",
                DEFAULT_DEADLOCK_TIMEOUT,
                entered.notified(),
            )
            .await;

            // Busy slash query must fail cleanly without clobbering active_turn's cancellation token.
            let slash_err = await_within(
                "busy slash",
                DEFAULT_DEADLOCK_TIMEOUT,
                session.execute_slash_batch(
                    vec![microcrab_embed::SlashInvocation {
                        command: "missing".into(),
                        raw_args: String::new(),
                    }],
                    None,
                    CancellationToken::new(),
                ),
            )
            .await
            .err()
            .expect("slash query without WASM agent should fail");
            assert!(!slash_err.to_string().is_empty());

            assert!(
                session.cancel_turn(),
                "active turn cancellation owner must remain intact after busy slash query"
            );
            let cancelled =
                await_within("active.next", DEFAULT_DEADLOCK_TIMEOUT, active.next()).await;
            assert!(
                matches!(cancelled, Some(Err(EmbedError::Cancelled))),
                "expected cancelled active turn, got {cancelled:?}"
            );
            drop(active);
            await_within("session.close", DEFAULT_DEADLOCK_TIMEOUT, session.close())
                .await
                .unwrap();
        },
    );
}

#[test]
#[should_panic(expected = "deadlock timeout (async)")]
fn deadlock_watchdog_panics_on_async_hang() {
    run_deadlock_test_async_with_grace(
        "synthetic_async_hang",
        Duration::from_millis(50),
        Duration::from_secs(1),
        || async {
            std::future::pending::<()>().await;
        },
    );
}

#[test]
#[should_panic(expected = "deadlock timeout (watchdog)")]
fn deadlock_watchdog_panics_on_sync_thread_block() {
    run_deadlock_test_async_with_grace(
        "synthetic_sync_block",
        Duration::from_millis(20),
        Duration::from_millis(40),
        || async {
            std::thread::sleep(Duration::from_millis(250));
        },
    );
}
