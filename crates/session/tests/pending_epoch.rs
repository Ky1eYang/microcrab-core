//! Pending epochs belong to selected Context history and materialize at model admission.
use microcrab_generate_transport::StateFrame;
use microcrab_protocol::Moment;
use microcrab_protocol::{ImageSource, InputPart, Response};
use microcrab_session::context::{Content, ContentItem, Context};
use microcrab_session::runtime::{Runtime, tool::DenyAll};
use microcrab_session::{Auditor, Client, Error, Limits, Session, SessionInput};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Capture(Mutex<Vec<Content>>);
#[async_trait::async_trait]
impl Client for Capture {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.0.lock().unwrap().push(content.clone());
        Ok(Response {
            provider_metadata: None,
            content: "done".into(),
            tool_calls: vec![],
            usage: Default::default(),
        })
    }
}
fn runtime() -> Runtime {
    Runtime::new(vec![], Arc::new(DenyAll)).unwrap()
}

#[tokio::test]
async fn compact_checkpoint_reopen_and_recover_preserve_pending_until_one_valid_request() {
    let client = Arc::new(Capture::default());
    let original = Session::builder_arc(client.clone(), runtime())
        .limits(Limits {
            max_context_bytes: 1024 * 1024,
            ..Limits::default()
        })
        .build()
        .unwrap();
    original.start().await.unwrap();
    let (sender, mut audit) = tokio::sync::mpsc::unbounded_channel();
    original
        .compact("first summary", json!({"phase":1}))
        .await
        .unwrap();
    original
        .compact("second summary", json!({"phase":2}))
        .await
        .unwrap();
    let mut pending = original.checkpoint().await.unwrap();
    assert_eq!(pending.state.epoch_id, 0);
    assert_eq!(pending.context.epoch, 0);
    assert!(pending.context.pending_epoch);
    assert!(client.0.lock().unwrap().is_empty());
    original.close().await.unwrap();

    pending.context.max_bytes = 2 * 1024 * 1024;
    let encoded = serde_json::to_vec(&pending).unwrap();
    let pending =
        serde_json::from_slice::<microcrab_session::runtime::journal::Recover>(&encoded).unwrap();
    pending.validate().unwrap();
    assert_eq!(serde_json::to_vec(&pending).unwrap(), encoded);
    let reopened = Session::restore(
        Session::builder_arc(client.clone(), runtime())
            .audit_sender(sender)
            .limits(Limits {
                max_context_bytes: 512 * 1024,
                ..Limits::default()
            }),
        pending.clone(),
    )
    .await
    .unwrap();
    reopened.start().await.unwrap();
    assert_eq!(
        reopened.context_snapshot().unwrap().max_bytes,
        2 * 1024 * 1024
    );
    assert_eq!(reopened.state().limits.max_context_bytes, 1024 * 1024);
    let restored = audit.try_recv().unwrap();
    assert_eq!(restored.event, Moment::SessionRestored);
    assert_eq!(restored.epoch, 0);
    assert!(audit.try_recv().is_err());
    reopened.recover(pending).await.unwrap();
    assert_eq!(audit.try_recv().unwrap().event, Moment::SessionRestored);
    assert!(audit.try_recv().is_err());

    for input in [SessionInput::text(" "), SessionInput::text("bad\0input")] {
        assert!(reopened.submit(input).await.is_err());
        let saved = reopened.checkpoint().await.unwrap();
        assert_eq!(saved.state.epoch_id, 0);
        assert_eq!(saved.context.epoch, 0);
        assert!(saved.context.pending_epoch);
    }
    let mut invalid = SessionInput::text("reserved variable");
    invalid.variables.set.insert("session".into(), json!({}));
    assert!(matches!(
        reopened.submit(invalid).await,
        Err(Error::Config(_))
    ));
    assert!(reopened.checkpoint().await.unwrap().context.pending_epoch);
    assert!(client.0.lock().unwrap().is_empty());
    assert!(audit.try_recv().is_err());
    reopened.submit("valid next request").await.unwrap();
    assert_eq!(reopened.state().epoch_id, 1);
    let saved = reopened.checkpoint().await.unwrap();
    assert!(!saved.context.pending_epoch);
    assert_eq!(saved.context.epoch, 1);
    reopened.submit("same baseline").await.unwrap();
    assert_eq!(reopened.state().epoch_id, 1);
    let events = std::iter::from_fn(|| audit.try_recv().ok()).collect::<Vec<_>>();
    assert_eq!(
        events
            .iter()
            .filter(|record| record.event == Moment::InputAdmitted)
            .count(),
        2
    );
    let completed = events
        .iter()
        .filter(|record| record.event == Moment::RoundCompleted)
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 2);
    assert!(completed.iter().all(|record| record.epoch == 1));
    let requests = client.0.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|content| content.epoch == 1));
    let mut model_epoch = None;
    for item in &requests[0].items {
        if let ContentItem::State(frame) = item {
            match frame {
                StateFrame::StateSnapshot { state } => {
                    model_epoch = state
                        .get("session")
                        .and_then(|session| session.get("epoch"))
                        .cloned()
                }
                StateFrame::StatePatch { set, .. } => {
                    if let Some(session) = set.get("session") {
                        model_epoch = session.get("epoch").cloned();
                    }
                }
            }
        }
    }
    assert_eq!(model_epoch, Some(json!(1)));
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn invalid_variable_change_leaves_pending_epoch_and_large_valid_change_materializes_it() {
    let client = Arc::new(Capture::default());
    let legacy_limit = 1024 * 1024;
    let session = Session::builder_arc(client.clone(), runtime())
        .limits(Limits {
            max_context_bytes: legacy_limit,
            ..Default::default()
        })
        .build()
        .unwrap();
    session.start().await.unwrap();
    session.compact("summary", json!({})).await.unwrap();
    let before = serde_json::to_value(session.checkpoint().await.unwrap()).unwrap();
    let mut invalid = SessionInput::text("overlapping variable change");
    invalid.variables.set.insert("large".into(), json!(true));
    invalid.variables.remove.push("large".into());
    assert!(matches!(
        session.submit(invalid).await,
        Err(Error::Config(_))
    ));
    assert_eq!(
        serde_json::to_value(session.checkpoint().await.unwrap()).unwrap(),
        before
    );
    assert!(client.0.lock().unwrap().is_empty());

    let large = json!("x".repeat(2 * legacy_limit + 1));
    let mut input = SessionInput::text("large custom variable");
    input.variables.set.insert("large".into(), large.clone());
    session.submit(input).await.unwrap();
    assert_eq!(session.state().epoch_id, 1);
    assert!(session.context_measurement().unwrap().bytes > legacy_limit);
    assert_eq!(session.state_handle().extract("large"), Some(large.clone()));
    let mut model_state = json!({});
    {
        let requests = client.0.lock().unwrap();
        assert_eq!(requests.len(), 1);
        for item in &requests[0].items {
            if let ContentItem::State(frame) = item {
                microcrab_generate_transport::apply_state_patch(&mut model_state, frame).unwrap();
            }
        }
    }
    assert_eq!(model_state["large"], large);
    session.close().await.unwrap();
}

#[test]
fn identical_compaction_baseline_does_not_create_a_pending_epoch() {
    let mut context = Context::new("system".into(), vec![], 16_384).unwrap();
    context
        .compact("summary".into(), &json!({"phase":1}))
        .unwrap();
    let mut admitted_baseline = context.snapshot().unwrap();
    admitted_baseline.pending_epoch = false;
    let mut context = Context::from_snapshot(admitted_baseline).unwrap();
    context
        .compact("summary".into(), &json!({"phase":1}))
        .unwrap();
    assert!(!context.pending_epoch());
    assert_eq!(context.epoch(), 0);
    context
        .compact("summary".into(), &json!({"phase":2}))
        .unwrap();
    assert!(context.pending_epoch());
    let encoded = serde_json::to_value(context.snapshot().unwrap()).unwrap();
    let mut fixture = encoded.clone();
    fixture.as_object_mut().unwrap().remove("pending_epoch");
    let restored: microcrab_session::context::ContextSnapshot =
        serde_json::from_value(fixture).unwrap();
    assert!(!restored.pending_epoch);
    assert!(
        Context::from_snapshot(serde_json::from_value(encoded).unwrap())
            .unwrap()
            .pending_epoch()
    );
}

#[tokio::test]
async fn pending_epoch_overflow_rejects_before_host_input_reads_or_journal_publication() {
    let directory = tempfile::tempdir().unwrap();
    let host = Arc::new(
        microcrab_host_native::NativeHost::new(directory.path(), Default::default()).unwrap(),
    );
    let original = Session::builder(Capture::default(), runtime())
        .host(host.clone())
        .build()
        .unwrap();
    original.start().await.unwrap();
    original.compact("summary", json!({})).await.unwrap();
    let mut recover = original.checkpoint().await.unwrap();
    recover.state.epoch_id = u64::MAX;
    recover.context.epoch = u64::MAX;
    original.close().await.unwrap();
    let journal = Arc::new(microcrab_session::runtime::journal::MemoryJournal::default());
    let session = Session::restore(
        Session::builder(Capture::default(), runtime())
            .host(host)
            .journal_arc(journal.clone()),
        recover,
    )
    .await
    .unwrap();
    assert_eq!(session.state().epoch_id, u64::MAX);
    let mut input = SessionInput::text("read missing image");
    input.parts.push(InputPart::Image {
        source: ImageSource::Path {
            path: directory
                .path()
                .join("missing.png")
                .to_string_lossy()
                .into_owned(),
        },
    });
    assert!(
        matches!(session.submit(input).await, Err(Error::Limit(message)) if message.contains("epoch"))
    );
    assert!(journal.latest().is_none());
    assert!(session.checkpoint().await.unwrap().context.pending_epoch);
    assert_eq!(session.state().epoch_id, u64::MAX);
    session.close().await.unwrap();
}

#[tokio::test]
async fn switching_model_after_failed_turn_supersedes_prepared_retry() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FailThenSucceed {
        fail: AtomicBool,
        calls: Mutex<Vec<u64>>,
    }

    #[async_trait::async_trait]
    impl Client for FailThenSucceed {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            self.calls.lock().unwrap().push(content.epoch);
            if self.fail.load(Ordering::Acquire) {
                return Err(microcrab_generate_transport::Error::protocol(
                    "simulated provider protocol failure",
                ));
            }
            Ok(Response {
                provider_metadata: None,
                content: "switched-model-ok".into(),
                tool_calls: vec![],
                usage: Default::default(),
            })
        }
    }

    struct SwitchRoute {
        client: Arc<dyn Client>,
        pending_switch: AtomicBool,
        applied: Mutex<Vec<u64>>,
    }

    #[async_trait::async_trait]
    impl microcrab_session::TurnRouting for SwitchRoute {
        async fn prepare(&self) -> Result<Option<microcrab_session::ConfigurationEffect>, Error> {
            if self.pending_switch.load(Ordering::Acquire) {
                Ok(Some(
                    microcrab_session::ConfigurationEffect::MODEL_SELECTION,
                ))
            } else {
                Ok(None)
            }
        }
        fn apply(&self, epoch: u64) -> Result<(), Error> {
            self.pending_switch.store(false, Ordering::Release);
            self.applied.lock().unwrap().push(epoch);
            Ok(())
        }
        fn client(&self, _: u64) -> Arc<dyn Client> {
            self.client.clone()
        }
        async fn before_checkpoint(
            &self,
            _: &microcrab_session::runtime::journal::Recover,
        ) -> Result<(), Error> {
            Ok(())
        }
        async fn checkpoint_committed(
            &self,
            _: &microcrab_session::runtime::journal::Recover,
        ) -> Result<(), Error> {
            Ok(())
        }
        async fn restore(
            &self,
            _: &microcrab_session::runtime::journal::Recover,
        ) -> Result<(), Error> {
            Ok(())
        }
    }

    let client = Arc::new(FailThenSucceed {
        fail: AtomicBool::new(true),
        calls: Mutex::new(Vec::new()),
    });
    let route = Arc::new(SwitchRoute {
        client: client.clone(),
        pending_switch: AtomicBool::new(false),
        applied: Mutex::new(Vec::new()),
    });
    let session = Session::builder_arc(client.clone(), runtime())
        .turn_routing(route.clone())
        .build()
        .unwrap();
    session.start().await.unwrap();

    // Turn 1 fails with a protocol error, leaving a prepared retry continuation.
    let err = session.submit("first prompt").await;
    assert!(err.is_err(), "expected first turn to fail");
    assert!(session.has_continuation());
    assert!(session.retry_ready());

    // User switches models (simulated by pending_switch=true) and submits a new turn.
    client.fail.store(false, Ordering::Release);
    route.pending_switch.store(true, Ordering::Release);
    let outcome = session.submit("second prompt on new model").await.unwrap();
    assert_eq!(outcome.content, "switched-model-ok");
    assert!(!session.has_continuation());
    assert_eq!(*route.applied.lock().unwrap(), vec![1]);
    assert_eq!(session.state().epoch_id, 1);
    session.close().await.unwrap();
}
