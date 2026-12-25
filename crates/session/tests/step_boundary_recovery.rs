//! Step-boundary resampling and exhaustion tests for v0.5.9 recovery.
use microcrab_generate_transport::{DegenerateLoopFacts, ProviderError};
use microcrab_protocol::{Response, Usage};
use microcrab_session::context::Content;
use microcrab_session::runtime::{Runtime, journal::MemoryJournal, tool::DenyAll};
use microcrab_session::{Auditor, Client, Error, Session};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

struct ResampleClient {
    fail_times: usize,
    calls: AtomicUsize,
    seen: Arc<Mutex<Vec<(u64, serde_json::Value)>>>,
}

#[async_trait::async_trait]
impl Client for ResampleClient {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let index = self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen
            .lock()
            .unwrap()
            .push((content.epoch, serde_json::to_value(content).unwrap()));
        if index < self.fail_times {
            return Err(microcrab_generate_transport::Error::Provider(
                ProviderError::degenerate_loop(DegenerateLoopFacts {
                    channel: "reasoning",
                    pattern_bytes: 48,
                    repeats: 4,
                    aborted_bytes: 512,
                }),
            ));
        }
        Ok(Response {
            provider_metadata: None,
            content: "resampled clean output".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        })
    }
}

#[tokio::test]
async fn degenerate_loop_resamples_at_step_boundary_preserving_epoch() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let client = Arc::new(ResampleClient {
        fail_times: 2,
        calls: AtomicUsize::new(0),
        seen: seen.clone(),
    });
    let session = Session::builder_arc(
        client.clone(),
        Runtime::new(vec![], Arc::new(DenyAll)).unwrap(),
    )
    .build()
    .unwrap();
    let outcome = session.submit("solve problem").await.unwrap();
    assert_eq!(outcome.content, "resampled clean output");
    assert_eq!(client.calls.load(Ordering::SeqCst), 3);
    {
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0], recorded[1]);
        assert_eq!(recorded[1], recorded[2]);
    }
    assert!(!session.retry_ready());
    session.close().await.unwrap();
}

#[tokio::test]
async fn degenerate_loop_budget_exhaustion_preserves_continuation_for_manual_retry() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let client = Arc::new(ResampleClient {
        fail_times: 3,
        calls: AtomicUsize::new(0),
        seen: seen.clone(),
    });
    let journal = Arc::new(MemoryJournal::new());
    let session = Session::builder_arc(
        client.clone(),
        Runtime::new(vec![], Arc::new(DenyAll)).unwrap(),
    )
    .journal_arc(journal.clone())
    .build()
    .unwrap();
    let err = session.submit("solve problem").await.unwrap_err();
    assert!(matches!(err, Error::Provider(ref cause) if cause.degenerate_loop_details().is_some()));
    // Initial attempt + 2 automatic resamples = 3 provider calls total.
    assert_eq!(client.calls.load(Ordering::SeqCst), 3);
    assert!(session.retry_ready());
    let settled = journal.latest().unwrap();
    assert!(settled.continuation.as_ref().unwrap().request_prepared);

    // Subsequent manual retry invokes a 4th call and succeeds.
    assert_eq!(
        session.resume().await.unwrap().content,
        "resampled clean output"
    );
    assert!(!session.retry_ready());
    session.close().await.unwrap();
}
