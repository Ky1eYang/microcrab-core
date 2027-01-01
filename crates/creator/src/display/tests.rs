use super::*;
use microcrab_storage::display::DisplayScope;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};

struct BrokenStore;
#[async_trait::async_trait]
impl WriterSink for BrokenStore {
    async fn append(&mut self, _: u64, _: &ArchiveRecord) -> Result<(), Error> {
        Err(Error::Audit("disk full".into()))
    }
    async fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
#[tokio::test]
async fn failed_archive_never_publishes_complete_and_reports_once() {
    let errors = Arc::new(AtomicUsize::new(0));
    let count = errors.clone();
    let mut writer = Writer {
        store: Box::new(BrokenStore),
        sequence: 0,
        graph: DisplayGraph::empty(DisplayScope::new("owner", "root", "session")),
        offsets: HashMap::new(),
        state: Arc::new(Mutex::new(State::default())),
        committed: Arc::new(|_| panic!("failed append published")),
        failed: Arc::new(move |error| {
            assert!(error.contains("disk full"));
            count.fetch_add(1, Ordering::SeqCst);
        }),
    };
    assert!(
        writer
            .append("attempt".into(), json!({"phase":"validated"}))
            .await
            .is_err()
    );
    assert!(
        writer
            .append("attempt".into(), json!({"phase":"validated"}))
            .await
            .is_err()
    );
    assert_eq!(writer.sequence, 0);
    assert_eq!(errors.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn writer_drops_store_before_acknowledging_close_even_on_flush_error() {
    struct CloseStore {
        reply: Arc<Mutex<oneshot::Receiver<Result<(), DisplayWriteError>>>>,
        flushes: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl WriterSink for CloseStore {
        async fn append(&mut self, _: u64, _: &ArchiveRecord) -> Result<(), Error> {
            panic!("close must not append")
        }
        async fn flush(&mut self) -> Result<(), Error> {
            self.flushes.fetch_add(1, Ordering::SeqCst);
            Err(Error::audit("injected flush error"))
        }
    }
    impl Drop for CloseStore {
        fn drop(&mut self) {
            assert!(matches!(
                self.reply.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }
    }
    let (close, reply) = oneshot::channel();
    let reply = Arc::new(Mutex::new(reply));
    let flushes = Arc::new(AtomicUsize::new(0));
    let writer = Writer {
        store: Box::new(CloseStore {
            reply: reply.clone(),
            flushes: flushes.clone(),
        }),
        sequence: 0,
        graph: DisplayGraph::empty(DisplayScope::new("owner", "root", "session")),
        offsets: HashMap::new(),
        state: Arc::new(Mutex::new(State::default())),
        committed: Arc::new(|_| panic!("close must not publish")),
        failed: Arc::new(|_| {}),
    };
    let (commands, receiver) = mpsc::channel(1);
    assert!(commands.try_send(Command::Close(close)).is_ok());
    writer.run(receiver).await;
    assert_eq!(flushes.load(Ordering::SeqCst), 1);
    assert!(matches!(
        reply.lock().unwrap().try_recv().unwrap(),
        Err(DisplayWriteError::Other(msg)) if msg.contains("injected flush error")
    ));
}

#[tokio::test]
async fn recorder_reopen_restores_open_offsets_and_continues_streaming() {
    let archive = DisplayArchive::ephemeral("reopen-offsets");
    let recorder = DisplayRecorder::open(
        archive.clone(),
        Arc::new(|_| json!({})),
        Arc::new(|_| {}),
        Arc::new(|err| panic!("unexpected display error: {err}")),
    )
    .await
    .unwrap();
    recorder
        .append(
            "a1".into(),
            json!({"phase":"reasoning_delta","text":"hello "}),
        )
        .await
        .unwrap();
    recorder.close().await.unwrap();

    let reopened = DisplayRecorder::open(
        archive.clone(),
        Arc::new(|_| json!({})),
        Arc::new(|_| {}),
        Arc::new(|err| panic!("unexpected display error: {err}")),
    )
    .await
    .unwrap();
    reopened
        .append(
            "a1".into(),
            json!({"phase":"reasoning_delta","text":"world"}),
        )
        .await
        .unwrap();
    reopened
        .append("a1".into(), json!({"phase":"validated"}))
        .await
        .unwrap();
    reopened.close().await.unwrap();

    let page = archive.query(0, None, 16).await.unwrap().unwrap();
    assert_eq!(page.records.len(), 3);
    assert_eq!(page.records[1].event["stream_offset"], 6);
    assert_eq!(page.records[2].event["reasoning_bytes"], 11);
    let graph = archive.graph_at(None).await.unwrap().unwrap();
    assert!(graph.open_offsets().unwrap().is_empty());
}

#[tokio::test]
async fn closed_store_preserves_error_closed_without_invoking_failed_callback() {
    struct ClosedDisplayStore;
    #[async_trait::async_trait]
    impl WriterSink for ClosedDisplayStore {
        async fn append(&mut self, _: u64, _: &ArchiveRecord) -> Result<(), Error> {
            Err(Error::Closed)
        }
        async fn flush(&mut self) -> Result<(), Error> {
            Err(Error::Closed)
        }
    }
    let failed_calls = Arc::new(AtomicUsize::new(0));
    let count = failed_calls.clone();
    let (sender, receiver) = mpsc::channel(8);
    let state = Arc::new(Mutex::new(State::default()));
    let writer = Writer {
        store: Box::new(ClosedDisplayStore),
        sequence: 0,
        graph: DisplayGraph::empty(DisplayScope::new("owner", "root", "session")),
        offsets: HashMap::new(),
        state: state.clone(),
        committed: Arc::new(|_| panic!("closed append must not publish")),
        failed: Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    };
    tokio::spawn(writer.run(receiver));
    let recorder = DisplayRecorder {
        sender,
        state,
        metadata: Arc::new(|_| json!({})),
    };
    assert!(matches!(recorder.flush().await, Err(Error::Closed)));
    assert!(matches!(recorder.close().await, Err(Error::Closed)));
    // Calling flush() after close() continues returning the typed Error::Closed result.
    assert!(matches!(recorder.flush().await, Err(Error::Closed)));
    assert_eq!(failed_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn prior_real_failure_is_not_downgraded_by_subsequent_closed_error() {
    struct FailThenCloseStore(AtomicUsize);
    #[async_trait::async_trait]
    impl WriterSink for FailThenCloseStore {
        async fn append(&mut self, _: u64, _: &ArchiveRecord) -> Result<(), Error> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(Error::Audit("disk full".into()))
            } else {
                Err(Error::Closed)
            }
        }
        async fn flush(&mut self) -> Result<(), Error> {
            Err(Error::Closed)
        }
    }
    let failed_calls = Arc::new(AtomicUsize::new(0));
    let count = failed_calls.clone();
    let (sender, receiver) = mpsc::channel(8);
    let state = Arc::new(Mutex::new(State::default()));
    let writer = Writer {
        store: Box::new(FailThenCloseStore(AtomicUsize::new(0))),
        sequence: 0,
        graph: DisplayGraph::empty(DisplayScope::new("owner", "root", "session")),
        offsets: HashMap::new(),
        state: state.clone(),
        committed: Arc::new(|_| panic!("failed append must not publish")),
        failed: Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
        }),
    };
    tokio::spawn(writer.run(receiver));
    let recorder = DisplayRecorder {
        sender,
        state,
        metadata: Arc::new(|_| json!({})),
    };
    assert!(
        recorder
            .append("a1".into(), json!({"phase":"validated"}))
            .await
            .is_err()
    );
    let close_err = recorder.close().await.unwrap_err();
    assert!(!matches!(close_err, Error::Closed));
    assert!(matches!(close_err, Error::Audit(_)));
    assert_eq!(
        close_err.diagnostic_reason(),
        "display archive close failed"
    );
    if let Error::Audit(reason) = &close_err {
        assert!(reason.as_str().contains("disk full"));
    }
    assert_eq!(failed_calls.load(Ordering::SeqCst), 1);
}
