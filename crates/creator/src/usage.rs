//! Consumption is append-only creator data: history travel never rewinds billing.
use microcrab_auditor::{
    AuditBody, Auditor, AuditorError, BoxFuture, HookContext, Injection, Moment,
};
use microcrab_session::{Error, protocol::Usage};
use std::{
    path::Path,
    sync::{Arc, Mutex, mpsc},
};
use tokio::sync::{oneshot, watch};
enum Persistence {
    #[cfg(feature = "storage-file")]
    File(microcrab_storage::usage::FileUsageStore),
    #[cfg(feature = "storage-sqlite")]
    Sqlite(microcrab_storage::usage::SqliteUsageStore),
}
impl Persistence {
    fn save_checkpoint(&self, consumption: &Consumption, cursor: u64) {
        let Ok(payload) = serde_json::to_vec(consumption) else {
            return;
        };
        match self {
            #[cfg(feature = "storage-file")]
            Self::File(store) => {
                let _ = store.write_summary(&microcrab_storage::usage::UsageCheckpoint {
                    offset: cursor,
                    payload,
                });
            }
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(store) => {
                if let Ok(last_id) = i64::try_from(cursor) {
                    let _ = store.save_checkpoint(last_id, &payload);
                }
            }
            #[cfg(not(any(feature = "storage-file", feature = "storage-sqlite")))]
            _ => {
                let _ = (payload, cursor);
            }
        }
    }
}
enum Command {
    Add(Usage),
    Flush(oneshot::Sender<Result<(), String>>),
}
/// Cache measurements cover only attempts with a known, valid input/cache pair.
/// These are reported samples, not an estimate of unreported consumption.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ReportedCacheUsage {
    pub scope: &'static str,
    pub attempted_samples: u64,
    pub paired_samples: u64,
    pub input_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_hit_rate: Option<f64>,
}

/// One coherent view of strict consumption and its separately measured cache subset.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageSnapshot {
    pub total: Usage,
    pub cache: ReportedCacheUsage,
}

#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
struct CacheAccumulator {
    attempted_samples: u64,
    paired_samples: u64,
    input_tokens: u64,
    cache_read_tokens: u64,
    overflowed: bool,
}
impl CacheAccumulator {
    fn add(&mut self, usage: &Usage) {
        if usage.samples == 0 {
            return;
        }
        fn checked_sum(total: &mut u64, value: u64, overflowed: &mut bool) {
            match total.checked_add(value) {
                Some(sum) => *total = sum,
                None => {
                    *total = u64::MAX;
                    *overflowed = true;
                }
            }
        }
        checked_sum(
            &mut self.attempted_samples,
            usage.samples,
            &mut self.overflowed,
        );
        let Some((input, cached)) = usage.input_tokens.zip(usage.cache_read_tokens) else {
            return;
        };
        if cached > input {
            return;
        }
        checked_sum(
            &mut self.paired_samples,
            usage.samples,
            &mut self.overflowed,
        );
        checked_sum(&mut self.input_tokens, input, &mut self.overflowed);
        checked_sum(&mut self.cache_read_tokens, cached, &mut self.overflowed);
    }

    fn snapshot(&self) -> ReportedCacheUsage {
        let known = self.paired_samples > 0 && !self.overflowed;
        ReportedCacheUsage {
            scope: "reported_samples",
            attempted_samples: self.attempted_samples,
            paired_samples: self.paired_samples,
            input_tokens: known.then_some(self.input_tokens),
            cache_read_tokens: known.then_some(self.cache_read_tokens),
            cache_hit_rate: (known && self.input_tokens > 0)
                .then(|| self.cache_read_tokens as f64 / self.input_tokens as f64),
        }
    }
}

#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
struct Consumption {
    total: Usage,
    cache: CacheAccumulator,
}
impl Consumption {
    fn add(&mut self, usage: &Usage) {
        self.total.accumulate(usage);
        self.cache.add(usage);
    }

    fn snapshot(&self) -> UsageSnapshot {
        UsageSnapshot {
            total: self.total.clone(),
            cache: self.cache.snapshot(),
        }
    }
}

#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
fn decode_consumption(bytes: &[u8]) -> Option<Consumption> {
    serde_json::from_slice(bytes).ok()
}

#[cfg(any(feature = "storage-file", feature = "storage-sqlite"))]
fn accumulate_row(consumption: &mut Consumption, bytes: &[u8]) -> Result<(), Error> {
    consumption.add(&serde_json::from_slice::<Usage>(bytes)?);
    Ok(())
}

struct LedgerState {
    sender: Option<mpsc::Sender<Command>>,
    consumption: Consumption,
}

struct Inner {
    state: Mutex<LedgerState>,
    worker: Option<std::thread::JoinHandle<()>>,
    closed: watch::Receiver<Option<Result<(), String>>>,
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .sender
            .take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
#[derive(Clone)]
pub struct UsageLedger(Arc<Inner>);
impl UsageLedger {
    pub fn open(directory: Option<&Path>) -> Result<Self, Error> {
        Self::open_named(directory, "usage.jsonl")
    }
    /// Read persisted totals without creating a ledger or reopening a writer.
    pub fn read_total_named(directory: &Path, filename: &str) -> Result<Usage, Error> {
        Ok(Self::read_snapshot_named(directory, filename)?.total)
    }
    /// Replay existing consumption rows without creating or changing their file.
    pub fn read_snapshot_named(directory: &Path, filename: &str) -> Result<UsageSnapshot, Error> {
        Ok(Self::read_consumption_named(directory, filename)?.snapshot())
    }
    fn read_consumption_named(directory: &Path, filename: &str) -> Result<Consumption, Error> {
        #[cfg(feature = "storage-file")]
        {
            microcrab_storage::usage::FileUsageStore::inspect(
                directory,
                filename,
                decode_consumption,
                accumulate_row,
            )
        }
        #[cfg(not(feature = "storage-file"))]
        {
            let _ = (directory, filename);
            Err(Error::config("file usage storage is unavailable"))
        }
    }
    pub fn open_named(directory: Option<&Path>, filename: &str) -> Result<Self, Error> {
        Self::open_named_with_frame_bytes(
            directory,
            filename,
            microcrab_protocol::application::MAX_FRAME_BYTES,
        )
    }
    pub fn open_named_with_frame_bytes(
        directory: Option<&Path>,
        filename: &str,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        let Some(directory) = directory else {
            return Self::start(Consumption::default(), None);
        };
        #[cfg(feature = "storage-file")]
        {
            let mut store = microcrab_storage::usage::FileUsageStore::open_with_frame_bytes(
                directory,
                filename,
                max_frame_bytes,
            )?;
            let consumption = store.recover(decode_consumption, accumulate_row)?;
            Self::start(consumption, Some(Persistence::File(store)))
        }
        #[cfg(not(feature = "storage-file"))]
        {
            let _ = (directory, filename, max_frame_bytes);
            Err(Error::config("file usage storage is unavailable"))
        }
    }
    #[cfg(feature = "storage-sqlite")]
    pub fn open_sqlite(
        path: &Path,
        scope: microcrab_storage::audit::AuditScope,
        name: &str,
    ) -> Result<Self, Error> {
        Self::open_sqlite_with_frame_bytes(
            path,
            scope,
            name,
            microcrab_protocol::application::MAX_FRAME_BYTES,
        )
    }
    #[cfg(feature = "storage-sqlite")]
    pub fn open_sqlite_with_frame_bytes(
        path: &Path,
        scope: microcrab_storage::audit::AuditScope,
        name: &str,
        max_frame_bytes: usize,
    ) -> Result<Self, Error> {
        let mut store = microcrab_storage::usage::SqliteUsageStore::open_with_frame_bytes(
            path,
            scope,
            name,
            max_frame_bytes,
        )?;
        let consumption = store.recover(decode_consumption, accumulate_row)?;
        Self::start(consumption, Some(Persistence::Sqlite(store)))
    }
    #[cfg(feature = "storage-sqlite")]
    pub fn read_snapshot_sqlite(
        path: &Path,
        scope: &microcrab_storage::audit::AuditScope,
        name: &str,
    ) -> Result<UsageSnapshot, Error> {
        let consumption = microcrab_storage::usage::SqliteUsageStore::inspect_replay(
            path,
            scope,
            name,
            decode_consumption,
            accumulate_row,
        )?;
        Ok(consumption.snapshot())
    }
    fn start(consumption: Consumption, mut file: Option<Persistence>) -> Result<Self, Error> {
        let mut worker_consumption = consumption.clone();
        let (sender, receiver) = mpsc::channel();
        let (finished, closed) = watch::channel(None);
        let worker = std::thread::Builder::new()
            .name("microcrab-usage".into())
            .spawn(move || {
                let mut failure = None;
                let mut since_checkpoint = 0usize;
                let mut last_cursor = 0u64;
                for command in receiver {
                    match command {
                        Command::Add(usage) => {
                            worker_consumption.add(&usage);
                            if failure.is_none()
                                && let Some(file) = &mut file
                            {
                                since_checkpoint += 1;
                                let checkpoint_now = since_checkpoint >= 16;
                                let mut bytes = match serde_json::to_vec(&usage) {
                                    Ok(b) => b,
                                    Err(e) => {
                                        failure = Some(e.to_string());
                                        continue;
                                    }
                                };
                                bytes.push(b'\n');
                                let written: Result<u64, Error> = match file {
                                    #[cfg(feature = "storage-file")]
                                    Persistence::File(s) => s.append(&bytes),
                                    #[cfg(feature = "storage-sqlite")]
                                    Persistence::Sqlite(s) => s.append(&bytes).map(|id| id as u64),
                                    #[cfg(not(any(
                                        feature = "storage-file",
                                        feature = "storage-sqlite"
                                    )))]
                                    _ => Err(Error::config("usage storage is unavailable")),
                                };
                                match written {
                                    Ok(cursor) => {
                                        last_cursor = cursor;
                                        if checkpoint_now {
                                            file.save_checkpoint(&worker_consumption, last_cursor);
                                            since_checkpoint = 0;
                                        }
                                    }
                                    Err(error) => failure = Some(error.to_string()),
                                }
                            }
                        }
                        Command::Flush(reply) => {
                            if failure.is_none()
                                && since_checkpoint > 0
                                && let Some(file) = &file
                            {
                                file.save_checkpoint(&worker_consumption, last_cursor);
                                since_checkpoint = 0;
                            }
                            let _ = reply
                                .send(failure.as_ref().map_or(Ok(()), |error| Err(error.clone())));
                        }
                    }
                }
                if failure.is_none()
                    && since_checkpoint > 0
                    && let Some(file) = &file
                {
                    file.save_checkpoint(&worker_consumption, last_cursor);
                }
                drop(file);
                finished.send_replace(Some(failure.map_or(Ok(()), Err)));
            })?;
        Ok(Self(Arc::new(Inner {
            state: Mutex::new(LedgerState {
                sender: Some(sender),
                consumption,
            }),
            worker: Some(worker),
            closed,
        })))
    }
    pub fn publish(&self, usage: Usage) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sender) = &state.sender
            && sender.send(Command::Add(usage.clone())).is_ok()
        {
            state.consumption.add(&usage);
        }
    }
    pub fn total(&self) -> Usage {
        self.snapshot().total
    }
    /// Capture both views under one lock so coverage and totals share a boundary.
    pub fn snapshot(&self) -> UsageSnapshot {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .consumption
            .snapshot()
    }
    pub async fn flush(&self) -> Result<(), Error> {
        let response = {
            let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sender) = &state.sender {
                let (reply, response) = oneshot::channel();
                sender
                    .send(Command::Flush(reply))
                    .map_err(|_| Error::audit("usage writer disconnected"))?;
                Some(response)
            } else {
                None
            }
        };
        let Some(response) = response else {
            return self.wait_closed().await;
        };
        response
            .await
            .map_err(|_| Error::audit("usage writer disconnected"))?
            .map_err(|error| Error::audit_with_private("usage ledger flush failed", error))
    }

    /// Stop accepting samples, drain accepted records and release the store.
    /// Retained clones can read the final totals and await the same result.
    pub async fn close(&self) -> Result<(), Error> {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sender
            .take();
        self.wait_closed().await
    }

    async fn wait_closed(&self) -> Result<(), Error> {
        let mut closed = self.0.closed.clone();
        let result = closed
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Error::audit("usage writer disconnected before closing"))?;
        match &*result {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(Error::audit_with_private(
                "usage ledger close failed",
                error.clone(),
            )),
            None => unreachable!("watch predicate requires the close result"),
        }
    }
}

/// Account each completed provider attempt once, independently of history travel.
/// The sink owns hooks/recording; this tee never serializes credentials or DTOs.
#[derive(Clone)]
pub struct UsageAuditor {
    ledger: UsageLedger,
    aggregate: UsageLedger,
    inner: Arc<dyn Auditor>,
    owns_child_ledger: bool,
}

impl UsageAuditor {
    pub fn new(ledger: UsageLedger, aggregate: UsageLedger, inner: Arc<dyn Auditor>) -> Self {
        Self {
            ledger,
            aggregate,
            inner,
            owns_child_ledger: false,
        }
    }

    pub(crate) fn new_child(
        ledger: UsageLedger,
        aggregate: UsageLedger,
        inner: Arc<dyn Auditor>,
    ) -> Self {
        Self {
            owns_child_ledger: true,
            ..Self::new(ledger, aggregate, inner)
        }
    }
}

impl Auditor for UsageAuditor {
    fn is_enabled(&self) -> bool {
        true
    }

    fn publish(&self, event: Moment, body: AuditBody) {
        if event == Moment::RoundCompleted && body.call_id.is_some() && body.outcome.is_some() {
            let usage = body.usage.clone().unwrap_or_else(|| Usage {
                samples: 1,
                ..Default::default()
            });
            self.ledger.publish(usage.clone());
            self.aggregate.publish(usage);
        }
        self.inner.publish(event, body);
    }

    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        self.inner.intervene(moment, context)
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditorError>> {
        Box::pin(async move {
            // Attempt every flush even if a hook/sink fails; closing the owner
            // must not leave an unrelated usage writer unacknowledged.
            let sink = self.inner.flush().await;
            let ledger = self
                .ledger
                .flush()
                .await
                .map_err(|error| AuditorError(error.to_string()));
            let aggregate = self
                .aggregate
                .flush()
                .await
                .map_err(|error| AuditorError(error.to_string()));
            sink.and(ledger).and(aggregate)
        })
    }

    fn settle_terminal(&self) -> BoxFuture<'_, Result<(), AuditorError>> {
        if !self.owns_child_ledger {
            return self.flush();
        }
        Box::pin(async move {
            let (ledger, sink, aggregate) = tokio::join!(
                self.ledger.close(),
                self.inner.flush(),
                self.aggregate.flush(),
            );
            sink.and(ledger.map_err(|error| AuditorError(error.to_string())))
                .and(aggregate.map_err(|error| AuditorError(error.to_string())))
        })
    }

    fn observes_lifecycle(&self) -> bool {
        self.inner.observes_lifecycle()
    }

    fn publish_lifecycle(&self, span: microcrab_auditor::LifecycleSpan) {
        if self.inner.observes_lifecycle() {
            self.inner.publish_lifecycle(span);
        }
    }
}

impl microcrab_session::DelegateUsage for UsageLedger {
    fn total(&self) -> microcrab_protocol::Usage {
        UsageLedger::total(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(input: Option<u64>, cached: Option<u64>) -> Usage {
        Usage {
            input_tokens: input,
            cache_read_tokens: cached,
            samples: 1,
            ..Default::default()
        }
    }

    #[test]
    fn reported_cache_pairs_its_denominator_and_preserves_strict_unknowns() {
        let mut consumption = Consumption::default();
        consumption.add(&usage(Some(100), Some(50)));
        consumption.add(&usage(Some(900), None));
        consumption.add(&usage(None, None));
        consumption.add(&usage(None, Some(80)));
        consumption.add(&usage(Some(10), Some(11)));
        consumption.add(&Usage::default());
        let snapshot = consumption.snapshot();
        assert_eq!(snapshot.total.samples, 5);
        assert_eq!(snapshot.total.input_tokens, None);
        assert_eq!(snapshot.total.cache_read_tokens, None);
        assert_eq!(snapshot.cache.scope, "reported_samples");
        assert_eq!(snapshot.cache.attempted_samples, 5);
        assert_eq!(snapshot.cache.paired_samples, 1);
        assert_eq!(snapshot.cache.input_tokens, Some(100));
        assert_eq!(snapshot.cache.cache_read_tokens, Some(50));
        assert_eq!(snapshot.cache.cache_hit_rate, Some(0.5));
        consumption.add(&usage(Some(100), Some(0)));
        let cache = consumption.snapshot().cache;
        assert_eq!(cache.paired_samples, 2);
        assert_eq!(cache.input_tokens, Some(200));
        assert_eq!(cache.cache_read_tokens, Some(50));
        assert_eq!(cache.cache_hit_rate, Some(0.25));
    }

    #[test]
    fn reported_cache_unknown_zero_and_overflow_are_distinct() {
        let mut consumption = Consumption::default();
        consumption.add(&usage(None, None));
        assert_eq!(consumption.snapshot().cache.input_tokens, None);
        assert_eq!(consumption.snapshot().cache.cache_hit_rate, None);
        consumption.add(&usage(Some(0), Some(0)));
        let cache = consumption.snapshot().cache;
        assert_eq!(cache.paired_samples, 1);
        assert_eq!(cache.input_tokens, Some(0));
        assert_eq!(cache.cache_read_tokens, Some(0));
        assert_eq!(cache.cache_hit_rate, None);
        consumption.add(&usage(Some(u64::MAX), Some(u64::MAX)));
        consumption.add(&usage(Some(1), Some(1)));
        consumption.add(&usage(Some(100), Some(50)));
        let cache = consumption.snapshot().cache;
        assert_eq!(cache.paired_samples, 4);
        assert_eq!(cache.input_tokens, None);
        assert_eq!(cache.cache_read_tokens, None);
        assert_eq!(cache.cache_hit_rate, None);
        let mut consumption = Consumption::default();
        let mut many = usage(Some(1), Some(0));
        many.samples = u64::MAX;
        consumption.add(&many);
        consumption.add(&usage(Some(1), Some(0)));
        let cache = consumption.snapshot().cache;
        assert_eq!(cache.attempted_samples, u64::MAX);
        assert_eq!(cache.paired_samples, u64::MAX);
        assert_eq!(cache.cache_hit_rate, None);
    }

    #[cfg(feature = "storage-file")]
    #[tokio::test]
    async fn close_releases_the_writer_before_ack_with_retained_clones() {
        let directory = tempfile::tempdir().unwrap();
        let ledger = UsageLedger::open(Some(directory.path())).unwrap();
        let retained = ledger.clone();
        for _ in 0..128 {
            ledger.publish(usage(Some(7), Some(2)));
        }
        let expected = ledger.snapshot();
        assert!(UsageLedger::open(Some(directory.path())).is_err());
        {
            use std::future::Future;
            let mut close = std::pin::pin!(ledger.close());
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            // The first caller can disappear immediately after initiating close.
            let _ = close.as_mut().poll(&mut context);
        }
        let (first, second) = tokio::join!(ledger.close(), retained.close());
        first.unwrap();
        second.unwrap();
        retained.flush().await.unwrap();
        retained.publish(usage(Some(999), Some(999)));
        assert_eq!(retained.snapshot(), expected);
        let reopened = UsageLedger::open(Some(directory.path())).unwrap();
        assert_eq!(reopened.snapshot(), expected);
        reopened.publish(usage(Some(1), Some(0)));
        reopened.close().await.unwrap();
        assert_eq!(retained.snapshot(), expected);
    }

    #[tokio::test]
    async fn child_terminal_auditor_closes_only_the_child_ledger() {
        let ledger = UsageLedger::open(None).unwrap();
        let aggregate = UsageLedger::open(None).unwrap();
        let auditor = UsageAuditor::new_child(
            ledger.clone(),
            aggregate.clone(),
            Arc::new(microcrab_auditor::NoopAuditor),
        );
        ledger.publish(usage(Some(1), Some(0)));
        aggregate.publish(usage(Some(1), Some(0)));
        auditor.settle_terminal().await.unwrap();
        ledger.publish(usage(Some(2), Some(0)));
        aggregate.publish(usage(Some(2), Some(0)));
        assert_eq!(ledger.total().samples, 1);
        assert_eq!(aggregate.total().samples, 2);
        aggregate.close().await.unwrap();
    }

    #[cfg(feature = "storage-file")]
    #[test]
    fn invalid_file_checkpoints_rebuild_totals_from_the_verified_prefix() {
        let directory = tempfile::tempdir().unwrap();
        let filename = "usage.jsonl";
        let path = directory.path().join(filename);
        let mut bytes = serde_json::to_vec(&usage(Some(100), Some(50))).unwrap();
        bytes.push(b'\n');
        let first = bytes.len() as u64;
        bytes.extend(serde_json::to_vec(&usage(Some(50), Some(0))).unwrap());
        bytes.push(b'\n');
        std::fs::write(&path, &bytes).unwrap();
        let expected = UsageLedger::read_snapshot_named(directory.path(), filename).unwrap();
        let mut wrong = Consumption::default();
        wrong.add(&usage(Some(999), Some(999)));
        let wrong = serde_json::to_vec(&wrong).unwrap();
        let summary_path = directory.path().join("usage.jsonl.summary.json");
        for (offset, payload) in [
            (first + 1, wrong.clone()),
            (bytes.len() as u64 + 1, wrong),
            (first, b"malformed".to_vec()),
        ] {
            let checkpoint = microcrab_storage::usage::UsageCheckpoint { offset, payload };
            std::fs::write(&summary_path, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
            assert_eq!(
                UsageLedger::read_snapshot_named(directory.path(), filename).unwrap(),
                expected
            );
            let writer =
                UsageLedger::open_named_with_frame_bytes(Some(directory.path()), filename, 1024)
                    .unwrap();
            assert_eq!(writer.snapshot(), expected);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[cfg(feature = "storage-file")]
    #[tokio::test]
    async fn reported_cache_replays_frozen_rows_without_rewriting_them() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("usage.jsonl");
        let rows = [
            usage(Some(100), Some(50)),
            usage(Some(900), None),
            usage(None, None),
        ];
        let mut original = Vec::new();
        for row in &rows {
            original.extend(serde_json::to_vec(row).unwrap());
            original.push(b'\n');
        }
        std::fs::write(&path, &original).unwrap();
        let detached = UsageLedger::read_snapshot_named(directory.path(), "usage.jsonl").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let ledger = UsageLedger::open(Some(directory.path())).unwrap();
        assert_eq!(ledger.snapshot(), detached);
        ledger.publish(usage(Some(100), Some(0)));
        ledger.flush().await.unwrap();
        let live = ledger.snapshot();
        drop(ledger);
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(&original));
        let mut expected = original;
        expected.extend(serde_json::to_vec(&usage(Some(100), Some(0))).unwrap());
        expected.push(b'\n');
        assert_eq!(bytes, expected);
        assert_eq!(
            UsageLedger::read_snapshot_named(directory.path(), "usage.jsonl").unwrap(),
            live,
        );
        assert_eq!(live.total.input_tokens, None);
        assert_eq!(live.cache.attempted_samples, 4);
        assert_eq!(live.cache.paired_samples, 2);
        assert_eq!(live.cache.cache_hit_rate, Some(0.25));
        let reopened = UsageLedger::open(Some(directory.path())).unwrap();
        assert_eq!(reopened.snapshot(), live);
    }

    #[cfg(feature = "storage-file")]
    #[tokio::test]
    async fn usage_flush_reopens_append_only_totals() {
        let directory = tempfile::tempdir().unwrap();
        let ledger = UsageLedger::open(Some(directory.path())).unwrap();
        ledger.publish(Usage {
            input_tokens: Some(7),
            output_tokens: Some(2),
            samples: 1,
            ..Default::default()
        });
        ledger.flush().await.unwrap();
        let checkpoint_total = ledger.total();
        ledger.publish(Usage {
            input_tokens: Some(3),
            output_tokens: Some(1),
            samples: 1,
            ..Default::default()
        });
        ledger.flush().await.unwrap();
        assert_eq!(checkpoint_total.input_tokens, Some(7));
        assert_eq!(ledger.total().input_tokens, Some(10));
        drop(ledger);
        let reopened = UsageLedger::open(Some(directory.path())).unwrap();
        assert_eq!(reopened.total().samples, 2);
        assert_eq!(reopened.total().input_tokens, Some(10));
        assert_eq!(reopened.total().output_tokens, Some(3));
    }
    #[cfg(feature = "storage-sqlite")]
    #[tokio::test]
    async fn sqlite_consumption_reopens_with_identical_unknown_and_reported_cache_semantics() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("storage.sqlite");
        let scope = microcrab_storage::audit::AuditScope::new("owner", "root", "root");
        let ledger = UsageLedger::open_sqlite(&database, scope.clone(), "usage.jsonl").unwrap();
        for row in [
            usage(Some(100), Some(50)),
            usage(Some(900), None),
            usage(None, None),
        ] {
            ledger.publish(row);
        }
        ledger.flush().await.unwrap();
        let live = ledger.snapshot();
        assert_eq!(live.total.input_tokens, None);
        assert_eq!(live.cache.paired_samples, 1);
        assert_eq!(
            UsageLedger::read_snapshot_sqlite(&database, &scope, "usage.jsonl").unwrap(),
            live
        );
        assert_eq!(
            UsageLedger::read_snapshot_sqlite(
                &database,
                &microcrab_storage::audit::AuditScope::new("other", "root", "root"),
                "usage.jsonl"
            )
            .unwrap()
            .total
            .samples,
            0
        );
        drop(ledger);
        let reopened = UsageLedger::open_sqlite(&database, scope, "usage.jsonl").unwrap();
        assert_eq!(reopened.snapshot(), live);
        assert!(!directory.path().join("usage.jsonl").exists());
        assert!(!directory.path().join("aggregate_usage.jsonl").exists());
    }

    #[test]
    fn usage_auditor_forwards_lifecycle_observation_when_enabled() {
        let aggregate = UsageLedger::open(None).unwrap();
        let child = UsageLedger::open(None).unwrap();

        let disabled = UsageAuditor::new(
            child.clone(),
            aggregate.clone(),
            Arc::new(microcrab_auditor::NoopAuditor),
        );
        assert!(!disabled.observes_lifecycle());

        let (collector, mut rx) = microcrab_auditor::LifecycleCollector::new(4);
        let enabled = UsageAuditor::new(child, aggregate, Arc::new(collector));
        assert!(enabled.observes_lifecycle());
        let span = microcrab_auditor::LifecycleSpan::new(
            microcrab_auditor::next_span_id(),
            microcrab_auditor::LifecycleSpanKind::Turn,
            microcrab_auditor::LifecycleEventPhase::Started,
        );
        enabled.publish_lifecycle(span.clone());
        assert_eq!(rx.drain(), vec![span]);
    }
}
