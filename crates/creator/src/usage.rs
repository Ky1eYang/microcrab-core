//! Consumption is append-only creator data: history travel never rewinds billing.
use microcrab_auditor::{
    AuditBody, Auditor, AuditorError, BoxFuture, HookContext, Injection, Moment,
};
use microcrab_session::{Error, protocol::Usage};
use microcrab_storage::usage::{UsageMetadataCapture, UsageStreamHandle};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot, watch};

const PERSISTENCE_WRITE_ATTEMPTS: usize = 3;
const PERSISTENCE_RETRY_DELAY: Duration = Duration::from_millis(10);

#[async_trait::async_trait]
trait UsageBackend: Send + 'static {
    fn metadata_source(&self) -> Option<UsageMetadataCapture> {
        None
    }

    async fn append_captured(
        &mut self,
        origin: &str,
        bytes: &[u8],
        metadata: Option<Vec<u8>>,
    ) -> Result<(u64, bool), Error>;

    async fn save_checkpoint(&mut self, cursor: u64, payload: &[u8]) -> Result<(), Error>;

    async fn recover_entries(
        &mut self,
    ) -> Result<(Option<(u64, Vec<u8>)>, Vec<(u64, Vec<u8>)>), Error>;
}

#[async_trait::async_trait]
impl UsageBackend for UsageStreamHandle {
    fn metadata_source(&self) -> Option<UsageMetadataCapture> {
        UsageStreamHandle::metadata_source(self)
    }

    async fn append_captured(
        &mut self,
        origin: &str,
        bytes: &[u8],
        metadata: Option<Vec<u8>>,
    ) -> Result<(u64, bool), Error> {
        UsageStreamHandle::append_captured(self, origin, bytes, metadata).await
    }

    async fn save_checkpoint(&mut self, cursor: u64, payload: &[u8]) -> Result<(), Error> {
        UsageStreamHandle::save_checkpoint(self, cursor, payload).await
    }

    async fn recover_entries(
        &mut self,
    ) -> Result<(Option<(u64, Vec<u8>)>, Vec<(u64, Vec<u8>)>), Error> {
        UsageStreamHandle::recover_entries(self).await
    }
}

struct Persistence(Box<dyn UsageBackend>);
impl Persistence {
    async fn save_checkpoint(
        &mut self,
        consumption: &Consumption,
        cursor: u64,
    ) -> Result<(), Error> {
        let payload = serde_json::to_vec(consumption)?;
        let store = &mut *self.0;
        let mut last_error = None;
        for attempt in 0..PERSISTENCE_WRITE_ATTEMPTS {
            match store.save_checkpoint(cursor, &payload).await {
                Ok(()) => return Ok(()),
                Err(Error::Closed) => return Err(Error::Closed),
                Err(error) => last_error = Some(error),
            }
            if attempt + 1 < PERSISTENCE_WRITE_ATTEMPTS {
                tokio::time::sleep(PERSISTENCE_RETRY_DELAY * (attempt as u32 + 1)).await;
            }
        }
        Err(last_error.unwrap_or_else(|| Error::audit("usage persistence retry did not run")))
    }

    async fn append_captured(
        &mut self,
        origin: &str,
        bytes: &[u8],
        metadata: Option<Vec<u8>>,
    ) -> Result<(u64, bool), Error> {
        let store = &mut *self.0;
        let mut last_error = None;
        for attempt in 0..PERSISTENCE_WRITE_ATTEMPTS {
            match store.append_captured(origin, bytes, metadata.clone()).await {
                Ok(val) => return Ok(val),
                Err(Error::Closed) => return Err(Error::Closed),
                Err(error) => last_error = Some(error),
            }
            if attempt + 1 < PERSISTENCE_WRITE_ATTEMPTS {
                tokio::time::sleep(PERSISTENCE_RETRY_DELAY * (attempt as u32 + 1)).await;
            }
        }
        Err(last_error.unwrap_or_else(|| Error::audit("usage persistence retry did not run")))
    }
}

async fn drain_pending_usage(
    file: &mut Option<Persistence>,
    pending: &mut VecDeque<Sample>,
    worker_consumption: &mut Consumption,
    visible: &Mutex<Consumption>,
    since_checkpoint: &mut usize,
    last_cursor: &mut u64,
) -> Result<(), Error> {
    while let Some(sample) = pending.front() {
        let Some(file) = file else {
            return Err(Error::audit(
                "usage write was queued without durable storage",
            ));
        };
        let mut bytes = serde_json::to_vec(&sample.usage)?;
        bytes.push(b'\n');
        let (cursor, replayed) = file
            .append_captured(&sample.origin, &bytes, sample.metadata.clone())
            .await?;
        // A replay can acknowledge either a lost COMMIT reply or an old
        // duplicate. Only the exact event position disambiguates the two.
        if cursor == 0 || (!replayed && cursor <= *last_cursor) {
            return Err(Error::audit("usage append returned an invalid sequence"));
        }
        if cursor <= *last_cursor {
            pending.pop_front();
            continue;
        }
        if last_cursor.checked_add(1) != Some(cursor) {
            return Err(Error::audit("usage append skipped an unaccounted event"));
        }
        worker_consumption.add(&sample.usage);
        {
            let mut committed = visible.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(group) = &sample.group {
                group
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .add(&sample.usage);
            }
            committed.clone_from(worker_consumption);
        }
        pending.pop_front();
        *last_cursor = cursor;
        *since_checkpoint += 1;
        if *since_checkpoint >= 16 {
            file.save_checkpoint(worker_consumption, *last_cursor)
                .await?;
            *since_checkpoint = 0;
        }
    }
    Ok(())
}

async fn checkpoint_pending_usage(
    file: &mut Option<Persistence>,
    worker_consumption: &Consumption,
    since_checkpoint: &mut usize,
    last_cursor: u64,
) -> Result<(), Error> {
    if *since_checkpoint == 0 {
        return Ok(());
    }
    if let Some(file) = file {
        file.save_checkpoint(worker_consumption, last_cursor)
            .await?;
        *since_checkpoint = 0;
    }
    Ok(())
}

struct Sample {
    origin: String,
    usage: Usage,
    metadata: Option<Vec<u8>>,
    // The shared, volatile group view consumes only newly accounted events.
    group: Option<Arc<Mutex<Consumption>>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UsageWriteError {
    Closed,
    Other(String),
}

impl UsageWriteError {
    fn from_error(error: Error) -> Self {
        match error {
            Error::Closed => Self::Closed,
            other => Self::Other(other.to_string()),
        }
    }

    fn into_error(self, context: &'static str) -> Error {
        match self {
            Self::Closed => Error::Closed,
            Self::Other(message) => Error::audit_with_private(context, message),
        }
    }
}

fn usage_error_to_auditor(error: Error) -> AuditorError {
    match error {
        Error::Closed => AuditorError(microcrab_session::SESSION_RETIRED_AUDIT_SENTINEL.into()),
        other => AuditorError(other.to_string()),
    }
}

/// Prefer any concrete non-sentinel failure over `SESSION_RETIRED_AUDIT_SENTINEL`
/// so destructive close never hides a real sink, ledger, or aggregate error.
fn merge_auditor_results(results: [Result<(), AuditorError>; 3]) -> Result<(), AuditorError> {
    let mut saw_retired = false;
    for result in results {
        if let Err(error) = result {
            if error.0 == microcrab_session::SESSION_RETIRED_AUDIT_SENTINEL {
                saw_retired = true;
            } else {
                return Err(error);
            }
        }
    }
    if saw_retired {
        Err(AuditorError(
            microcrab_session::SESSION_RETIRED_AUDIT_SENTINEL.into(),
        ))
    } else {
        Ok(())
    }
}

#[allow(clippy::large_enum_variant)]
enum Command {
    Add(Sample),
    Flush(oneshot::Sender<Result<(), UsageWriteError>>),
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
fn checked_sum(total: &mut u64, value: u64, overflowed: &mut bool) {
    match total.checked_add(value) {
        Some(sum) => *total = sum,
        None => {
            *total = u64::MAX;
            *overflowed = true;
        }
    }
}

impl CacheAccumulator {
    fn merge(&mut self, other: &Self) {
        self.overflowed |= other.overflowed;
        for (target, value) in [
            (&mut self.attempted_samples, other.attempted_samples),
            (&mut self.paired_samples, other.paired_samples),
            (&mut self.input_tokens, other.input_tokens),
            (&mut self.cache_read_tokens, other.cache_read_tokens),
        ] {
            checked_sum(target, value, &mut self.overflowed);
        }
    }

    fn add(&mut self, usage: &Usage) {
        if usage.samples == 0 {
            return;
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
                .then_some(self.cache_read_tokens as f64 / self.input_tokens as f64),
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
        // Opaque provider data belongs to the immutable attempt. Copying every
        // prior attempt into the checkpoint would make the next flush grow with H.
        self.total.provider_details.clear();
        self.cache.add(usage);
    }

    fn snapshot(&self) -> UsageSnapshot {
        UsageSnapshot {
            total: self.total.clone(),
            cache: self.cache.snapshot(),
        }
    }
}

fn decode_consumption(bytes: &[u8]) -> Option<Consumption> {
    serde_json::from_slice(bytes).ok()
}

fn accumulate_row(consumption: &mut Consumption, bytes: &[u8]) -> Result<(), Error> {
    consumption.add(&serde_json::from_slice::<Usage>(bytes)?);
    Ok(())
}

struct LedgerState {
    metadata: Option<UsageMetadataCapture>,
    sender: Option<mpsc::UnboundedSender<Command>>,
    consumption: Arc<Mutex<Consumption>>,
    durable: bool,
    closed: bool,
}

struct Inner {
    state: Mutex<LedgerState>,
    closed: watch::Receiver<Option<Result<(), UsageWriteError>>>,
}
impl Drop for Inner {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.sender.take();
    }
}
#[derive(Clone)]
pub struct UsageLedger(Arc<Inner>);
impl UsageLedger {
    /// Start an empty, process-local ledger with no persistent side effects or background task.
    pub fn memory() -> Result<Self, Error> {
        Ok(Self::start_memory(Consumption::default()))
    }

    fn start_memory(consumption: Consumption) -> Self {
        let (_finished, closed) = watch::channel(Some(Ok(())));
        Self(Arc::new(Inner {
            state: Mutex::new(LedgerState {
                metadata: None,
                sender: None,
                consumption: Arc::new(Mutex::new(consumption)),
                durable: false,
                closed: false,
            }),
            closed,
        }))
    }

    async fn recover(store: &mut dyn UsageBackend) -> Result<(Consumption, u64), Error> {
        let (checkpoint, suffix) = store.recover_entries().await?;
        let (mut consumption, mut through) = match checkpoint {
            Some((cursor, bytes)) => (
                decode_consumption(&bytes)
                    .ok_or_else(|| Error::audit("invalid usage checkpoint"))?,
                cursor,
            ),
            None => (Consumption::default(), 0),
        };
        for (cursor, bytes) in suffix {
            if through.checked_add(1) != Some(cursor) {
                return Err(Error::audit("usage recovery found a non-contiguous suffix"));
            }
            accumulate_row(&mut consumption, &bytes)?;
            through = cursor;
        }
        Ok((consumption, through))
    }

    pub async fn open(handle: UsageStreamHandle) -> Result<Self, Error> {
        Box::pin(async move {
            let mut handle = handle;
            let (consumption, through) = Self::recover(&mut handle).await?;
            Ok(Self::start_durable(consumption, through, Box::new(handle)))
        })
        .await
    }

    pub async fn read_snapshot(handle: &mut UsageStreamHandle) -> Result<UsageSnapshot, Error> {
        Box::pin(async move { Ok(Self::recover(handle).await?.0.snapshot()) }).await
    }

    async fn recover_group<S: UsageBackend>(
        root: &mut dyn UsageBackend,
        members: impl IntoIterator<Item = S>,
    ) -> Result<(Consumption, u64, Consumption), Error> {
        let (main, through) = Self::recover(root).await?;
        let mut group = main.clone();
        for mut member in members {
            let (counts, _) = Self::recover(&mut member).await?;
            group.total.accumulate(&counts.total);
            group.cache.merge(&counts.cache);
        }
        Ok((main, through, group))
    }

    /// Restore the root once, then fold each distinct, authorized descendant
    /// into the in-memory group used by the root and child UsageAuditors.
    pub async fn open_group(root: UsageStreamHandle) -> Result<(Self, Self), Error> {
        Box::pin(async move {
            let mut root = root;
            let members = root.descendant_handles().await?;
            let (main, through, group) = Self::recover_group(&mut root, members).await?;
            Ok((
                Self::start_durable(main, through, Box::new(root)),
                Self::start_memory(group),
            ))
        })
        .await
    }

    /// Detached statistics use the same fold without starting writers.
    pub async fn read_group(
        root: &mut UsageStreamHandle,
    ) -> Result<(UsageSnapshot, UsageSnapshot), Error> {
        Box::pin(async move {
            let members = root.descendant_handles().await?;
            let (main, _, group) = Self::recover_group(root, members).await?;
            Ok((main.snapshot(), group.snapshot()))
        })
        .await
    }

    fn start_durable(
        consumption: Consumption,
        mut last_cursor: u64,
        store: Box<dyn UsageBackend>,
    ) -> Self {
        let metadata = store.metadata_source();
        let mut file = Some(Persistence(store));
        let mut worker_consumption = consumption.clone();
        let consumption = Arc::new(Mutex::new(consumption));
        let visible = consumption.clone();
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let (finished, closed) = watch::channel(None);
        tokio::spawn(async move {
            let mut pending = VecDeque::new();
            let mut since_checkpoint = 0usize;
            let mut retired = false;
            while let Some(command) = receiver.recv().await {
                match command {
                    Command::Add(sample) => {
                        if !retired && file.is_some() {
                            pending.push_back(sample);
                            if matches!(
                                drain_pending_usage(
                                    &mut file,
                                    &mut pending,
                                    &mut worker_consumption,
                                    &visible,
                                    &mut since_checkpoint,
                                    &mut last_cursor,
                                )
                                .await,
                                Err(Error::Closed)
                            ) {
                                retired = true;
                                file = None;
                            }
                        }
                    }
                    Command::Flush(reply) => {
                        let result = if retired {
                            Err(Error::Closed)
                        } else {
                            let res = match drain_pending_usage(
                                &mut file,
                                &mut pending,
                                &mut worker_consumption,
                                &visible,
                                &mut since_checkpoint,
                                &mut last_cursor,
                            )
                            .await
                            {
                                Ok(()) => {
                                    checkpoint_pending_usage(
                                        &mut file,
                                        &worker_consumption,
                                        &mut since_checkpoint,
                                        last_cursor,
                                    )
                                    .await
                                }
                                Err(err) => Err(err),
                            };
                            if matches!(res, Err(Error::Closed)) {
                                retired = true;
                                file = None;
                            }
                            res
                        };
                        let _ = reply.send(result.map_err(UsageWriteError::from_error));
                    }
                }
            }
            let final_result = if retired {
                Err(Error::Closed)
            } else {
                match drain_pending_usage(
                    &mut file,
                    &mut pending,
                    &mut worker_consumption,
                    &visible,
                    &mut since_checkpoint,
                    &mut last_cursor,
                )
                .await
                {
                    Ok(()) => {
                        checkpoint_pending_usage(
                            &mut file,
                            &worker_consumption,
                            &mut since_checkpoint,
                            last_cursor,
                        )
                        .await
                    }
                    Err(err) => Err(err),
                }
            };
            drop(file);
            finished.send_replace(Some(final_result.map_err(UsageWriteError::from_error)));
        });
        Self(Arc::new(Inner {
            state: Mutex::new(LedgerState {
                sender: Some(sender),
                metadata,
                consumption,
                durable: true,
                closed: false,
            }),
            closed,
        }))
    }
    pub fn publish(&self, usage: Usage) {
        self.publish_origin(uuid::Uuid::new_v4().to_string(), usage);
    }
    pub fn publish_origin(&self, origin: String, usage: Usage) {
        self.publish_sample(origin, usage, None);
    }

    fn publish_sample(&self, origin: String, usage: Usage, group: Option<Arc<Mutex<Consumption>>>) {
        let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return;
        }
        if state.durable {
            let Some(sender) = &state.sender else {
                return;
            };
            let metadata = state.metadata.as_ref().and_then(|capture| capture(&origin));
            let _ = sender.send(Command::Add(Sample {
                origin,
                usage,
                metadata,
                group,
            }));
            return;
        }
        if let Some(group) = group {
            group.lock().unwrap_or_else(|e| e.into_inner()).add(&usage);
        }
        state
            .consumption
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add(&usage);
    }

    fn memory_target(&self) -> Option<Arc<Mutex<Consumption>>> {
        let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        (!state.durable && !state.closed).then(|| state.consumption.clone())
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
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }
    pub async fn flush(&self) -> Result<(), Error> {
        let response = {
            let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if !state.durable {
                return Ok(());
            }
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
            .map_err(|error| error.into_error("usage ledger flush failed"))
    }

    /// Stop accepting samples, drain accepted records and release the store.
    /// Retained clones can read the final totals and await the same result.
    pub async fn close(&self) -> Result<(), Error> {
        let durable = {
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            state.sender.take();
            state.durable
        };
        if !durable {
            return Ok(());
        }
        self.wait_closed().await
    }

    async fn wait_closed(&self) -> Result<(), Error> {
        let mut closed = self.0.closed.clone();
        let result = closed
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Error::audit("usage writer disconnected before closing"))?;
        match result.clone() {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(error.into_error("usage ledger close failed")),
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
            use sha2::{Digest, Sha256};
            let origin = format!(
                "{:x}",
                Sha256::digest(
                    serde_json::to_vec(&(
                        body.subagent.as_deref(),
                        body.epoch,
                        body.turn_id,
                        body.round,
                        body.call_id.as_deref(),
                        body.started_at_unix_ms
                    ))
                    .expect("serializing a tuple of scalar audit coordinates cannot fail")
                )
            );
            if let Some(group) = self.aggregate.memory_target() {
                self.ledger.publish_sample(origin, usage, Some(group));
            } else {
                // Independent injected sinks are still available to embedders.
                self.ledger.publish_origin(origin.clone(), usage.clone());
                self.aggregate.publish_origin(origin, usage);
            }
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
            let ledger = self.ledger.flush().await.map_err(usage_error_to_auditor);
            let aggregate = self.aggregate.flush().await.map_err(usage_error_to_auditor);
            merge_auditor_results([sink, ledger, aggregate])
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
            merge_auditor_results([
                sink,
                ledger.map_err(usage_error_to_auditor),
                aggregate.map_err(usage_error_to_auditor),
            ])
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct FaultState {
        append_attempts: usize,
        checkpoint_attempts: usize,
        rows: Vec<(String, Vec<u8>, Option<Vec<u8>>)>,
        checkpoint: Option<(u64, Vec<u8>)>,
    }

    struct TransientFaultStore {
        state: Arc<Mutex<FaultState>>,
        append_failures: AtomicUsize,
        append_committed_then_failures: AtomicUsize,
        append_existing_failures: AtomicUsize,
        checkpoint_failures: AtomicUsize,
    }

    fn consume_failure(counter: &AtomicUsize) -> bool {
        let mut remaining = counter.load(Ordering::SeqCst);
        loop {
            if remaining == 0 {
                return false;
            }
            match counter.compare_exchange_weak(
                remaining,
                remaining - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => remaining = actual,
            }
        }
    }

    #[async_trait::async_trait]
    impl UsageBackend for TransientFaultStore {
        fn metadata_source(&self) -> Option<UsageMetadataCapture> {
            Some(Arc::new(|origin| {
                Some(format!("metrics:{origin}").into_bytes())
            }))
        }

        async fn append_captured(
            &mut self,
            origin: &str,
            bytes: &[u8],
            metadata: Option<Vec<u8>>,
        ) -> Result<(u64, bool), Error> {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.append_attempts += 1;
            if consume_failure(&self.append_failures) {
                return Err(Error::audit("injected transient append failure"));
            }
            if let Some((index, (_, existing, existing_metadata))) = state
                .rows
                .iter()
                .enumerate()
                .find(|(_, (existing_origin, _, _))| existing_origin == origin)
            {
                if existing != bytes || existing_metadata != &metadata {
                    return Err(Error::audit("injected origin binding conflict"));
                }
                if consume_failure(&self.append_existing_failures) {
                    return Err(Error::audit("injected transient replay failure"));
                }
                return Ok((index as u64 + 1, true));
            }
            let sequence = state.rows.len() as u64 + 1;
            state
                .rows
                .push((origin.to_owned(), bytes.to_vec(), metadata));
            if consume_failure(&self.append_committed_then_failures) {
                return Err(Error::audit("injected ambiguous append acknowledgement"));
            }
            Ok((sequence, false))
        }

        async fn save_checkpoint(&mut self, cursor: u64, payload: &[u8]) -> Result<(), Error> {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.checkpoint_attempts += 1;
            if consume_failure(&self.checkpoint_failures) {
                return Err(Error::audit("injected transient checkpoint failure"));
            }
            state.checkpoint = Some((cursor, payload.to_vec()));
            Ok(())
        }

        async fn recover_entries(
            &mut self,
        ) -> Result<(Option<(u64, Vec<u8>)>, Vec<(u64, Vec<u8>)>), Error> {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let checkpoint = state.checkpoint.clone();
            let checkpoint_cursor = checkpoint.as_ref().map_or(0, |(cursor, _)| *cursor);
            let suffix = state
                .rows
                .iter()
                .enumerate()
                .filter_map(|(index, (_, bytes, _))| {
                    let sequence = index as u64 + 1;
                    (sequence > checkpoint_cursor).then(|| (sequence, bytes.clone()))
                })
                .collect();
            Ok((checkpoint, suffix))
        }
    }

    async fn open_test_ledger(mut store: TransientFaultStore) -> UsageLedger {
        let (consumption, through) = UsageLedger::recover(&mut store).await.unwrap();
        UsageLedger::start_durable(consumption, through, Box::new(store))
    }

    fn usage(input: Option<u64>, cached: Option<u64>) -> Usage {
        Usage {
            input_tokens: input,
            cache_read_tokens: cached,
            samples: 1,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn r18_usage_retry_transient_writes_preserve_one_record() {
        let state = Arc::new(Mutex::new(FaultState::default()));
        let store = TransientFaultStore {
            state: state.clone(),
            append_failures: AtomicUsize::new(PERSISTENCE_WRITE_ATTEMPTS * 2),
            append_committed_then_failures: AtomicUsize::new(0),
            append_existing_failures: AtomicUsize::new(0),
            checkpoint_failures: AtomicUsize::new(1),
        };
        let ledger = open_test_ledger(store).await;
        let reported = usage(Some(100), Some(25));

        ledger.publish_origin("stable-origin".into(), reported.clone());
        assert!(ledger.flush().await.is_err());
        assert_eq!(ledger.total().samples, 0);
        ledger.flush().await.unwrap();
        assert_eq!(ledger.total().samples, 1);
        ledger.publish_origin("stable-origin".into(), reported);
        ledger.flush().await.unwrap();
        assert_eq!(ledger.total().samples, 1);
        ledger.close().await.unwrap();

        let state = state.lock().unwrap_or_else(|error| error.into_inner());
        assert_eq!(state.append_attempts, PERSISTENCE_WRITE_ATTEMPTS * 2 + 2);
        assert_eq!(state.checkpoint_attempts, 2);
        assert_eq!(state.rows.len(), 1);
        assert_eq!(state.rows[0].0, "stable-origin");
        assert_eq!(
            state.rows[0].2.as_deref(),
            Some(b"metrics:stable-origin".as_slice())
        );
        assert_eq!(
            state.checkpoint.as_ref().map(|(cursor, _)| *cursor),
            Some(1)
        );
    }

    #[tokio::test]
    async fn r18_usage_retry_committed_append_lost_acknowledgement_counts_once() {
        let state = Arc::new(Mutex::new(FaultState::default()));
        let mut store = TransientFaultStore {
            state: state.clone(),
            append_failures: AtomicUsize::new(0),
            append_committed_then_failures: AtomicUsize::new(1),
            append_existing_failures: AtomicUsize::new(PERSISTENCE_WRITE_ATTEMPTS * 2 - 1),
            checkpoint_failures: AtomicUsize::new(0),
        };
        let (main, through, group_data) =
            UsageLedger::recover_group(&mut store, std::iter::empty::<TransientFaultStore>())
                .await
                .unwrap();
        let ledger = UsageLedger::start_durable(main, through, Box::new(store));
        let group = UsageLedger::start_memory(group_data);
        let enqueue = || {
            ledger.publish_sample(
                "ambiguous-origin".into(),
                usage(Some(40), Some(10)),
                group.memory_target(),
            )
        };
        enqueue();
        assert!(ledger.flush().await.is_err());
        assert_eq!(ledger.total().samples, 0);
        assert_eq!(group.total().samples, 0);
        ledger.flush().await.unwrap();
        assert_eq!(ledger.total().samples, 1);
        assert_eq!(group.snapshot(), ledger.snapshot());
        enqueue();
        ledger.close().await.unwrap();
        group.close().await.unwrap();
        assert_eq!(group.total().samples, 1);
        assert_eq!(group.snapshot(), ledger.snapshot());

        let state = state.lock().unwrap_or_else(|error| error.into_inner());
        assert_eq!(state.append_attempts, PERSISTENCE_WRITE_ATTEMPTS * 2 + 2);
        assert_eq!(state.rows.len(), 1);
        assert_eq!(state.rows[0].0, "ambiguous-origin");
        assert_eq!(
            state.checkpoint.as_ref().map(|(cursor, _)| *cursor),
            Some(1)
        );
    }

    #[tokio::test]
    async fn retries_of_accounted_origins_never_inflate_live_or_recovered_totals() {
        let state = Arc::new(Mutex::new(FaultState::default()));
        let store = |pre_write, on_replay| TransientFaultStore {
            state: state.clone(),
            append_failures: AtomicUsize::new(pre_write),
            append_committed_then_failures: AtomicUsize::new(0),
            append_existing_failures: AtomicUsize::new(on_replay),
            checkpoint_failures: AtomicUsize::new(0),
        };
        let first = usage(Some(40), Some(10));
        let second = usage(Some(80), Some(20));
        let ledger = open_test_ledger(store(0, 1)).await;
        ledger.publish_origin("a".into(), first.clone());
        ledger.flush().await.unwrap();
        ledger.publish_origin("a".into(), first.clone());
        ledger.publish_origin("b".into(), second.clone());
        ledger.close().await.unwrap();
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.total.samples, 2);
        assert_eq!(snapshot.total.input_tokens, Some(120));
        assert_eq!(snapshot.cache.cache_read_tokens, Some(30));

        // Recover both a checkpoint and its following, uncheckpointed row.
        let mut durable = store(0, 0);
        let third = usage(Some(10), Some(5));
        let mut body = serde_json::to_vec(&third).unwrap();
        body.push(b'\n');
        durable
            .append_captured("c", &body, Some(b"metrics:c".to_vec()))
            .await
            .unwrap();
        let ledger = open_test_ledger(store(PERSISTENCE_WRITE_ATTEMPTS * 2, 1)).await;
        ledger.publish_origin("a".into(), first);
        assert!(ledger.flush().await.is_err());
        ledger.publish_origin("b".into(), second);
        ledger.publish_origin("c".into(), third);
        ledger.publish_origin("d".into(), usage(Some(20), Some(2)));
        ledger.close().await.unwrap();
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.total.samples, 4);
        assert_eq!(snapshot.total.input_tokens, Some(150));
        assert_eq!(snapshot.cache.cache_read_tokens, Some(37));
        assert_eq!(
            UsageLedger::recover(&mut durable)
                .await
                .unwrap()
                .0
                .snapshot(),
            snapshot
        );
        let state = state.lock().unwrap();
        assert_eq!(state.rows.len(), 4);
        assert_eq!(state.checkpoint.as_ref().unwrap().0, 4);
    }

    #[tokio::test]
    async fn opaque_details_stay_on_attempts_and_never_grow_summary_bytes() {
        let state = Arc::new(Mutex::new(FaultState::default()));
        let mut store = TransientFaultStore {
            state: state.clone(),
            append_failures: AtomicUsize::new(0),
            append_committed_then_failures: AtomicUsize::new(0),
            append_existing_failures: AtomicUsize::new(0),
            checkpoint_failures: AtomicUsize::new(0),
        };
        let mut attempt = usage(Some(10), Some(1));
        attempt
            .provider_details
            .push(serde_json::json!({"detail": "x".repeat(4096)}));
        let mut bytes = serde_json::to_vec(&attempt).unwrap();
        bytes.push(10);
        // Recover one raw event as a suffix, then cross multiple checkpoint boundaries.
        store.append_captured("first", &bytes, None).await.unwrap();
        let ledger = open_test_ledger(store).await;
        assert!(ledger.total().provider_details.is_empty());
        for i in 1..=64 {
            ledger.publish_origin(i.to_string(), attempt.clone());
        }
        ledger.close().await.unwrap();
        let durable = state.lock().unwrap();
        assert_eq!(durable.rows.len(), 65);
        assert!(durable.rows.iter().all(|(_, body, _)| *body == bytes));
        let (through, data) = durable.checkpoint.as_ref().unwrap();
        assert_eq!(*through, 65);
        assert!(data.len() < 1024);
        let summary = decode_consumption(data).unwrap();
        assert_eq!(summary.total.samples, 65);
        assert_eq!(summary.total.input_tokens, Some(650));
        assert!(summary.total.provider_details.is_empty());
        assert_eq!(summary.snapshot(), ledger.snapshot());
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

    #[tokio::test]
    async fn child_terminal_auditor_closes_only_the_child_ledger() {
        let ledger = UsageLedger::memory().unwrap();
        let aggregate = UsageLedger::memory().unwrap();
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

    #[test]
    fn usage_auditor_forwards_lifecycle_observation_when_enabled() {
        let aggregate = UsageLedger::memory().unwrap();
        let child = UsageLedger::memory().unwrap();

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

    struct ClosedStore {
        append_attempts: Arc<AtomicUsize>,
        checkpoint_attempts: Arc<AtomicUsize>,
        fail_append: bool,
    }

    #[async_trait::async_trait]
    impl UsageBackend for ClosedStore {
        fn metadata_source(&self) -> Option<UsageMetadataCapture> {
            None
        }

        async fn append_captured(
            &mut self,
            _origin: &str,
            _bytes: &[u8],
            _metadata: Option<Vec<u8>>,
        ) -> Result<(u64, bool), Error> {
            self.append_attempts.fetch_add(1, Ordering::SeqCst);
            if self.fail_append {
                Err(Error::Closed)
            } else {
                Ok((1, false))
            }
        }

        async fn save_checkpoint(&mut self, _cursor: u64, _payload: &[u8]) -> Result<(), Error> {
            self.checkpoint_attempts.fetch_add(1, Ordering::SeqCst);
            Err(Error::Closed)
        }

        async fn recover_entries(
            &mut self,
        ) -> Result<(Option<(u64, Vec<u8>)>, Vec<(u64, Vec<u8>)>), Error> {
            Ok((None, Vec::new()))
        }
    }

    #[tokio::test]
    async fn closed_error_short_circuits_append_and_checkpoint_and_preserves_error_closed() {
        let append_attempts = Arc::new(AtomicUsize::new(0));
        let checkpoint_attempts = Arc::new(AtomicUsize::new(0));
        let ledger = UsageLedger::start_durable(
            Consumption::default(),
            0,
            Box::new(ClosedStore {
                append_attempts: append_attempts.clone(),
                checkpoint_attempts: checkpoint_attempts.clone(),
                fail_append: true,
            }),
        );
        ledger.publish(usage(Some(10), Some(2)));
        assert!(matches!(ledger.flush().await, Err(Error::Closed)));
        assert_eq!(append_attempts.load(Ordering::SeqCst), 1);
        assert!(matches!(ledger.close().await, Err(Error::Closed)));
        assert_eq!(append_attempts.load(Ordering::SeqCst), 1);

        let ckpt_append_attempts = Arc::new(AtomicUsize::new(0));
        let ckpt_attempts = Arc::new(AtomicUsize::new(0));
        let ledger = UsageLedger::start_durable(
            Consumption::default(),
            0,
            Box::new(ClosedStore {
                append_attempts: ckpt_append_attempts.clone(),
                checkpoint_attempts: ckpt_attempts.clone(),
                fail_append: false,
            }),
        );
        ledger.publish(usage(Some(10), Some(2)));
        assert!(matches!(ledger.close().await, Err(Error::Closed)));
        assert_eq!(ckpt_append_attempts.load(Ordering::SeqCst), 1);
        assert_eq!(ckpt_attempts.load(Ordering::SeqCst), 1);
    }

    struct FixedOutcomeAuditor(Result<(), AuditorError>);
    impl Auditor for FixedOutcomeAuditor {
        fn is_enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: Moment, _body: AuditBody) {}
        fn flush(&self) -> BoxFuture<'_, Result<(), AuditorError>> {
            let out = self.0.clone();
            Box::pin(async move { out })
        }
    }

    struct FixedErrorUsageStore(&'static str);
    impl FixedErrorUsageStore {
        fn make_error(&self) -> Error {
            if self.0 == "retired" {
                Error::Closed
            } else {
                Error::audit("ledger corrupt")
            }
        }
    }
    #[async_trait::async_trait]
    impl UsageBackend for FixedErrorUsageStore {
        fn metadata_source(&self) -> Option<UsageMetadataCapture> {
            None
        }
        async fn append_captured(
            &mut self,
            _origin: &str,
            _bytes: &[u8],
            _metadata: Option<Vec<u8>>,
        ) -> Result<(u64, bool), Error> {
            Err(self.make_error())
        }
        async fn save_checkpoint(&mut self, _cursor: u64, _payload: &[u8]) -> Result<(), Error> {
            Err(self.make_error())
        }
        async fn recover_entries(
            &mut self,
        ) -> Result<(Option<(u64, Vec<u8>)>, Vec<(u64, Vec<u8>)>), Error> {
            Ok((None, Vec::new()))
        }
    }

    fn make_ledger_with_outcome(kind: &'static str) -> UsageLedger {
        if kind == "ok" {
            return UsageLedger::memory().unwrap();
        }
        let ledger = UsageLedger::start_durable(
            Consumption::default(),
            0,
            Box::new(FixedErrorUsageStore(kind)),
        );
        ledger.publish(usage(Some(1), Some(0)));
        ledger
    }

    #[tokio::test]
    async fn usage_auditor_prioritizes_real_errors_over_retired_sentinel() {
        let sentinel = || AuditorError(microcrab_session::SESSION_RETIRED_AUDIT_SENTINEL.into());
        let cases = [
            ("ok", Ok(())),
            ("retired", Err(sentinel())),
            ("real", Err(AuditorError("disk corrupt".into()))),
        ];
        let ledger_cases = ["ok", "retired", "real"];
        for child in [false, true] {
            for (s_name, s_res) in &cases {
                for l_name in ledger_cases {
                    for a_name in ledger_cases {
                        let auditor = if child {
                            UsageAuditor::new_child(
                                make_ledger_with_outcome(l_name),
                                make_ledger_with_outcome(a_name),
                                Arc::new(FixedOutcomeAuditor(s_res.clone())),
                            )
                        } else {
                            UsageAuditor::new(
                                make_ledger_with_outcome(l_name),
                                make_ledger_with_outcome(a_name),
                                Arc::new(FixedOutcomeAuditor(s_res.clone())),
                            )
                        };
                        let res = if child {
                            auditor.settle_terminal().await
                        } else {
                            auditor.flush().await
                        };
                        let any_real = *s_name == "real" || l_name == "real" || a_name == "real";
                        let any_retired =
                            *s_name == "retired" || l_name == "retired" || a_name == "retired";
                        if any_real {
                            let err = res.expect_err(&format!(
                                "child={child} s={s_name} l={l_name} a={a_name}"
                            ));
                            assert_ne!(
                                err.0,
                                microcrab_session::SESSION_RETIRED_AUDIT_SENTINEL,
                                "real error masked by sentinel: child={child} s={s_name} l={l_name} a={a_name}"
                            );
                        } else if any_retired {
                            assert_eq!(
                                res.unwrap_err().0,
                                microcrab_session::SESSION_RETIRED_AUDIT_SENTINEL,
                                "expected sentinel: child={child} s={s_name} l={l_name} a={a_name}"
                            );
                        } else {
                            res.unwrap();
                        }
                    }
                }
            }
        }
    }
}
