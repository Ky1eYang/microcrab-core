//! Payload-free lifecycle observation contracts and bounded non-blocking collector.

use crate::{AuditBody, Auditor, AuditorError, BoxFuture, HookContext, Injection, Moment};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

static MONOTONIC_ORIGIN: OnceLock<Instant> = OnceLock::new();
static NEXT_SPAN_ID: AtomicU64 = AtomicU64::new(1);

/// Returns monotonic nanoseconds relative to the first call in this process.
pub fn process_monotonic_ns() -> u64 {
    let origin = MONOTONIC_ORIGIN.get_or_init(Instant::now);
    let nanos = Instant::now().saturating_duration_since(*origin).as_nanos();
    nanos.min(u64::MAX as u128) as u64
}

/// Returns current wall-clock time as Unix epoch milliseconds.
pub fn wall_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// Allocates a process-unique non-zero lifecycle span identifier.
pub fn next_span_id() -> u64 {
    NEXT_SPAN_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleSpanKind {
    Resolve,
    ToolProjection,
    EpochPreparation,
    LifecycleCallback,
    QueueWait,
    WakeDelivery,
    Turn,
    RoundHook,
    RoundAttempt,
    ToolInvocation,
    JoinWait,
    ControlModel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleEventPhase {
    Started,
    CancelRequested,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleSpanOutcome {
    Ok,
    Cancelled,
    Error,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanCauseKind {
    UserInput,
    AgentWake,
    Retry,
    Lifecycle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanCause {
    pub kind: SpanCauseKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Payload-free timing and correlation metadata for one lifecycle boundary event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleSpan {
    pub span_id: u64,
    pub kind: LifecycleSpanKind,
    pub phase: LifecycleEventPhase,
    pub monotonic_ns: u64,
    pub wall_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<SpanCause>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<LifecycleSpanOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl LifecycleSpan {
    pub fn new(span_id: u64, kind: LifecycleSpanKind, phase: LifecycleEventPhase) -> Self {
        Self {
            span_id,
            kind,
            phase,
            monotonic_ns: process_monotonic_ns(),
            wall_unix_ms: wall_unix_ms(),
            parent_span_id: None,
            cause: None,
            session_id: None,
            subagent_id: None,
            epoch: None,
            turn: None,
            round: None,
            attempt: None,
            call_id: None,
            tool_name: None,
            hook_name: None,
            outcome: None,
            reason: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CollectorMetrics {
    pub capacity: usize,
    pub accepted: u64,
    pub dropped_full: u64,
    pub dropped_disconnected: u64,
    pub current_in_flight: usize,
    pub peak_in_flight: usize,
}

struct CollectorState {
    capacity: usize,
    enabled: AtomicBool,
    accepted: AtomicU64,
    dropped_full: AtomicU64,
    dropped_disconnected: AtomicU64,
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
}

impl CollectorState {
    fn snapshot(&self) -> CollectorMetrics {
        CollectorMetrics {
            capacity: self.capacity,
            accepted: self.accepted.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            dropped_disconnected: self.dropped_disconnected.load(Ordering::Relaxed),
            current_in_flight: self.in_flight.load(Ordering::Relaxed),
            peak_in_flight: self.peak_in_flight.load(Ordering::Relaxed),
        }
    }
}

/// Bounded non-blocking lifecycle span producer.
#[derive(Clone)]
pub struct LifecycleCollector {
    sender: mpsc::Sender<LifecycleSpan>,
    state: Arc<CollectorState>,
}

impl std::fmt::Debug for LifecycleCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleCollector")
            .field("enabled", &self.is_enabled())
            .field("metrics", &self.metrics())
            .finish()
    }
}

impl LifecycleCollector {
    /// Creates a bounded collector and paired receiver with at least capacity 1.
    pub fn new(capacity: usize) -> (Self, LifecycleReceiver) {
        let capacity = capacity.max(1);
        let (sender, receiver) = mpsc::channel(capacity);
        let state = Arc::new(CollectorState {
            capacity,
            enabled: AtomicBool::new(true),
            accepted: AtomicU64::new(0),
            dropped_full: AtomicU64::new(0),
            dropped_disconnected: AtomicU64::new(0),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
        });
        (
            Self {
                sender,
                state: Arc::clone(&state),
            },
            LifecycleReceiver { receiver, state },
        )
    }

    pub fn is_enabled(&self) -> bool {
        self.state.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.state.enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn metrics(&self) -> CollectorMetrics {
        self.state.snapshot()
    }

    /// Emits a span without blocking; updates drop counters when full or disconnected.
    pub fn emit(&self, span: LifecycleSpan) {
        if !self.is_enabled() {
            return;
        }
        match self.sender.try_send(span) {
            Ok(()) => {
                self.state.accepted.fetch_add(1, Ordering::Relaxed);
                let in_flight = self.state.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
                self.state
                    .peak_in_flight
                    .fetch_max(in_flight, Ordering::Relaxed);
            }
            Err(TrySendError::Full(_)) => {
                self.state.dropped_full.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Closed(_)) => {
                self.state
                    .dropped_disconnected
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl Auditor for LifecycleCollector {
    fn is_enabled(&self) -> bool {
        false
    }

    fn publish(&self, _moment: Moment, _body: AuditBody) {}

    fn observes_lifecycle(&self) -> bool {
        self.is_enabled()
    }

    fn publish_lifecycle(&self, span: LifecycleSpan) {
        self.emit(span);
    }
}

/// Consumer side paired with [`LifecycleCollector`].
pub struct LifecycleReceiver {
    receiver: mpsc::Receiver<LifecycleSpan>,
    state: Arc<CollectorState>,
}

impl LifecycleReceiver {
    pub fn try_recv(&mut self) -> Result<LifecycleSpan, mpsc::error::TryRecvError> {
        let span = self.receiver.try_recv()?;
        self.state.in_flight.fetch_sub(1, Ordering::Relaxed);
        Ok(span)
    }

    pub async fn recv(&mut self) -> Option<LifecycleSpan> {
        let span = self.receiver.recv().await?;
        self.state.in_flight.fetch_sub(1, Ordering::Relaxed);
        Some(span)
    }

    /// Drains all currently queued spans without blocking.
    pub fn drain(&mut self) -> Vec<LifecycleSpan> {
        let mut out = Vec::new();
        while let Ok(span) = self.try_recv() {
            out.push(span);
        }
        out
    }

    pub fn metrics(&self) -> CollectorMetrics {
        self.state.snapshot()
    }
}

/// Composes a primary [`Auditor`] with a bounded non-blocking [`LifecycleCollector`].
///
/// Primary `AuditRecord` delivery, intervention, and settlement remain completely
/// isolated from collector backpressure or stalled lifecycle consumers.
#[derive(Debug, Clone)]
pub struct ObservingAuditor<A> {
    primary: A,
    collector: LifecycleCollector,
}

impl<A> ObservingAuditor<A> {
    pub fn new(primary: A, collector: LifecycleCollector) -> Self {
        Self { primary, collector }
    }

    pub fn primary(&self) -> &A {
        &self.primary
    }

    pub fn collector(&self) -> &LifecycleCollector {
        &self.collector
    }
}

impl<A: Auditor> Auditor for ObservingAuditor<A> {
    fn is_enabled(&self) -> bool {
        self.primary.is_enabled()
    }

    fn publish(&self, moment: Moment, body: AuditBody) {
        self.primary.publish(moment, body);
    }

    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        self.primary.intervene(moment, context)
    }

    fn flush(&self) -> BoxFuture<'_, Result<(), AuditorError>> {
        self.primary.flush()
    }

    fn settle_terminal(&self) -> BoxFuture<'_, Result<(), AuditorError>> {
        self.primary.settle_terminal()
    }

    fn observes_lifecycle(&self) -> bool {
        self.collector.is_enabled() || self.primary.observes_lifecycle()
    }

    fn publish_lifecycle(&self, span: LifecycleSpan) {
        let forward_primary = self.primary.observes_lifecycle();
        if self.collector.is_enabled() {
            if forward_primary {
                self.collector.emit(span.clone());
            } else {
                self.collector.emit(span);
                return;
            }
        }
        if forward_primary {
            self.primary.publish_lifecycle(span);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointStatus {
    Complete,
    MissingStart,
    MissingEnd,
    MissingBoth,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconstructedSpan {
    pub span_id: u64,
    pub kind: LifecycleSpanKind,
    pub endpoint_status: EndpointStatus,
    pub started_ns: Option<u64>,
    pub cancel_requested_ns: Option<u64>,
    pub completed_ns: Option<u64>,
    pub duration_ns: Option<u64>,
    pub cancel_to_complete_ns: Option<u64>,
    pub parent_span_id: Option<u64>,
    pub cause: Option<SpanCause>,
    pub session_id: Option<String>,
    pub subagent_id: Option<String>,
    pub epoch: Option<u64>,
    pub turn: Option<u64>,
    pub round: Option<u64>,
    pub attempt: Option<u32>,
    pub call_id: Option<String>,
    pub tool_name: Option<String>,
    pub hook_name: Option<String>,
    pub outcome: Option<LifecycleSpanOutcome>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindSummary {
    pub kind: LifecycleSpanKind,
    pub total_spans: usize,
    pub complete_spans: usize,
    pub missing_start_spans: usize,
    pub missing_end_spans: usize,
    pub missing_both_spans: usize,
    pub sum_duration_ns: u64,
    pub union_duration_ns: u64,
    pub max_cancel_to_complete_ns: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TimelineSummary {
    pub total_spans: usize,
    pub complete_spans: usize,
    pub incomplete_spans: usize,
    pub missing_start_spans: usize,
    pub missing_end_spans: usize,
    pub missing_both_spans: usize,
    pub sum_duration_ns: u64,
    pub union_duration_ns: u64,
    pub spans: Vec<ReconstructedSpan>,
    pub by_kind: Vec<KindSummary>,
}

impl TimelineSummary {
    pub fn kind(&self, kind: LifecycleSpanKind) -> Option<&KindSummary> {
        self.by_kind.iter().find(|entry| entry.kind == kind)
    }

    pub fn span(&self, span_id: u64) -> Option<&ReconstructedSpan> {
        self.spans.iter().find(|entry| entry.span_id == span_id)
    }

    /// Reconstructs spans and active/wall durations from emitted lifecycle events.
    pub fn from_spans(events: &[LifecycleSpan]) -> Self {
        let mut builders: BTreeMap<u64, SpanAccumulator> = BTreeMap::new();
        for event in events {
            let entry = builders
                .entry(event.span_id)
                .or_insert_with(|| SpanAccumulator::new(event));
            entry.record(event);
        }

        let mut spans = Vec::with_capacity(builders.len());
        let mut all_intervals = Vec::new();
        let mut per_kind: BTreeMap<LifecycleSpanKind, KindAccumulator> = BTreeMap::new();

        let mut complete_spans = 0usize;
        let mut missing_start_spans = 0usize;
        let mut missing_end_spans = 0usize;
        let mut missing_both_spans = 0usize;
        let mut total_sum_ns = 0u64;

        for (_, acc) in builders {
            let span = acc.finish();
            let kind_acc = per_kind
                .entry(span.kind)
                .or_insert_with(|| KindAccumulator::new(span.kind));
            kind_acc.total_spans += 1;
            match span.endpoint_status {
                EndpointStatus::Complete => {
                    complete_spans += 1;
                    kind_acc.complete_spans += 1;
                    if let (Some(start), Some(end), Some(duration)) =
                        (span.started_ns, span.completed_ns, span.duration_ns)
                    {
                        let interval = (start, end.max(start));
                        all_intervals.push(interval);
                        kind_acc.intervals.push(interval);
                        total_sum_ns = total_sum_ns.saturating_add(duration);
                        kind_acc.sum_duration_ns = kind_acc.sum_duration_ns.saturating_add(duration);
                    }
                }
                EndpointStatus::MissingStart => {
                    missing_start_spans += 1;
                    kind_acc.missing_start_spans += 1;
                }
                EndpointStatus::MissingEnd => {
                    missing_end_spans += 1;
                    kind_acc.missing_end_spans += 1;
                }
                EndpointStatus::MissingBoth => {
                    missing_both_spans += 1;
                    kind_acc.missing_both_spans += 1;
                }
            }
            if let Some(c2c) = span.cancel_to_complete_ns {
                kind_acc.max_cancel_to_complete_ns = Some(
                    kind_acc
                        .max_cancel_to_complete_ns
                        .map_or(c2c, |cur| cur.max(c2c)),
                );
            }
            spans.push(span);
        }

        let by_kind = per_kind
            .into_values()
            .map(KindAccumulator::finish)
            .collect();

        Self {
            total_spans: spans.len(),
            complete_spans,
            incomplete_spans: missing_start_spans + missing_end_spans + missing_both_spans,
            missing_start_spans,
            missing_end_spans,
            missing_both_spans,
            sum_duration_ns: total_sum_ns,
            union_duration_ns: union_intervals_ns(&mut all_intervals),
            spans,
            by_kind,
        }
    }
}

struct SpanAccumulator {
    span_id: u64,
    kind: LifecycleSpanKind,
    started_ns: Option<u64>,
    cancel_requested_ns: Option<u64>,
    completed_ns: Option<u64>,
    parent_span_id: Option<u64>,
    cause: Option<SpanCause>,
    session_id: Option<String>,
    subagent_id: Option<String>,
    epoch: Option<u64>,
    turn: Option<u64>,
    round: Option<u64>,
    attempt: Option<u32>,
    call_id: Option<String>,
    tool_name: Option<String>,
    hook_name: Option<String>,
    outcome: Option<LifecycleSpanOutcome>,
    reason: Option<String>,
}

impl SpanAccumulator {
    fn new(first: &LifecycleSpan) -> Self {
        Self {
            span_id: first.span_id,
            kind: first.kind,
            started_ns: None,
            cancel_requested_ns: None,
            completed_ns: None,
            parent_span_id: first.parent_span_id,
            cause: first.cause.clone(),
            session_id: first.session_id.clone(),
            subagent_id: first.subagent_id.clone(),
            epoch: first.epoch,
            turn: first.turn,
            round: first.round,
            attempt: first.attempt,
            call_id: first.call_id.clone(),
            tool_name: first.tool_name.clone(),
            hook_name: first.hook_name.clone(),
            outcome: first.outcome,
            reason: first.reason.clone(),
        }
    }

    fn record(&mut self, event: &LifecycleSpan) {
        match event.phase {
            LifecycleEventPhase::Started => {
                self.started_ns = Some(
                    self.started_ns
                        .map_or(event.monotonic_ns, |cur| cur.min(event.monotonic_ns)),
                );
            }
            LifecycleEventPhase::CancelRequested => {
                self.cancel_requested_ns = Some(
                    self.cancel_requested_ns
                        .map_or(event.monotonic_ns, |cur| cur.min(event.monotonic_ns)),
                );
            }
            LifecycleEventPhase::Completed => {
                self.completed_ns = Some(
                    self.completed_ns
                        .map_or(event.monotonic_ns, |cur| cur.max(event.monotonic_ns)),
                );
            }
        }
        if self.parent_span_id.is_none() {
            self.parent_span_id = event.parent_span_id;
        }
        if self.cause.is_none() {
            self.cause = event.cause.clone();
        }
        if self.session_id.is_none() {
            self.session_id = event.session_id.clone();
        }
        if self.subagent_id.is_none() {
            self.subagent_id = event.subagent_id.clone();
        }
        if self.epoch.is_none() {
            self.epoch = event.epoch;
        }
        if self.turn.is_none() {
            self.turn = event.turn;
        }
        if self.round.is_none() {
            self.round = event.round;
        }
        if self.attempt.is_none() {
            self.attempt = event.attempt;
        }
        if self.call_id.is_none() {
            self.call_id = event.call_id.clone();
        }
        if self.tool_name.is_none() {
            self.tool_name = event.tool_name.clone();
        }
        if self.hook_name.is_none() {
            self.hook_name = event.hook_name.clone();
        }
        if event.outcome.is_some() {
            self.outcome = event.outcome;
        }
        if event.reason.is_some() {
            self.reason = event.reason.clone();
        }
    }

    fn finish(self) -> ReconstructedSpan {
        let endpoint_status = match (self.started_ns, self.completed_ns) {
            (Some(_), Some(_)) => EndpointStatus::Complete,
            (None, Some(_)) => EndpointStatus::MissingStart,
            (Some(_), None) => EndpointStatus::MissingEnd,
            (None, None) => EndpointStatus::MissingBoth,
        };
        let duration_ns = self
            .started_ns
            .zip(self.completed_ns)
            .map(|(start, end)| end.saturating_sub(start));
        let cancel_to_complete_ns = self
            .cancel_requested_ns
            .zip(self.completed_ns)
            .map(|(cancel, end)| end.saturating_sub(cancel));
        ReconstructedSpan {
            span_id: self.span_id,
            kind: self.kind,
            endpoint_status,
            started_ns: self.started_ns,
            cancel_requested_ns: self.cancel_requested_ns,
            completed_ns: self.completed_ns,
            duration_ns,
            cancel_to_complete_ns,
            parent_span_id: self.parent_span_id,
            cause: self.cause,
            session_id: self.session_id,
            subagent_id: self.subagent_id,
            epoch: self.epoch,
            turn: self.turn,
            round: self.round,
            attempt: self.attempt,
            call_id: self.call_id,
            tool_name: self.tool_name,
            hook_name: self.hook_name,
            outcome: self.outcome,
            reason: self.reason,
        }
    }
}

struct KindAccumulator {
    kind: LifecycleSpanKind,
    total_spans: usize,
    complete_spans: usize,
    missing_start_spans: usize,
    missing_end_spans: usize,
    missing_both_spans: usize,
    sum_duration_ns: u64,
    intervals: Vec<(u64, u64)>,
    max_cancel_to_complete_ns: Option<u64>,
}

impl KindAccumulator {
    fn new(kind: LifecycleSpanKind) -> Self {
        Self {
            kind,
            total_spans: 0,
            complete_spans: 0,
            missing_start_spans: 0,
            missing_end_spans: 0,
            missing_both_spans: 0,
            sum_duration_ns: 0,
            intervals: Vec::new(),
            max_cancel_to_complete_ns: None,
        }
    }

    fn finish(mut self) -> KindSummary {
        let union_duration_ns = union_intervals_ns(&mut self.intervals);
        KindSummary {
            kind: self.kind,
            total_spans: self.total_spans,
            complete_spans: self.complete_spans,
            missing_start_spans: self.missing_start_spans,
            missing_end_spans: self.missing_end_spans,
            missing_both_spans: self.missing_both_spans,
            sum_duration_ns: self.sum_duration_ns,
            union_duration_ns,
            max_cancel_to_complete_ns: self.max_cancel_to_complete_ns,
        }
    }
}

fn union_intervals_ns(intervals: &mut [(u64, u64)]) -> u64 {
    if intervals.is_empty() {
        return 0;
    }
    intervals.sort_unstable();
    let mut total = 0u64;
    let mut cur_start = intervals[0].0;
    let mut cur_end = intervals[0].1;
    for &(start, end) in intervals.iter().skip(1) {
        if start <= cur_end {
            cur_end = cur_end.max(end);
        } else {
            total = total.saturating_add(cur_end.saturating_sub(cur_start));
            cur_start = start;
            cur_end = end;
        }
    }
    total.saturating_add(cur_end.saturating_sub(cur_start))
}
