//! Payload-free lifecycle span emitters and Session-boundary correlation guards.

use crate::Error;
use microcrab_auditor::{
    Auditor, LifecycleEventPhase, LifecycleSpan, LifecycleSpanKind, LifecycleSpanOutcome,
    SpanCause, next_span_id,
};
use std::sync::Arc;

/// Sink abstraction allowing borrowed `&dyn Auditor` and owned `Arc<dyn Auditor>`
/// guards to share one non-blocking emission path.
pub(crate) trait ObservationSink {
    fn observes_lifecycle(&self) -> bool;
    fn publish_lifecycle(&self, span: LifecycleSpan);
}

impl<A: Auditor + ?Sized> ObservationSink for &A {
    fn observes_lifecycle(&self) -> bool {
        (*self).observes_lifecycle()
    }

    fn publish_lifecycle(&self, span: LifecycleSpan) {
        (*self).publish_lifecycle(span);
    }
}

impl<A: Auditor + ?Sized> ObservationSink for Arc<A> {
    fn observes_lifecycle(&self) -> bool {
        self.as_ref().observes_lifecycle()
    }

    fn publish_lifecycle(&self, span: LifecycleSpan) {
        self.as_ref().publish_lifecycle(span);
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SpanMeta {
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
}

/// Correlation anchor carried by queued wake entries outside Inbox locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WakeSpanAnchor {
    pub span_id: u64,
    pub epoch: u64,
    pub origin_turn_id: u64,
}

fn build_span(
    span_id: u64,
    kind: LifecycleSpanKind,
    phase: LifecycleEventPhase,
    meta: &SpanMeta,
    outcome: Option<LifecycleSpanOutcome>,
    reason: Option<String>,
) -> LifecycleSpan {
    let mut span = LifecycleSpan::new(span_id, kind, phase);
    span.parent_span_id = meta.parent_span_id;
    span.cause = meta.cause.clone();
    span.session_id = meta.session_id.clone();
    span.subagent_id = meta.subagent_id.clone();
    span.epoch = meta.epoch;
    span.turn = meta.turn;
    span.round = meta.round;
    span.attempt = meta.attempt;
    span.call_id = meta.call_id.clone();
    span.tool_name = meta.tool_name.clone();
    span.hook_name = meta.hook_name.clone();
    span.outcome = outcome;
    span.reason = reason;
    span
}

/// RAII span guard that skips all clock reads and allocations unless observation is enabled.
pub(crate) struct LifecycleSpanGuard<S: ObservationSink> {
    sink: Option<S>,
    span_id: u64,
    kind: LifecycleSpanKind,
    meta: SpanMeta,
    cancel_emitted: bool,
    finished: bool,
}

impl<S: ObservationSink> LifecycleSpanGuard<S> {
    pub(crate) fn start(
        sink: S,
        kind: LifecycleSpanKind,
        build_meta: impl FnOnce() -> SpanMeta,
    ) -> Self {
        if !sink.observes_lifecycle() {
            return Self {
                sink: None,
                span_id: 0,
                kind,
                meta: SpanMeta::default(),
                cancel_emitted: false,
                finished: true,
            };
        }
        let span_id = next_span_id();
        let meta = build_meta();
        let span = build_span(
            span_id,
            kind,
            LifecycleEventPhase::Started,
            &meta,
            None,
            None,
        );
        sink.publish_lifecycle(span);
        Self {
            sink: Some(sink),
            span_id,
            kind,
            meta,
            cancel_emitted: false,
            finished: false,
        }
    }

    pub(crate) fn span_id(&self) -> Option<u64> {
        self.sink.as_ref().map(|_| self.span_id)
    }

    pub(crate) fn set_turn(&mut self, turn: Option<u64>) {
        if self.sink.is_some() {
            self.meta.turn = turn;
        }
    }

    pub(crate) fn set_epoch(&mut self, epoch: Option<u64>) {
        if self.sink.is_some() {
            self.meta.epoch = epoch;
        }
    }

    pub(crate) fn request_cancel(&mut self, reason: Option<&str>) {
        let Some(sink) = &self.sink else {
            return;
        };
        if self.finished || self.cancel_emitted {
            return;
        }
        self.cancel_emitted = true;
        sink.publish_lifecycle(build_span(
            self.span_id,
            self.kind,
            LifecycleEventPhase::CancelRequested,
            &self.meta,
            None,
            reason.map(str::to_owned),
        ));
    }

    pub(crate) fn complete(mut self, outcome: LifecycleSpanOutcome, reason: Option<&str>) {
        self.emit_complete(outcome, reason);
    }

    pub(crate) fn finish_error(&mut self, error: &Error) {
        if self.sink.is_none() || self.finished {
            return;
        }
        let (outcome, reason) = outcome_from_error(error);
        if outcome == LifecycleSpanOutcome::Cancelled && !self.cancel_emitted {
            self.request_cancel(Some(reason));
        }
        self.emit_complete(outcome, Some(reason));
    }

    pub(crate) fn finish_result<T>(&mut self, result: &Result<T, Error>) {
        if self.sink.is_none() || self.finished {
            return;
        }
        match result {
            Ok(_) => self.emit_complete(LifecycleSpanOutcome::Ok, None),
            Err(error) => self.finish_error(error),
        }
    }

    fn emit_complete(&mut self, outcome: LifecycleSpanOutcome, reason: Option<&str>) {
        if self.finished {
            return;
        }
        self.finished = true;
        let Some(sink) = self.sink.take() else {
            return;
        };
        sink.publish_lifecycle(build_span(
            self.span_id,
            self.kind,
            LifecycleEventPhase::Completed,
            &self.meta,
            Some(outcome),
            reason.map(str::to_owned),
        ));
    }
}

impl<S: ObservationSink> Drop for LifecycleSpanGuard<S> {
    fn drop(&mut self) {
        if !self.finished && self.sink.is_some() {
            let outcome = if std::thread::panicking() {
                LifecycleSpanOutcome::Error
            } else {
                LifecycleSpanOutcome::Cancelled
            };
            let reason = if outcome == LifecycleSpanOutcome::Error {
                "panicked"
            } else {
                "dropped"
            };
            self.emit_complete(outcome, Some(reason));
        }
    }
}

/// Emits a `WakeDelivery::Started` span outside any Inbox lock once staged.
pub(crate) fn emit_wake_started(
    auditor: &dyn Auditor,
    anchor: WakeSpanAnchor,
    session_id: &str,
    subagent_id: Option<&str>,
    operation_id: &str,
) {
    if !auditor.observes_lifecycle() {
        return;
    }
    let meta = SpanMeta {
        session_id: Some(session_id.to_owned()),
        subagent_id: subagent_id.map(str::to_owned),
        epoch: Some(anchor.epoch),
        turn: Some(anchor.origin_turn_id),
        call_id: Some(operation_id.to_owned()),
        ..Default::default()
    };
    auditor.publish_lifecycle(build_span(
        anchor.span_id,
        LifecycleSpanKind::WakeDelivery,
        LifecycleEventPhase::Started,
        &meta,
        None,
        None,
    ));
}

/// Finishes a staged `WakeDelivery` span cleanly outside any Inbox lock.
pub(crate) fn complete_wake_delivery(
    auditor: &dyn Auditor,
    anchor: WakeSpanAnchor,
    session_id: &str,
    subagent_id: Option<&str>,
    delivered_turn_id: Option<u64>,
    outcome: LifecycleSpanOutcome,
    reason: Option<&str>,
) {
    if !auditor.observes_lifecycle() {
        return;
    }
    let meta = SpanMeta {
        session_id: Some(session_id.to_owned()),
        subagent_id: subagent_id.map(str::to_owned),
        epoch: Some(anchor.epoch),
        turn: delivered_turn_id.or(Some(anchor.origin_turn_id)),
        ..Default::default()
    };
    if outcome == LifecycleSpanOutcome::Cancelled {
        auditor.publish_lifecycle(build_span(
            anchor.span_id,
            LifecycleSpanKind::WakeDelivery,
            LifecycleEventPhase::CancelRequested,
            &meta,
            None,
            reason.map(str::to_owned),
        ));
    }
    auditor.publish_lifecycle(build_span(
        anchor.span_id,
        LifecycleSpanKind::WakeDelivery,
        LifecycleEventPhase::Completed,
        &meta,
        Some(outcome),
        reason.map(str::to_owned),
    ));
}

/// Emits a `WakeDelivery::Completed(Skipped)` span when post-settlement veto logic rejects a wake.
pub(crate) fn emit_wake_vetoed(
    auditor: &dyn Auditor,
    session_id: &str,
    subagent_id: Option<&str>,
    epoch_id: u64,
    turn_id: u64,
    operation_id: &str,
    reason: &str,
) {
    if !auditor.observes_lifecycle() {
        return;
    }
    let meta = SpanMeta {
        session_id: Some(session_id.to_owned()),
        subagent_id: subagent_id.map(str::to_owned),
        epoch: Some(epoch_id),
        turn: Some(turn_id),
        call_id: Some(operation_id.to_owned()),
        ..Default::default()
    };
    auditor.publish_lifecycle(build_span(
        next_span_id(),
        LifecycleSpanKind::WakeDelivery,
        LifecycleEventPhase::Completed,
        &meta,
        Some(LifecycleSpanOutcome::Skipped),
        Some(reason.to_owned()),
    ));
}

pub(crate) fn outcome_from_error(error: &Error) -> (LifecycleSpanOutcome, &'static str) {
    match error {
        Error::Cancelled => (LifecycleSpanOutcome::Cancelled, "cancelled"),
        Error::ExecutionInterrupted => (LifecycleSpanOutcome::Cancelled, "execution_interrupted"),
        Error::Closed => (LifecycleSpanOutcome::Cancelled, "closed"),
        Error::Busy => (LifecycleSpanOutcome::Error, "busy"),
        Error::PendingInput(_) => (LifecycleSpanOutcome::Error, "pending_input"),
        Error::Config(_) => (LifecycleSpanOutcome::Error, "config"),
        Error::IncompatibleModelCatalog | Error::ModelCatalogContinuationMismatch => {
            (LifecycleSpanOutcome::Error, "catalog_mismatch")
        }
        Error::StateObservationConflict | Error::VariableConflict => {
            (LifecycleSpanOutcome::Error, "conflict")
        }
        Error::VariableForbidden(_) | Error::Denied(_) => (LifecycleSpanOutcome::Error, "denied"),
        Error::Limit(_) => (LifecycleSpanOutcome::Error, "limit"),
        Error::ProviderStatus { .. }
        | Error::Transport
        | Error::TransportFailure(_)
        | Error::ProviderTimeout
        | Error::ProviderIdleTimeout(_)
        | Error::Provider(_)
        | Error::Protocol(_) => (LifecycleSpanOutcome::Error, "provider"),
        Error::Diagnostic(_) | Error::ToolFailure(_) | Error::Tool(_) => {
            (LifecycleSpanOutcome::Error, "tool")
        }
        Error::Lifecycle(_) => (LifecycleSpanOutcome::Error, "lifecycle"),
        Error::Audit(_) => (LifecycleSpanOutcome::Error, "audit"),
        Error::Wasm(_) => (LifecycleSpanOutcome::Error, "wasm"),
        Error::Reference(_) => (LifecycleSpanOutcome::Error, "reference"),
        Error::ExpiredResult(_) => (LifecycleSpanOutcome::Error, "result_expired"),
        Error::Io(_) => (LifecycleSpanOutcome::Error, "io"),
        Error::Json(_) => (LifecycleSpanOutcome::Error, "json"),
    }
}
