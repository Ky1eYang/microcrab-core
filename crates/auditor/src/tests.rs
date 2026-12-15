//! Contract tests exercise dynamic dispatch and lane separation without Session.
use crate::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

struct Intervention {
    seen: Mutex<Vec<Moment>>,
    sink: ChannelAuditor,
}
impl Auditor for Intervention {
    fn is_enabled(&self) -> bool {
        self.sink.is_enabled()
    }
    fn publish(&self, moment: Moment, body: AuditBody) {
        self.sink.publish(moment, body);
    }
    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        Box::pin(async move {
            self.seen.lock().unwrap().push(moment);
            assert_eq!(context.variables.get("sample"), None);
            Ok(Injection {
                variables: VariablesChange {
                    set: serde_json::Map::from_iter([("sample".into(), json!(1))]),
                    remove: vec![],
                    ..Default::default()
                },
                request_body: context.request_body.map(|_| "replacement".into()),
                ..Default::default()
            })
        })
    }
}

#[tokio::test]
async fn dyn_auditor_intervention_is_separate_from_nonblocking_observation() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let concrete = Arc::new(Intervention {
        seen: Mutex::new(vec![]),
        sink: ChannelAuditor::from_sender(tx),
    });
    let auditor: Arc<dyn Auditor> = concrete.clone();
    let injection = auditor
        .intervene(
            Moment::RequestPrepared,
            HookContext {
                epoch: 0,
                subagent: None,
                turn: Some(1),
                round: Some(1),
                call_id: Some("call".into()),
                request_body: Some("authored"),
                max_request_bytes: None,
                variables: &EmptyVariableView,
                payload: HookPayload::None,
            },
        )
        .await
        .unwrap();
    assert_eq!(injection.request_body.as_deref(), Some("replacement"));
    assert_eq!(injection.variables.set["sample"], json!(1));
    assert!(rx.try_recv().is_err());
    auditor.publish(
        Moment::RequestPrepared,
        AuditBody {
            call_id: Some("call".into()),
            sent_request: Some("replacement".into()),
            ..Default::default()
        },
    );
    let record = rx.try_recv().unwrap();
    let value = serde_json::to_value(record).unwrap();
    assert_eq!(value["sent_request"], "replacement");
    assert!(value.get("request").is_none());
    assert!(value.get("authored_request").is_none());
    assert!(!value.to_string().contains("authored"));
    auditor.flush().await.unwrap();
    drop(rx);
    auditor.publish(Moment::ToolResult, AuditBody::default());
    assert_eq!(
        *concrete.seen.lock().unwrap(),
        vec![Moment::RequestPrepared]
    );
}

#[test]
fn restored_same_epoch_restarts_request_diff_baseline() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let sink = ChannelAuditor::from_sender(tx);
    sink.publish(
        Moment::RequestPrepared,
        AuditBody {
            epoch: 4,
            sent_request: Some("{\"value\":1}".into()),
            ..Default::default()
        },
    );
    rx.try_recv().unwrap();
    sink.publish(
        Moment::SessionRestored,
        AuditBody {
            epoch: 4,
            ..Default::default()
        },
    );
    rx.try_recv().unwrap();
    sink.publish(
        Moment::RequestPrepared,
        AuditBody {
            epoch: 4,
            sent_request: Some("{\"value\":2}".into()),
            ..Default::default()
        },
    );
    let patch = rx.try_recv().unwrap().request_diff.unwrap();
    assert!(!patch.contains("-1"));
    assert!(patch.contains("+2"));
}

fn span_event(
    span_id: u64,
    kind: LifecycleSpanKind,
    phase: LifecycleEventPhase,
    monotonic_ns: u64,
    outcome: Option<LifecycleSpanOutcome>,
) -> LifecycleSpan {
    let mut span = LifecycleSpan::new(span_id, kind, phase);
    span.monotonic_ns = monotonic_ns;
    span.outcome = outcome;
    span
}

#[test]
fn timeline_summary_distinguishes_union_vs_sum_and_missing_endpoints_and_cancel_latency() {
    let events = vec![
        span_event(
            1,
            LifecycleSpanKind::ToolInvocation,
            LifecycleEventPhase::Started,
            100,
            None,
        ),
        span_event(
            2,
            LifecycleSpanKind::ToolInvocation,
            LifecycleEventPhase::Started,
            200,
            None,
        ),
        span_event(
            1,
            LifecycleSpanKind::ToolInvocation,
            LifecycleEventPhase::Completed,
            300,
            Some(LifecycleSpanOutcome::Ok),
        ),
        span_event(
            2,
            LifecycleSpanKind::ToolInvocation,
            LifecycleEventPhase::Completed,
            450,
            Some(LifecycleSpanOutcome::Ok),
        ),
        span_event(
            3,
            LifecycleSpanKind::LifecycleCallback,
            LifecycleEventPhase::Started,
            500,
            None,
        ),
        span_event(
            3,
            LifecycleSpanKind::LifecycleCallback,
            LifecycleEventPhase::CancelRequested,
            520,
            None,
        ),
        span_event(
            3,
            LifecycleSpanKind::LifecycleCallback,
            LifecycleEventPhase::Completed,
            600,
            Some(LifecycleSpanOutcome::Cancelled),
        ),
        span_event(
            4,
            LifecycleSpanKind::RoundHook,
            LifecycleEventPhase::Started,
            700,
            None,
        ),
        span_event(
            5,
            LifecycleSpanKind::RoundAttempt,
            LifecycleEventPhase::Completed,
            800,
            Some(LifecycleSpanOutcome::Error),
        ),
    ];

    let summary = TimelineSummary::from_spans(&events);
    assert_eq!(summary.total_spans, 5);
    assert_eq!(summary.complete_spans, 3);
    assert_eq!(summary.incomplete_spans, 2);
    assert_eq!(summary.missing_end_spans, 1);
    assert_eq!(summary.missing_start_spans, 1);
    assert_eq!(summary.missing_both_spans, 0);

    let tools = summary.kind(LifecycleSpanKind::ToolInvocation).unwrap();
    assert_eq!(tools.complete_spans, 2);
    assert_eq!(tools.sum_duration_ns, 450);
    assert_eq!(tools.union_duration_ns, 350);

    let callback = summary.span(3).unwrap();
    assert_eq!(callback.endpoint_status, EndpointStatus::Complete);
    assert_eq!(callback.duration_ns, Some(100));
    assert_eq!(callback.cancel_to_complete_ns, Some(80));
    assert_eq!(callback.outcome, Some(LifecycleSpanOutcome::Cancelled));

    assert_eq!(
        summary.span(4).unwrap().endpoint_status,
        EndpointStatus::MissingEnd
    );
    assert_eq!(
        summary.span(5).unwrap().endpoint_status,
        EndpointStatus::MissingStart
    );
}

#[test]
fn lifecycle_collector_tracks_peak_dropped_full_and_disconnected_separately() {
    let (collector, mut rx) = LifecycleCollector::new(2);
    assert!(collector.observes_lifecycle());
    for id in 1..=3 {
        collector.emit(span_event(
            id,
            LifecycleSpanKind::Resolve,
            LifecycleEventPhase::Started,
            id * 10,
            None,
        ));
    }
    let m1 = collector.metrics();
    assert_eq!(m1.capacity, 2);
    assert_eq!(m1.accepted, 2);
    assert_eq!(m1.dropped_full, 1);
    assert_eq!(m1.dropped_disconnected, 0);
    assert_eq!(m1.current_in_flight, 2);
    assert_eq!(m1.peak_in_flight, 2);

    let drained = rx.drain();
    assert_eq!(drained.len(), 2);
    let m2 = collector.metrics();
    assert_eq!(m2.current_in_flight, 0);
    assert_eq!(m2.peak_in_flight, 2);

    drop(rx);
    for id in 4..=5 {
        collector.emit(span_event(
            id,
            LifecycleSpanKind::Resolve,
            LifecycleEventPhase::Completed,
            id * 10,
            Some(LifecycleSpanOutcome::Ok),
        ));
    }
    let m3 = collector.metrics();
    assert_eq!(m3.dropped_full, 1);
    assert_eq!(m3.dropped_disconnected, 2);

    collector.set_enabled(false);
    assert!(!collector.observes_lifecycle());
}

#[tokio::test]
async fn observing_auditor_isolates_stalled_collector_and_preserves_intervention_and_records() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let concrete = Arc::new(Intervention {
        seen: Mutex::new(vec![]),
        sink: ChannelAuditor::from_sender(tx),
    });
    let (collector, _stalled_rx) = LifecycleCollector::new(1);
    let observing = Arc::new(ObservingAuditor::new(concrete.clone(), collector.clone()));
    let auditor: Arc<dyn Auditor> = observing.clone();

    assert!(auditor.is_enabled());
    assert!(auditor.observes_lifecycle());

    // Saturate the bounded sidecar channel while keeping `_stalled_rx` unpolled.
    for id in 1..=10 {
        auditor.publish_lifecycle(span_event(
            id,
            LifecycleSpanKind::Turn,
            LifecycleEventPhase::Started,
            id * 100,
            None,
        ));
    }
    let metrics = collector.metrics();
    assert_eq!(metrics.accepted, 1);
    assert_eq!(metrics.dropped_full, 9);
    assert_eq!(metrics.dropped_disconnected, 0);

    let injection = auditor
        .intervene(
            Moment::RequestPrepared,
            HookContext {
                epoch: 0,
                subagent: None,
                turn: Some(1),
                round: Some(1),
                call_id: Some("call".into()),
                request_body: Some("authored"),
                max_request_bytes: None,
                variables: &EmptyVariableView,
                payload: HookPayload::None,
            },
        )
        .await
        .unwrap();
    assert_eq!(injection.request_body.as_deref(), Some("replacement"));

    auditor.publish(
        Moment::RequestPrepared,
        AuditBody {
            call_id: Some("call".into()),
            sent_request: Some("replacement".into()),
            ..Default::default()
        },
    );
    let record = rx.try_recv().unwrap();
    assert_eq!(record.sent_request.as_deref(), Some("replacement"));
    auditor.flush().await.unwrap();
}
