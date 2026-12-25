//! Lock-free control-plane model primitives (`decision` System 1 and `generate` System 2).
//! Calls never hold Session/Context locks across `.await`, never advertise tools, and never
//! mutate main `ConversationHistory` (`Context`).

mod audit;
mod model;
pub use model::{DecisionModel, Model, ModelIdentity, ModelProtocol, ModelRoles, SessionModels};

use crate::Error;
use crate::observation::lifecycle::{LifecycleSpanGuard, SpanMeta};
use crate::utils::cancel::CancelOnDrop;
use microcrab_auditor::{
    AuditBody, AuditOutcome, Auditor, LifecycleSpanKind, Moment, VariableView,
};
use microcrab_decision_transport::generated::{
    GENERATED_DECISION_SYSTEM_PROMPT_V1, decode_generated_response, encode_generated_prompt,
};
pub use microcrab_decision_transport::{
    ChoiceOption, DecisionAnswer, DecisionBackendKind, DecisionClient, DecisionConfig,
    DecisionError, DecisionInput, DecisionMessage, DecisionQuestion, DecisionRequest,
    DecisionResponse, DecisionUsage, ScoreLevel,
};
use microcrab_generate_transport::{Client, Content, ContentItem};
use microcrab_protocol::{ErrorReason, HookPayload, InputPart, Usage};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const DEFAULT_CONTROL_SYSTEM: &str = "Control-plane assistant";
static NEXT_CONTROL_CALL_ID: AtomicU64 = AtomicU64::new(1);

/// Request for an isolated, tool-less System 2 control-plane generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlGenerateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Result from an isolated control-plane System 2 generation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlGenerateResponse {
    pub content: String,
    pub usage: Usage,
    pub elapsed_ms: u64,
}

/// Detached variable snapshot passed to Auditor hooks during control-plane generation.
pub(crate) struct ControlVariables {
    pub visible: Value,
    pub all: Value,
}

/// Issue-time snapshot for `Session::decision` / `EmbedSession::decision` (bound before first `.poll()`).
pub enum PreparedControlDecision {
    Native {
        client: std::sync::Arc<dyn DecisionClient>,
        model_hint: Option<String>,
        session_id: String,
        epoch: u64,
    },
    Generated {
        client: std::sync::Arc<dyn Client>,
        model_hint: Option<String>,
        model_max_output_tokens: Option<u32>,
        variables_visible: Value,
        variables_all: Value,
        session_id: String,
        epoch: u64,
        max_bytes: usize,
        default_max_output_tokens: u32,
    },
}

/// Issue-time snapshot for `Session::generate` / `EmbedSession::generate` (bound before first `.poll()`).
pub struct PreparedControlGenerate {
    pub(crate) client: std::sync::Arc<dyn Client>,
    pub(crate) model_max_output_tokens: Option<u32>,
    pub(crate) variables_visible: Value,
    pub(crate) variables_all: Value,
    pub(crate) session_id: String,
    pub(crate) epoch: u64,
    pub(crate) max_bytes: usize,
    pub(crate) default_max_output_tokens: u32,
    pub(crate) request: ControlGenerateRequest,
}

fn effective_output_cap(
    session_cap: u32,
    model_cap: Option<u32>,
    requested: Option<u32>,
) -> Result<u32, Error> {
    if requested == Some(0) || model_cap == Some(0) {
        return Err(Error::config("max_output_tokens must be positive"));
    }
    let mut cap = session_cap.max(1);
    if let Some(m) = model_cap {
        cap = cap.min(m);
    }
    if let Some(r) = requested {
        cap = cap.min(r);
    }
    Ok(cap.max(1))
}

impl VariableView for ControlVariables {
    fn get(&self, name: &str) -> Option<Value> {
        self.visible.get(name).cloned()
    }

    fn get_all(&self, name: &str) -> Option<Value> {
        self.all.get(name).cloned()
    }
}

pub(crate) fn map_decision_error(err: DecisionError) -> Error {
    match err {
        DecisionError::Cancelled => Error::Cancelled,
        DecisionError::Timeout => Error::ProviderTimeout,
        DecisionError::Config(reason) => Error::Config(reason),
        DecisionError::RequestTooLarge { .. } => {
            Error::TransportFailure(ErrorReason::with_private(
                "decision request exceeds maximum byte budget",
                err.to_string(),
            ))
        }
        DecisionError::HttpStatus { status, .. } => Error::ProviderStatus {
            status,
            detail: None,
        },
        DecisionError::Protocol(reason)
        | DecisionError::Transport(reason)
        | DecisionError::Refusal(reason) => Error::TransportFailure(reason),
        DecisionError::Json(source) => Error::Json(source),
    }
}

fn protocol_usage_from_decision(usage: Option<&DecisionUsage>) -> Usage {
    Usage {
        input_tokens: usage.and_then(|u| u.input_tokens),
        output_tokens: usage.and_then(|u| u.output_tokens),
        total_tokens: usage.and_then(|u| u.total_tokens),
        cache_read_tokens: usage.and_then(|u| u.cached_tokens),
        samples: 1,
        ..Usage::default()
    }
}

fn decision_usage_from_protocol(usage: &Usage) -> Option<DecisionUsage> {
    if usage.input_tokens.is_none()
        && usage.output_tokens.is_none()
        && usage.cache_read_tokens.is_none()
    {
        return None;
    }
    let total_tokens = match (usage.input_tokens, usage.output_tokens) {
        (Some(input), Some(output)) => input.checked_add(output),
        _ => None,
    };
    Some(DecisionUsage {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        total_tokens,
        cached_tokens: usage.cache_read_tokens,
    })
}

fn publish_control_round_usage(
    auditor: &dyn Auditor,
    epoch: u64,
    call_id: String,
    usage: Usage,
    decision: Option<microcrab_auditor::DecisionAudit>,
) {
    if !auditor.is_enabled() {
        return;
    }
    auditor.publish(
        Moment::RoundCompleted,
        AuditBody {
            epoch,
            subagent: Some(microcrab_auditor::CONTROL_PLANE_SUBAGENT.into()),
            call_id: Some(call_id),
            decision,
            payload: HookPayload::RoundCompleted {
                response: None,
                status: None,
                usage: Some(usage.clone()),
            },
            outcome: Some(AuditOutcome::Accepted),
            usage: Some(usage),
            ..Default::default()
        },
    );
}

/// A producer can attach a synchronous observation scope to a terminal audit.
/// Only the factory travels with a deferred attempt. The guard lives on the
/// publishing thread, including on cancellation, and never crosses an await.
#[derive(Clone)]
pub struct TerminalObservation {
    #[allow(clippy::type_complexity)]
    enter: std::sync::Arc<dyn Fn(&AuditBody) -> Box<dyn std::any::Any> + Send + Sync>,
}

tokio::task_local! {
    static TERMINAL_OBSERVER: TerminalObservation;
}

impl TerminalObservation {
    pub fn new<G: 'static>(enter: impl Fn(&AuditBody) -> G + Send + Sync + 'static) -> Self {
        Self {
            enter: std::sync::Arc::new(move |body| Box::new(enter(body))),
        }
    }

    /// Forward one Generate terminal. Generated decisions can defer this
    /// observation until decoding has settled the actual outcome.
    pub fn publish(self, body: AuditBody, forward: impl FnOnce(AuditBody)) {
        let _guard = (self.enter)(&body);
        TERMINAL_OBSERVER.sync_scope(self, || forward(body));
    }

    /// Bind native dispatch to the issued route, even if the caller later
    /// drops the evaluation future or finishes it on another worker.
    pub async fn scope<F: std::future::Future>(self, task: F) -> F::Output {
        TERMINAL_OBSERVER.scope(self, task).await
    }
}

struct TrackedTerminal {
    body: AuditBody,
    observer: Option<TerminalObservation>,
}

impl TrackedTerminal {
    fn new(body: AuditBody) -> Self {
        Self {
            body,
            observer: TERMINAL_OBSERVER.try_with(Clone::clone).ok(),
        }
    }

    fn publish(self, auditor: &dyn Auditor) {
        let _guard = self.observer.map(|observer| (observer.enter)(&self.body));
        auditor.publish(Moment::RoundCompleted, self.body);
    }
}

struct RoundCompletedTracker<'a> {
    inner: &'a dyn Auditor,
    round_completed_published: AtomicBool,
    decision: microcrab_auditor::DecisionAudit,
    terminal: std::sync::Mutex<Option<TrackedTerminal>>,
}

impl<'a> RoundCompletedTracker<'a> {
    fn new(inner: &'a dyn Auditor, request: &DecisionRequest, model: Option<&str>) -> Self {
        Self {
            inner,
            round_completed_published: AtomicBool::new(false),
            decision: audit::metadata(
                microcrab_auditor::DecisionBackend::Generated,
                model,
                request,
            ),
            terminal: std::sync::Mutex::new(None),
        }
    }

    fn finish(&self, result: &Result<DecisionResponse, Error>) {
        let terminal = self
            .terminal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut terminal) = terminal {
            let body = &mut terminal.body;
            // A syntactically valid Generate response may fail Decision decoding.
            if matches!(
                body.outcome,
                Some(AuditOutcome::Accepted | AuditOutcome::Cancelled)
            ) && let Err(err) = result
            {
                body.outcome = Some(match err {
                    Error::Cancelled => AuditOutcome::Cancelled,
                    Error::ProviderTimeout => AuditOutcome::TimedOut,
                    Error::Limit(_) => AuditOutcome::LimitExceeded,
                    _ => AuditOutcome::InvalidResponse,
                });
            }
            terminal.publish(self.inner);
        }
    }

    fn was_published(&self) -> bool {
        self.round_completed_published.load(Ordering::Acquire)
    }
}

impl Drop for RoundCompletedTracker<'_> {
    fn drop(&mut self) {
        self.finish(&Err(Error::Cancelled));
    }
}

impl Auditor for RoundCompletedTracker<'_> {
    fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }

    fn publish(&self, moment: Moment, mut body: AuditBody) {
        if matches!(moment, Moment::RequestPrepared | Moment::RoundCompleted) {
            body.decision = Some(microcrab_auditor::DecisionAudit {
                transport_outcome: body.outcome,
                ..self.decision.clone()
            });
        }
        if moment == Moment::RoundCompleted && body.call_id.is_some() && body.outcome.is_some() {
            self.round_completed_published
                .store(true, Ordering::Release);
            let previous = self
                .terminal
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replace(TrackedTerminal::new(body));
            if let Some(previous) = previous {
                previous.publish(self.inner);
            }
            return;
        }
        self.inner.publish(moment, body);
    }

    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: microcrab_auditor::HookContext<'a>,
    ) -> microcrab_auditor::BoxFuture<
        'a,
        Result<microcrab_auditor::Injection, microcrab_auditor::AuditorError>,
    > {
        self.inner.intervene(moment, context)
    }

    fn flush(
        &self,
    ) -> microcrab_auditor::BoxFuture<'_, Result<(), microcrab_auditor::AuditorError>> {
        self.inner.flush()
    }

    fn settle_terminal(
        &self,
    ) -> microcrab_auditor::BoxFuture<'_, Result<(), microcrab_auditor::AuditorError>> {
        self.inner.settle_terminal()
    }

    fn observes_lifecycle(&self) -> bool {
        self.inner.observes_lifecycle()
    }

    fn publish_lifecycle(&self, span: microcrab_auditor::LifecycleSpan) {
        self.inner.publish_lifecycle(span);
    }
}

/// Execute a strong-typed System 1 `DecisionRequest` without holding any Session locks.
pub(crate) async fn execute_decision(
    client: &dyn DecisionClient,
    model_hint: Option<&str>,
    auditor: &dyn Auditor,
    session_id: &str,
    epoch: u64,
    request: &DecisionRequest,
    cancellation: CancellationToken,
) -> Result<DecisionResponse, Error> {
    request.validate().map_err(map_decision_error)?;
    if cancellation.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let mut span_guard =
        LifecycleSpanGuard::start(auditor, LifecycleSpanKind::ControlModel, || SpanMeta {
            session_id: Some(session_id.to_owned()),
            epoch: Some(epoch),
            hook_name: Some("decision".into()),
            ..Default::default()
        });
    let child = cancellation.child_token();
    let _drop_cancel = CancelOnDrop(child.clone());
    let started = Instant::now();
    let mut attempt = audit::NativeAttempt::new(auditor, epoch, request);
    let result = tokio::select! {
        biased;
        _ = child.cancelled() => {
            span_guard.request_cancel(Some("cancelled"));
            Err(Error::Cancelled)
        }
        res = client.evaluate_observed(request, child.clone(), auditor.is_enabled().then_some(&mut attempt)) => {
            let observed = attempt.finish(&res);
            let mapped = res.map_err(map_decision_error).map(|mut resp| {
                resp.backend.get_or_insert(DecisionBackendKind::Native);
                if resp.model.is_none() {
                    resp.model = model_hint.map(str::to_owned);
                }
                if observed {
                    return resp;
                }
                let call_seq = NEXT_CONTROL_CALL_ID.fetch_add(1, Ordering::Relaxed);
                let mut decision = audit::metadata(
                    microcrab_auditor::DecisionBackend::Native,
                    resp.model.as_deref().or(model_hint),
                    request,
                );
                decision.transport_outcome = Some(AuditOutcome::Accepted);
                publish_control_round_usage(
                    auditor,
                    epoch,
                    format!("decision-{call_seq}"),
                    protocol_usage_from_decision(resp.usage.as_ref()),
                    Some(decision),
                );
                resp
            });
            if matches!(mapped, Err(Error::Cancelled)) {
                span_guard.request_cancel(Some("cancelled"));
            }
            mapped
        }
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    span_guard.finish_result(&result);
    tracing::debug!(
        target: "microcrab_session::control_model",
        transport = "decision",
        elapsed_ms,
        ok = result.is_ok(),
        "control-plane decision completed"
    );
    result
}

/// Execute a strong-typed `DecisionRequest` over an isolated, tool-less Generate call without repair or retries.
#[expect(
    clippy::too_many_arguments,
    reason = "Generated decision receives detached snapshot limits and resolved client without holding Session locks"
)]
pub(crate) async fn execute_generated_decision(
    client: &dyn Client,
    model_hint: Option<&str>,
    model_max_output_tokens: Option<u32>,
    auditor: &dyn Auditor,
    variables: &dyn VariableView,
    session_id: &str,
    epoch: u64,
    max_bytes: usize,
    default_max_output_tokens: u32,
    request: &DecisionRequest,
    cancellation: CancellationToken,
) -> Result<DecisionResponse, Error> {
    let prompt_json = encode_generated_prompt(request).map_err(map_decision_error)?;
    let total_input_bytes = GENERATED_DECISION_SYSTEM_PROMPT_V1
        .len()
        .saturating_add(prompt_json.len());
    crate::budget::check(crate::LimitKind::InputBytes, total_input_bytes, max_bytes)?;
    let max_output_tokens =
        effective_output_cap(default_max_output_tokens, model_max_output_tokens, None)?;
    if cancellation.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let content = Content {
        epoch,
        subagent: Some(microcrab_auditor::CONTROL_PLANE_SUBAGENT.into()),
        system: GENERATED_DECISION_SYSTEM_PROMPT_V1.to_owned(),
        items: vec![ContentItem::User {
            parts: vec![InputPart::Text { text: prompt_json }],
            source: None,
            envelope: None,
        }],
        tools: Vec::new(),
        max_output_tokens,
        max_bytes,
        turn_id: None,
        round: None,
    };

    let mut span_guard =
        LifecycleSpanGuard::start(auditor, LifecycleSpanKind::ControlModel, || SpanMeta {
            session_id: Some(session_id.to_owned()),
            epoch: Some(epoch),
            hook_name: Some("decision_generated".into()),
            ..Default::default()
        });
    let child = cancellation.child_token();
    let _drop_cancel = CancelOnDrop(child.clone());
    let started = Instant::now();
    let tracker = RoundCompletedTracker::new(auditor, request, model_hint);
    // Provider transport owns chunk-inactivity timeout_ms; cancellation stops in-flight requests.
    let result = tokio::select! {
        biased;
        _ = child.cancelled() => {
            span_guard.request_cancel(Some("cancelled"));
            Err(Error::Cancelled)
        }
        res = client.complete(&content, &tracker, variables, child.clone()) => match res {
            Ok(response) => {
                if !tracker.was_published() {
                    let call_seq = NEXT_CONTROL_CALL_ID.fetch_add(1, Ordering::Relaxed);
                    let usage = Usage {
                        samples: response.usage.samples.max(1),
                        ..response.usage.clone()
                    };
                    let mut decision = audit::metadata(
                        microcrab_auditor::DecisionBackend::Generated,
                        model_hint,
                        request,
                    );
                    decision.transport_outcome = Some(AuditOutcome::Accepted);
                    publish_control_round_usage(
                        auditor,
                        epoch,
                        format!("decision-gen-{call_seq}"),
                        usage,
                        Some(decision),
                    );
                }
                if !response.tool_calls.is_empty() {
                    Err(Error::tool("generated control-plane decision must not emit tool calls"))
                } else if let Err(limit_err) = crate::budget::check(
                    crate::LimitKind::ProviderResponse,
                    response.content.len(),
                    max_bytes,
                ) {
                    Err(limit_err)
                } else {
                    let usage = decision_usage_from_protocol(&response.usage);
                    decode_generated_response(
                        request,
                        &response.content,
                        model_hint.map(str::to_owned),
                        usage,
                    )
                    .map_err(map_decision_error)
                }
            }
            Err(err) => {
                let mapped: Error = err.into();
                if matches!(mapped, Error::Cancelled) {
                    span_guard.request_cancel(Some("cancelled"));
                }
                Err(mapped)
            }
        },
    };
    tracker.finish(&result);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    span_guard.finish_result(&result);
    tracing::debug!(
        target: "microcrab_session::control_model",
        transport = "decision_generated",
        elapsed_ms,
        ok = result.is_ok(),
        "control-plane generated decision completed"
    );
    result
}

/// Execute an isolated, tool-less System 2 `ControlGenerateRequest` without modifying `Context`.
#[expect(
    clippy::too_many_arguments,
    reason = "Control-plane generate receives explicit detached snapshot facts without holding Session locks"
)]
pub(crate) async fn execute_generate(
    client: &dyn Client,
    model_max_output_tokens: Option<u32>,
    auditor: &dyn Auditor,
    variables: &dyn VariableView,
    session_id: &str,
    epoch: u64,
    max_bytes: usize,
    default_max_output_tokens: u32,
    request: ControlGenerateRequest,
    cancellation: CancellationToken,
) -> Result<ControlGenerateResponse, Error> {
    if request.prompt.trim().is_empty() || request.prompt.contains('\0') {
        return Err(Error::config(
            "control generate prompt must be nonempty without NUL",
        ));
    }
    let system = match request.system {
        Some(sys) => {
            if sys.trim().is_empty() || sys.contains('\0') {
                return Err(Error::config(
                    "control generate system prompt must be nonempty without NUL",
                ));
            }
            sys
        }
        None => DEFAULT_CONTROL_SYSTEM.to_owned(),
    };
    let total_input_bytes = system.len().saturating_add(request.prompt.len());
    crate::budget::check(crate::LimitKind::InputBytes, total_input_bytes, max_bytes)?;
    let max_output_tokens = effective_output_cap(
        default_max_output_tokens,
        model_max_output_tokens,
        request.max_output_tokens,
    )?;
    if cancellation.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let explicit_timeout = request
        .timeout_ms
        .map(|ms| Duration::from_millis(ms.max(1)));
    let content = Content {
        epoch,
        subagent: Some(microcrab_auditor::CONTROL_PLANE_SUBAGENT.into()),
        system,
        items: vec![ContentItem::User {
            parts: vec![InputPart::Text {
                text: request.prompt,
            }],
            source: None,
            envelope: None,
        }],
        tools: Vec::new(),
        max_output_tokens,
        max_bytes,
        turn_id: None,
        round: None,
    };

    let mut span_guard =
        LifecycleSpanGuard::start(auditor, LifecycleSpanKind::ControlModel, || SpanMeta {
            session_id: Some(session_id.to_owned()),
            epoch: Some(epoch),
            hook_name: Some("generate".into()),
            ..Default::default()
        });
    let child = cancellation.child_token();
    let _drop_cancel = CancelOnDrop(child.clone());
    let started = Instant::now();
    let result = tokio::select! {
        biased;
        _ = child.cancelled() => {
            span_guard.request_cancel(Some("cancelled"));
            Err(Error::Cancelled)
        }
        res = async {
            let call = client.complete(&content, auditor, variables, child.clone());
            match explicit_timeout {
                Some(timeout) => match tokio::time::timeout(timeout, call).await {
                    Ok(inner) => Ok(inner),
                    Err(_) => Err(()),
                },
                None => Ok(call.await),
            }
        } => match res {
            Ok(Ok(response)) => {
                if !response.tool_calls.is_empty() {
                    Err(Error::tool("control-plane generate must not emit tool calls"))
                } else if let Err(limit_err) = crate::budget::check(
                    crate::LimitKind::ProviderResponse,
                    response.content.len(),
                    max_bytes,
                ) {
                    Err(limit_err)
                } else {
                    Ok(ControlGenerateResponse {
                        content: response.content,
                        usage: response.usage,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    })
                }
            }
            Ok(Err(err)) => {
                let mapped: Error = err.into();
                if matches!(mapped, Error::Cancelled) {
                    span_guard.request_cancel(Some("cancelled"));
                }
                Err(mapped)
            }
            Err(()) => Err(Error::ProviderTimeout),
        },
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    span_guard.finish_result(&result);
    tracing::debug!(
        target: "microcrab_session::control_model",
        transport = "generate",
        elapsed_ms,
        ok = result.is_ok(),
        "control-plane generate completed"
    );
    result
}

#[cfg(test)]
mod control_model_audit_tests {
    use super::*;
    use microcrab_auditor::{AuditOutcome, ChannelAuditor, EmptyVariableView, Moment};
    use microcrab_protocol::{Response, Usage};
    use std::collections::BTreeMap;

    #[test]
    fn generated_terminal_keeps_each_observer_through_retry_and_cancellation() {
        use std::sync::{Arc, Mutex};

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let auditor = ChannelAuditor::from_sender(tx);
        let request = DecisionRequest {
            input: DecisionInput::Text("check".into()),
            questions: BTreeMap::new(),
            safety_identifier: None,
            metadata: None,
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        let tracker = RoundCompletedTracker::new(&auditor, &request, Some("model"));
        for id in ["first", "last"] {
            let seen = calls.clone();
            TerminalObservation::new(move |body| {
                seen.lock().unwrap().push((id, body.outcome.unwrap()));
            })
            .publish(
                AuditBody {
                    call_id: Some(id.into()),
                    outcome: Some(AuditOutcome::Accepted),
                    ..Default::default()
                },
                |body| tracker.publish(Moment::RoundCompleted, body),
            );
        }
        drop(tracker);
        assert_eq!(rx.try_recv().unwrap().outcome, Some(AuditOutcome::Accepted));
        assert_eq!(
            rx.try_recv().unwrap().outcome,
            Some(AuditOutcome::Cancelled)
        );
        assert!(rx.try_recv().is_err());
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                ("first", AuditOutcome::Accepted),
                ("last", AuditOutcome::Accepted),
                ("first", AuditOutcome::Accepted),
                ("last", AuditOutcome::Cancelled),
            ]
        );
        assert!(TERMINAL_OBSERVER.try_with(|_| ()).is_err());
    }

    #[tokio::test]
    async fn native_terminal_retains_dispatch_scope_for_failure_and_drop() {
        use microcrab_decision_transport::client::DecisionObserver;
        use std::sync::{Arc, Mutex};

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let auditor = ChannelAuditor::from_sender(tx);
        let request = DecisionRequest {
            input: DecisionInput::Text("check".into()),
            questions: BTreeMap::new(),
            safety_identifier: None,
            metadata: None,
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        let observe = |route: &'static str| {
            let seen = calls.clone();
            TerminalObservation::new(move |body| {
                assert!(body.usage.is_none());
                seen.lock().unwrap().push((route, body.epoch, body.outcome));
            })
        };
        let mut first = audit::NativeAttempt::new(&auditor, 1, &request);
        let mut second = audit::NativeAttempt::new(&auditor, 2, &request);
        let unpolled = audit::NativeAttempt::new(&auditor, 3, &request);
        tokio::join!(
            observe("first").scope(async {
                first.dispatch("model", "{}");
                tokio::task::yield_now().await;
            }),
            observe("second").scope(async {
                tokio::task::yield_now().await;
                second.dispatch("model", "{}");
            }),
        );
        assert!(TERMINAL_OBSERVER.try_with(|_| ()).is_err());
        assert!(calls.lock().unwrap().is_empty());
        drop(unpolled);
        assert!(second.finish(&Err(DecisionError::Timeout)));
        drop(second);
        drop(first);
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                ("second", 2, Some(AuditOutcome::TimedOut)),
                ("first", 1, Some(AuditOutcome::Cancelled)),
            ]
        );
        let mut completed = Vec::new();
        while let Ok(record) = rx.try_recv() {
            if record.event == Moment::RoundCompleted {
                completed.push(record.outcome);
            }
        }
        assert_eq!(
            completed,
            vec![Some(AuditOutcome::TimedOut), Some(AuditOutcome::Cancelled)]
        );
    }

    struct OversizedClient;

    #[async_trait::async_trait]
    impl Client for OversizedClient {
        async fn complete(
            &self,
            content: &Content,
            auditor: &dyn Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            auditor.publish(
                Moment::RoundCompleted,
                AuditBody {
                    epoch: content.epoch,
                    subagent: content.subagent.clone(),
                    call_id: Some("oversized-call".into()),
                    response_status: Some(200),
                    response_complete: Some(true),
                    outcome: Some(AuditOutcome::Accepted),
                    payload: HookPayload::RoundCompleted {
                        response: None,
                        status: Some(200),
                        usage: Some(Usage::default()),
                    },
                    ..Default::default()
                },
            );
            Ok(Response {
                provider_metadata: None,
                content: "x".repeat(16_384),
                tool_calls: Vec::new(),
                usage: Usage::default(),
            })
        }
    }

    #[tokio::test]
    async fn oversized_generated_decision_records_limit_exceeded_not_cancelled() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let auditor = ChannelAuditor::from_sender(tx);
        let mut questions = BTreeMap::new();
        questions.insert(
            "q".into(),
            DecisionQuestion::Predicate {
                prompt: "decide".into(),
                criteria: None,
            },
        );
        let req = DecisionRequest {
            input: DecisionInput::Text("hello".into()),
            questions,
            safety_identifier: None,
            metadata: None,
        };
        let err = execute_generated_decision(
            &OversizedClient,
            Some("test-model"),
            None,
            &auditor,
            &EmptyVariableView,
            "s-1",
            1,
            8_192,
            256,
            &req,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Limit(ref l) if l.kind == crate::LimitKind::ProviderResponse),
            "{err:?}"
        );
        let mut terminal_outcome = None;
        while let Ok(record) = rx.try_recv() {
            if record.event == Moment::RoundCompleted {
                terminal_outcome = record.outcome;
            }
        }
        assert_eq!(terminal_outcome, Some(AuditOutcome::LimitExceeded));
    }
}
