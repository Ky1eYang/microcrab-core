//! Lifecycle of one native wire attempt. Only a dispatched request gets a terminal.
use super::{
    DecisionError, DecisionRequest, DecisionResponse, TrackedTerminal, protocol_usage_from_decision,
};
use microcrab_auditor::{
    AuditBody, AuditOutcome, Auditor, DecisionAudit, DecisionBackend, EmptyVariableView,
    HookContext, HookPayload, Moment, wall_unix_ms,
};
use microcrab_decision_transport::client::DecisionObserver;
use std::time::Instant;

pub(super) fn metadata(
    backend: DecisionBackend,
    model: Option<&str>,
    request: &DecisionRequest,
) -> DecisionAudit {
    DecisionAudit {
        backend,
        model: model.map(str::to_owned),
        question_ids: request.questions.keys().cloned().collect(),
        transport_outcome: None,
    }
}

pub(super) struct NativeAttempt<'a> {
    auditor: &'a dyn Auditor,
    epoch: u64,
    request: &'a DecisionRequest,
    call_id: String,
    pending: Option<(Instant, TrackedTerminal)>,
    bytes: Vec<u8>,
}

impl<'a> NativeAttempt<'a> {
    pub(super) fn new(auditor: &'a dyn Auditor, epoch: u64, request: &'a DecisionRequest) -> Self {
        Self {
            auditor,
            epoch,
            request,
            call_id: uuid::Uuid::new_v4().to_string(),
            pending: None,
            bytes: Vec::new(),
        }
    }

    pub(super) fn finish(&mut self, result: &Result<DecisionResponse, DecisionError>) -> bool {
        let Some((started, mut terminal)) = self.pending.take() else {
            return false;
        };
        let body = &mut terminal.body;
        let outcome = match result {
            Ok(_) => AuditOutcome::Accepted,
            Err(DecisionError::Cancelled) => AuditOutcome::Cancelled,
            Err(DecisionError::Timeout) => AuditOutcome::TimedOut,
            Err(
                DecisionError::Protocol(_) | DecisionError::Json(_) | DecisionError::Refusal(_),
            ) => AuditOutcome::InvalidResponse,
            Err(DecisionError::RequestTooLarge { .. }) => AuditOutcome::LimitExceeded,
            Err(_) => AuditOutcome::Unavailable,
        };
        if let Some(meta) = &mut body.decision {
            meta.transport_outcome = Some(
                if body.response_complete == Some(true)
                    && body
                        .response_status
                        .is_some_and(|code| (200..300).contains(&code))
                {
                    AuditOutcome::Accepted
                } else {
                    outcome
                },
            );
        }
        if body.response_status.is_some() {
            match String::from_utf8(std::mem::take(&mut self.bytes)) {
                Ok(text) => body.response = Some(text),
                Err(error) => body.response_bytes = Some(error.into_bytes()),
            }
        }
        body.elapsed_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        body.outcome = Some(outcome);
        body.usage = result
            .as_ref()
            .ok()
            .map(|r| protocol_usage_from_decision(r.usage.as_ref()));
        body.payload = HookPayload::RoundCompleted {
            response: None,
            status: body.response_status,
            usage: body.usage.clone(),
        };
        terminal.publish(self.auditor);
        true
    }
}

impl Drop for NativeAttempt<'_> {
    fn drop(&mut self) {
        self.finish(&Err(DecisionError::Cancelled));
    }
}

#[async_trait::async_trait]
impl DecisionObserver for NativeAttempt<'_> {
    async fn prepare(&mut self, wire: &str, limit: Option<u64>) -> Result<(), DecisionError> {
        let injection = self
            .auditor
            .intervene(
                Moment::RequestPrepared,
                HookContext {
                    epoch: self.epoch,
                    subagent: Some(microcrab_auditor::CONTROL_PLANE_SUBAGENT.into()),
                    turn: None,
                    round: None,
                    call_id: Some(self.call_id.clone()),
                    request_body: Some(wire),
                    max_request_bytes: limit.and_then(|n| usize::try_from(n).ok()),
                    variables: &EmptyVariableView,
                    payload: HookPayload::None,
                },
            )
            .await
            .map_err(|e| {
                DecisionError::config_with_private(
                    "decision request audit preparation failed",
                    e.to_string(),
                )
            })?;
        if injection.request_body.is_some() {
            return Err(DecisionError::config(
                "native Decision does not support request rewrites",
            ));
        }
        Ok(())
    }

    fn dispatch(&mut self, model: &str, wire: &str) {
        let body = AuditBody {
            epoch: self.epoch,
            subagent: Some(microcrab_auditor::CONTROL_PLANE_SUBAGENT.into()),
            call_id: Some(self.call_id.clone()),
            started_at_unix_ms: Some(wall_unix_ms()),
            decision: Some(metadata(DecisionBackend::Native, Some(model), self.request)),
            ..Default::default()
        };
        self.pending = Some((Instant::now(), TrackedTerminal::new(body.clone())));
        self.auditor.publish(
            Moment::RequestPrepared,
            AuditBody {
                sent_request: Some(wire.to_owned()),
                ..body
            },
        );
    }

    fn headers(&mut self, status: u16, content_type: Option<&str>) {
        if let Some((_, terminal)) = &mut self.pending {
            let body = &mut terminal.body;
            body.response_status = Some(status);
            body.response_content_type = content_type.map(str::to_owned);
            body.response_complete = Some(false);
        }
    }

    fn received(&mut self, chunk: &[u8], complete: bool) {
        self.bytes.extend_from_slice(chunk);
        if let Some((_, terminal)) = &mut self.pending {
            terminal.body.response_complete = Some(complete);
        }
    }
}
