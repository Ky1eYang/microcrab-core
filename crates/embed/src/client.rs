//! Owned-request custom model client bridge and Decision client wrapper.

use crate::error::EmbedError;
use crate::types::{
    AuditBody, AuditOutcome, BoxFuture, BoxStream, CancellationToken, ContentItem, DecisionConfig,
    DecisionRequest, DecisionResponse, HookPayload, ModelEvent, Moment, Response, ToolCall,
    ToolDefinition, Usage,
};
use async_trait::async_trait;
use futures_util::StreamExt;
use microcrab_auditor::{Auditor, HookContext, VariableView};
use microcrab_decision_transport::DecisionClient;
use microcrab_generate_transport::{
    Client, Content, Error as TransportError, ProtocolError, validate_request_rewrite,
};
use microcrab_protocol::InputPart;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;

/// Owned snapshot of a provider-neutral Session model request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbedModelRequest {
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent: Option<String>,
    pub system: String,
    pub items: Vec<ContentItem>,
    pub tools: Vec<ToolDefinition>,
    pub max_output_tokens: u32,
    pub max_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<u64>,
    /// Canonical provider wire body after any `RequestPrepared` auditor rewrite.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_body: Option<String>,
}

impl From<&Content> for EmbedModelRequest {
    fn from(content: &Content) -> Self {
        Self {
            epoch: content.epoch,
            subagent: content.subagent.clone(),
            system: content.system.clone(),
            items: content.items.clone(),
            tools: content.tools.clone(),
            max_output_tokens: content.max_output_tokens,
            max_bytes: content.max_bytes,
            turn_id: content.turn_id,
            round: content.round,
            rendered_body: None,
        }
    }
}

fn build_canonical_chat_body(request: &EmbedModelRequest) -> Result<String, TransportError> {
    let mut messages = Vec::new();
    if !request.system.is_empty() {
        messages.push(json!({
            "role": "system",
            "content": request.system,
        }));
    }
    for item in &request.items {
        match item {
            ContentItem::State(_) => {}
            ContentItem::User { parts, .. } => {
                let text: String = parts
                    .iter()
                    .filter_map(|part| match part {
                        InputPart::Text { text } => Some(text.as_str()),
                        InputPart::Image { .. } | InputPart::Attachment { .. } => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                messages.push(json!({
                    "role": "user",
                    "content": text,
                }));
            }
            ContentItem::Assistant {
                content,
                tool_calls,
                ..
            } => {
                let mut obj = Map::new();
                obj.insert("role".into(), json!("assistant"));
                if !content.is_empty() || tool_calls.is_empty() {
                    obj.insert("content".into(), json!(content));
                }
                if !tool_calls.is_empty() {
                    let calls: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            Ok(json!({
                                "id": if tc.id.is_empty() { "call" } else { tc.id.as_str() },
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": serde_json::to_string(&tc.arguments)?,
                                }
                            }))
                        })
                        .collect::<Result<_, serde_json::Error>>()?;
                    obj.insert("tool_calls".into(), Value::Array(calls));
                }
                messages.push(Value::Object(obj));
            }
            ContentItem::Tool {
                call_id, content, ..
            } => {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": if call_id.is_empty() { "call" } else { call_id.as_str() },
                    "content": content,
                }));
            }
        }
    }
    if messages.is_empty() {
        messages.push(json!({ "role": "user", "content": "" }));
    }

    let mut body = Map::new();
    body.insert("model".into(), json!("embed-custom"));
    body.insert("stream".into(), json!(true));
    body.insert("max_tokens".into(), json!(request.max_output_tokens.max(1)));
    body.insert("messages".into(), Value::Array(messages));
    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|tool| {
                let params = if tool.parameters.is_object() {
                    tool.parameters.clone()
                } else {
                    json!({ "type": "object" })
                };
                json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": params,
                    }
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    Ok(serde_json::to_string(&Value::Object(body))?)
}

/// Object-safe, `'static` model client trait for custom Python/TS/Rust providers.
pub trait EmbedModelClient: Send + Sync + 'static {
    fn stream(
        &self,
        request: EmbedModelRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<Result<BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>>;
}

pub(crate) struct EmbedModelClientAdapter {
    inner: Arc<dyn EmbedModelClient>,
}

impl EmbedModelClientAdapter {
    pub(crate) fn new(inner: Arc<dyn EmbedModelClient>) -> Self {
        Self { inner }
    }
}

#[derive(Default)]
struct PendingToolCall {
    id: Option<String>,
    name: Option<String>,
    arguments: String,
}

#[async_trait]
impl Client for EmbedModelClientAdapter {
    async fn complete(
        &self,
        content: &Content,
        auditor: &dyn Auditor,
        variables: &dyn VariableView,
        cancellation: CancellationToken,
    ) -> Result<Response, TransportError> {
        self.stream(content, auditor, variables, cancellation, None)
            .await
    }

    async fn stream(
        &self,
        content: &Content,
        auditor: &dyn Auditor,
        variables: &dyn VariableView,
        cancellation: CancellationToken,
        events: Option<Sender<ModelEvent>>,
    ) -> Result<Response, TransportError> {
        if cancellation.is_cancelled() {
            return Err(TransportError::Cancelled);
        }

        let mut request = EmbedModelRequest::from(content);
        let authored_wire_body = build_canonical_chat_body(&request)?;
        let call_id = format!(
            "embed-{}-{}-{}",
            request.epoch,
            request.turn_id.unwrap_or(0),
            request.round.unwrap_or(0)
        );

        let injection = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(TransportError::Cancelled),
            res = auditor.intervene(
                Moment::RequestPrepared,
                HookContext {
                    epoch: request.epoch,
                    subagent: request.subagent.clone(),
                    turn: request.turn_id,
                    round: request.round,
                    call_id: Some(call_id.clone()),
                    request_body: Some(&authored_wire_body),
                    max_request_bytes: Some(request.max_bytes),
                    variables,
                    payload: HookPayload::None,
                },
            ) => res.map_err(|err| TransportError::Audit(err.0.into()))?,
        };

        let final_body = match injection.request_body {
            Some(replacement) => {
                validate_request_rewrite(&authored_wire_body, &replacement)?;
                replacement
            }
            None => authored_wire_body,
        };
        if request.max_bytes > 0 && final_body.len() > request.max_bytes {
            return Err(TransportError::RequestTooLarge {
                required: final_body.len() as u64,
                budget: request.max_bytes as u64,
                sent: false,
            });
        }
        request.rendered_body = Some(final_body.clone());

        if auditor.is_enabled() {
            auditor.publish(
                Moment::RequestPrepared,
                AuditBody {
                    epoch: request.epoch,
                    subagent: request.subagent.clone(),
                    turn_id: request.turn_id,
                    round: request.round,
                    call_id: Some(call_id.clone()),
                    sent_request: Some(final_body),
                    ..AuditBody::default()
                },
            );
        }

        let result = self.run_stream_turn(&request, events, cancellation).await;

        if auditor.is_enabled() {
            match &result {
                Ok(response) => {
                    let response_json = serde_json::to_string(response).ok();
                    auditor.publish(
                        Moment::RoundCompleted,
                        AuditBody {
                            epoch: request.epoch,
                            subagent: request.subagent,
                            turn_id: request.turn_id,
                            round: request.round,
                            call_id: Some(call_id),
                            response: response_json,
                            response_complete: Some(true),
                            outcome: Some(AuditOutcome::Accepted),
                            usage: Some(response.usage.clone()),
                            ..AuditBody::default()
                        },
                    );
                }
                Err(err) => {
                    auditor.publish(
                        Moment::RoundCompleted,
                        AuditBody {
                            epoch: request.epoch,
                            subagent: request.subagent,
                            turn_id: request.turn_id,
                            round: request.round,
                            call_id: Some(call_id),
                            response_complete: Some(false),
                            outcome: Some(transport_error_outcome(err)),
                            ..AuditBody::default()
                        },
                    );
                }
            }
        }

        result
    }
}

impl EmbedModelClientAdapter {
    async fn run_stream_turn(
        &self,
        request: &EmbedModelRequest,
        events: Option<Sender<ModelEvent>>,
        cancellation: CancellationToken,
    ) -> Result<Response, TransportError> {
        let mut stream = self
            .inner
            .stream(request.clone(), cancellation.clone())
            .await
            .map_err(map_embed_to_transport)?;

        let mut text = String::new();
        let mut pending_calls: BTreeMap<u32, PendingToolCall> = BTreeMap::new();
        let mut usage = Usage::default();

        while let Some(item) = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(TransportError::Cancelled),
            next = stream.next() => next,
        } {
            let event = item.map_err(map_embed_to_transport)?;
            match &event {
                ModelEvent::TextDelta { text: delta } => {
                    text.push_str(delta);
                }
                ModelEvent::ToolCallDelta {
                    index,
                    id,
                    name,
                    arguments,
                } => {
                    let entry = pending_calls.entry(*index).or_default();
                    if let Some(id) = id {
                        entry.id = Some(id.clone());
                    }
                    if let Some(name) = name {
                        entry.name = Some(name.clone());
                    }
                    entry.arguments.push_str(arguments);
                }
                ModelEvent::Finished { usage: u } => {
                    usage = u.clone();
                }
                ModelEvent::ReasoningDelta { .. } => {}
            }
            if let Some(tx) = &events {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => return Err(TransportError::Cancelled),
                    _ = tx.send(event) => {}
                }
            }
        }

        let mut tool_calls = Vec::with_capacity(pending_calls.len());
        for (idx, pending) in pending_calls {
            let id = pending
                .id
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("embed_call_{idx}"));
            let name = pending.name.filter(|s| !s.is_empty()).ok_or_else(|| {
                TransportError::Protocol(ProtocolError::with_private_reason(
                    "custom model client emitted tool call without name",
                    format!("missing tool name at index {idx}"),
                ))
            })?;
            let arguments: Value = if pending.arguments.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&pending.arguments).map_err(|err| {
                    TransportError::Protocol(ProtocolError::with_private_reason(
                        "custom model client emitted invalid tool arguments JSON",
                        err.to_string(),
                    ))
                })?
            };
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
                provider_metadata: None,
            });
        }

        Ok(Response {
            provider_metadata: None,
            content: text,
            tool_calls,
            usage,
        })
    }
}

fn transport_error_outcome(err: &TransportError) -> AuditOutcome {
    match err {
        TransportError::Cancelled => AuditOutcome::Cancelled,
        TransportError::ProviderTimeout | TransportError::ProviderIdleTimeout(_) => {
            AuditOutcome::TimedOut
        }
        TransportError::RequestTooLarge { .. } | TransportError::Limit(_) => {
            AuditOutcome::LimitExceeded
        }
        TransportError::Protocol(_) => AuditOutcome::InvalidResponse,
        _ => AuditOutcome::Unavailable,
    }
}

fn map_embed_to_transport(err: EmbedError) -> TransportError {
    match err {
        EmbedError::Cancelled => TransportError::Cancelled,
        EmbedError::Audit(msg) => TransportError::Audit(msg.into()),
        EmbedError::Config(msg) => TransportError::Config(msg.into()),
        other => TransportError::TransportFailure(other.to_string().into()),
    }
}

/// Owned System 1 decision evaluation client wrapper for fast routing/classification.
#[derive(Clone)]
pub struct EmbedDecisionClient {
    inner: Arc<dyn DecisionClient>,
}

impl EmbedDecisionClient {
    pub fn from_model(model: microcrab_session::Model<dyn DecisionClient>) -> Self {
        Self {
            inner: model.client(),
        }
    }

    pub fn new(config: DecisionConfig) -> Result<Self, EmbedError> {
        Ok(Self::from_model(microcrab_session::Model::decision(
            config,
        )?))
    }

    pub(crate) fn inner_arc(&self) -> Arc<dyn DecisionClient> {
        Arc::clone(&self.inner)
    }

    pub fn decide(
        &self,
        request: DecisionRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<Result<DecisionResponse, EmbedError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            inner
                .evaluate(&request, cancel)
                .await
                .map_err(EmbedError::from)
        })
    }
}
