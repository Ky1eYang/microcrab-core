//! Google Gemini Decisions API (`/v1beta/decisions`) wire adapter.
use crate::client::{
    DecisionClient, HttpTransport, decode_answer_map, encode_map_questions, parse_usage,
};
use crate::config::DecisionConfig;
use crate::error::DecisionError;
use crate::types::{DecisionBackendKind, DecisionRequest, DecisionResponse, finalize_answers};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct GoogleDecisionClient {
    transport: HttpTransport,
}

impl GoogleDecisionClient {
    pub fn new(config: DecisionConfig) -> Result<Self, DecisionError> {
        Ok(Self {
            transport: HttpTransport::new(config)?,
        })
    }

    pub(crate) fn encode_request(&self, request: &DecisionRequest) -> Value {
        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(self.transport.config.model));
        body.insert("input".into(), json!(request.input));
        body.insert(
            "questions".into(),
            Value::Object(encode_map_questions(&request.questions)),
        );
        if let Some(safety) = &request.safety_identifier {
            body.insert("safety_identifier".into(), json!(safety));
        }
        if let Some(metadata) = &request.metadata {
            body.insert("metadata".into(), json!(metadata));
        }
        Value::Object(body)
    }

    pub(crate) fn decode_response(
        &self,
        request: &DecisionRequest,
        raw: &Value,
    ) -> Result<DecisionResponse, DecisionError> {
        let obj = raw
            .as_object()
            .ok_or_else(|| DecisionError::protocol("google decision response must be an object"))?;
        crate::client::check_top_level_refusal(obj)?;
        let map = obj
            .get("answers")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                DecisionError::protocol("google decision response missing answers map")
            })?;
        let answers = finalize_answers(request, decode_answer_map(request, map)?)?;
        Ok(DecisionResponse {
            model: obj
                .get("model")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            backend: Some(DecisionBackendKind::Native),
            answers,
            usage: parse_usage(obj.get("usage")),
        })
    }
}

#[async_trait]
impl DecisionClient for GoogleDecisionClient {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<DecisionResponse, DecisionError> {
        self.evaluate_observed(request, cancellation, None).await
    }

    async fn evaluate_observed(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
        observer: Option<&mut dyn crate::client::DecisionObserver>,
    ) -> Result<DecisionResponse, DecisionError> {
        request.validate()?;
        let body = self.encode_request(request);
        let raw = self
            .transport
            .post_json(&body, Some("x-goog-api-key"), &cancellation, observer)
            .await?;
        self.decode_response(request, &raw)
    }
}
