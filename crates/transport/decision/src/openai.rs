//! OpenAI Decisions API (`/v1/decisions`) wire adapter.
use crate::client::{DecisionClient, HttpTransport, decode_answer_for_question, parse_usage};
use crate::config::DecisionConfig;
use crate::error::DecisionError;
use crate::types::{DecisionQuestion, DecisionRequest, DecisionResponse, finalize_answers};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct OpenAiDecisionClient {
    transport: HttpTransport,
}

impl std::fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTransport")
            .field("config", &self.config)
            .finish()
    }
}

impl OpenAiDecisionClient {
    pub fn new(config: DecisionConfig) -> Result<Self, DecisionError> {
        Ok(Self {
            transport: HttpTransport::new(config)?,
        })
    }

    pub(crate) fn encode_request(&self, request: &DecisionRequest) -> Value {
        let questions: Vec<Value> = request
            .questions
            .iter()
            .map(|(id, question)| {
                let mut obj = serde_json::Map::new();
                obj.insert("id".into(), json!(id));
                match question {
                    DecisionQuestion::Predicate { prompt, criteria } => {
                        obj.insert("type".into(), json!("predicate"));
                        obj.insert("prompt".into(), json!(prompt));
                        if let Some(criteria) = criteria {
                            obj.insert("criteria".into(), json!(criteria));
                        }
                    }
                    DecisionQuestion::Choice {
                        prompt,
                        options,
                        criteria,
                    } => {
                        obj.insert("type".into(), json!("choice"));
                        obj.insert("prompt".into(), json!(prompt));
                        obj.insert("choices".into(), json!(options));
                        if let Some(criteria) = criteria {
                            obj.insert("criteria".into(), json!(criteria));
                        }
                    }
                    DecisionQuestion::Score {
                        prompt,
                        levels,
                        criteria,
                    } => {
                        obj.insert("type".into(), json!("score"));
                        obj.insert("prompt".into(), json!(prompt));
                        obj.insert("levels".into(), json!(levels));
                        if let Some(criteria) = criteria {
                            obj.insert("criteria".into(), json!(criteria));
                        }
                    }
                }
                Value::Object(obj)
            })
            .collect();

        let mut body = serde_json::Map::new();
        body.insert("model".into(), json!(self.transport.config.model));
        body.insert("input".into(), json!(request.input));
        body.insert("questions".into(), Value::Array(questions));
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
            .ok_or_else(|| DecisionError::protocol("openai decision response must be an object"))?;
        crate::client::check_top_level_refusal(obj)?;
        let arr = obj
            .get("answers")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                DecisionError::protocol("openai decision response missing answers array")
            })?;

        let mut decoded = BTreeMap::new();
        for item in arr {
            let item_obj = item.as_object().ok_or_else(|| {
                DecisionError::protocol("openai decision answer item must be an object")
            })?;
            let id = item_obj
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| DecisionError::protocol("openai decision answer item missing id"))?;
            let question = request.questions.get(id).ok_or_else(|| {
                DecisionError::protocol_with_private(
                    "openai decision response returned unknown question id",
                    format!("unknown question id {id:?}"),
                )
            })?;
            if decoded.contains_key(id) {
                return Err(DecisionError::protocol_with_private(
                    "openai decision response contained duplicate question id",
                    format!("duplicate question id {id:?}"),
                ));
            }
            decoded.insert(
                id.to_owned(),
                decode_answer_for_question(id, question, item)?,
            );
        }

        let answers = finalize_answers(request, decoded)?;
        Ok(DecisionResponse {
            model: obj
                .get("model")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            answers,
            usage: parse_usage(obj.get("usage")),
        })
    }
}

#[async_trait]
impl DecisionClient for OpenAiDecisionClient {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<DecisionResponse, DecisionError> {
        request.validate()?;
        let body = self.encode_request(request);
        let raw = self.transport.post_json(&body, None, &cancellation).await?;
        self.decode_response(request, &raw)
    }
}
