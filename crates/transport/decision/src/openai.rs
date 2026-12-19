//! OpenAI Decisions API (`/v1/decisions`) wire adapter.
use crate::client::{
    DecisionClient, HttpTransport, decode_answer_for_question, decode_answer_map,
    format_instructions, parse_usage,
};
use crate::config::DecisionConfig;
use crate::error::DecisionError;
use crate::types::{
    DecisionBackendKind, DecisionQuestion, DecisionRequest, DecisionResponse, finalize_answers,
};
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
                obj.insert("name".into(), json!(id));
                match question {
                    DecisionQuestion::Predicate { prompt, criteria } => {
                        obj.insert("type".into(), json!("predicate"));
                        obj.insert(
                            "instructions".into(),
                            json!(format_instructions(prompt, criteria.as_deref())),
                        );
                    }
                    DecisionQuestion::Choice {
                        prompt,
                        options,
                        criteria,
                    } => {
                        let choices: Vec<Value> = options
                            .iter()
                            .map(|opt| {
                                let mut c = serde_json::Map::new();
                                c.insert("value".into(), json!(opt.label));
                                if let Some(desc) = &opt.description {
                                    c.insert("description".into(), json!(desc));
                                }
                                Value::Object(c)
                            })
                            .collect();
                        obj.insert("type".into(), json!("choice"));
                        obj.insert(
                            "instructions".into(),
                            json!(format_instructions(prompt, criteria.as_deref())),
                        );
                        obj.insert("choices".into(), Value::Array(choices));
                    }
                    DecisionQuestion::Score {
                        prompt,
                        levels,
                        criteria,
                    } => {
                        let mapped_levels: Vec<Value> = levels
                            .iter()
                            .map(|lvl| {
                                let mut l = serde_json::Map::new();
                                l.insert("value".into(), json!(lvl.value));
                                l.insert(
                                    "description".into(),
                                    json!(
                                        lvl.description
                                            .clone()
                                            .unwrap_or_else(|| lvl.label.clone())
                                    ),
                                );
                                Value::Object(l)
                            })
                            .collect();
                        obj.insert("type".into(), json!("score"));
                        obj.insert(
                            "instructions".into(),
                            json!(format_instructions(prompt, criteria.as_deref())),
                        );
                        obj.insert("levels".into(), Value::Array(mapped_levels));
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

        let decoded = if let Some(arr) = obj.get("answers").and_then(Value::as_array) {
            let mut decoded = BTreeMap::new();
            for item in arr {
                let item_obj = item.as_object().ok_or_else(|| {
                    DecisionError::protocol("openai decision answer item must be an object")
                })?;
                let id = item_obj
                    .get("name")
                    .or_else(|| item_obj.get("id"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        DecisionError::protocol("openai decision answer item missing name/id")
                    })?;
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
            decoded
        } else if let Some(map) = obj.get("answers").and_then(Value::as_object) {
            decode_answer_map(request, map)?
        } else {
            return Err(DecisionError::protocol(
                "openai decision response missing answers array or map",
            ));
        };

        let answers = finalize_answers(request, decoded)?;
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
impl DecisionClient for OpenAiDecisionClient {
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
            .post_json(&body, None, &cancellation, observer)
            .await?;
        self.decode_response(request, &raw)
    }
}
