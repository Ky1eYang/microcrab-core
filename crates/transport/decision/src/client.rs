//! Object-safe DecisionClient trait and shared bounded HTTP/JSON wire helpers.
use crate::config::DecisionConfig;
use crate::error::DecisionError;
use crate::types::{
    DecisionAnswer, DecisionQuestion, DecisionRequest, DecisionResponse, DecisionUsage,
    validate_probability, validate_probability_map,
};
use async_trait::async_trait;
use microcrab_protocol::diagnostic::sanitize;
use microcrab_transport_common::{
    apply_custom_headers, build_provider_client, parse_custom_headers,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const MAX_DECISION_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[async_trait]
pub trait DecisionClient: Send + Sync + 'static {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<DecisionResponse, DecisionError>;
}

#[derive(Clone)]
pub(crate) struct HttpTransport {
    pub(crate) config: DecisionConfig,
    pub(crate) endpoint: reqwest::Url,
    pub(crate) http: reqwest::Client,
    pub(crate) headers: Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>,
}

impl HttpTransport {
    pub(crate) fn new(config: DecisionConfig) -> Result<Self, DecisionError> {
        config.validate()?;
        let endpoint = config.request_endpoint()?;
        let http = build_provider_client(
            &endpoint,
            true,
            &config.model,
            config.timeout_ms,
            config.max_request_bytes,
        )?;
        let headers = parse_custom_headers(&config.headers)?;
        Ok(Self {
            config,
            endpoint,
            http,
            headers,
        })
    }

    pub(crate) async fn post_json(
        &self,
        body: &Value,
        native_auth_header: Option<&'static str>,
        cancellation: &CancellationToken,
    ) -> Result<Value, DecisionError> {
        if cancellation.is_cancelled() {
            return Err(DecisionError::Cancelled);
        }
        let serialized = serde_json::to_vec(body)?;
        if let Some(budget) = self.config.max_request_bytes {
            let required = serialized.len() as u64;
            if required > budget {
                return Err(DecisionError::RequestTooLarge { required, budget });
            }
        }

        let mut builder =
            apply_custom_headers(self.http.post(self.endpoint.clone()), &self.headers)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(reqwest::header::ACCEPT, "application/json")
                .body(serialized);

        builder = self.config.auth.apply_with_header(
            builder,
            native_auth_header,
            self.config.api_key.as_deref(),
        );

        let timeout = Duration::from_millis(self.config.timeout_ms);
        let send_fut = tokio::time::timeout(timeout, builder.send());
        let response = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(DecisionError::Cancelled),
            res = send_fut => match res {
                Ok(Ok(resp)) => resp,
                Ok(Err(err)) => {
                    return Err(DecisionError::Transport(
                        microcrab_protocol::ErrorReason::with_private(
                            "decision HTTP request failed",
                            sanitize(&err.to_string(), 512),
                        ),
                    ));
                }
                Err(_) => return Err(DecisionError::Timeout),
            }
        };

        let status = response.status();
        let bytes_fut = tokio::time::timeout(timeout, response.bytes());
        let bytes = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(DecisionError::Cancelled),
            res = bytes_fut => match res {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(err)) => {
                    return Err(DecisionError::Transport(
                        microcrab_protocol::ErrorReason::with_private(
                            "failed reading decision response body",
                            sanitize(&err.to_string(), 512),
                        ),
                    ));
                }
                Err(_) => return Err(DecisionError::Timeout),
            }
        };

        if bytes.len() > MAX_DECISION_RESPONSE_BYTES {
            return Err(DecisionError::protocol_with_private(
                "decision response exceeded maximum byte budget",
                format!(
                    "response {} bytes > {}",
                    bytes.len(),
                    MAX_DECISION_RESPONSE_BYTES
                ),
            ));
        }

        if !status.is_success() {
            let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]);
            let detail = microcrab_protocol::ErrorReason::with_private(
                "decision provider returned error status",
                format!("HTTP {}: {}", status.as_u16(), sanitize(&preview, 512)),
            );
            return Err(DecisionError::HttpStatus {
                status: status.as_u16(),
                detail,
            });
        }

        Ok(serde_json::from_slice(&bytes)?)
    }
}

pub(crate) fn encode_map_questions(
    questions: &BTreeMap<String, DecisionQuestion>,
) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::with_capacity(questions.len());
    for (id, question) in questions {
        let mut obj = serde_json::Map::new();
        match question {
            DecisionQuestion::Predicate { prompt, criteria } => {
                obj.insert("type".into(), json!("noul"));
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
                obj.insert("options".into(), json!(options));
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
        map.insert(id.clone(), Value::Object(obj));
    }
    map
}

pub(crate) fn decode_answer_for_question(
    id: &str,
    question: &DecisionQuestion,
    raw: &Value,
) -> Result<DecisionAnswer, DecisionError> {
    let obj = raw.as_object().ok_or_else(|| {
        DecisionError::protocol_with_private(
            "decision answer entry must be a JSON object",
            format!("answer for {id:?} is not an object"),
        )
    })?;

    if let Some(reason) = obj.get("refusal").and_then(Value::as_str) {
        return Ok(DecisionAnswer::Refused {
            reason: sanitize(reason, 1024),
        });
    }
    if obj.get("status").and_then(Value::as_str) == Some("refused") {
        let reason = obj
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("request refused");
        return Ok(DecisionAnswer::Refused {
            reason: sanitize(reason, 1024),
        });
    }
    if let Some(err_val) = obj.get("error") {
        if let Some(err_obj) = err_val.as_object() {
            let code = err_obj
                .get("code")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let message = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("decision evaluation error");
            return Ok(DecisionAnswer::Error {
                code,
                message: sanitize(message, 1024),
            });
        }
        if let Some(msg) = err_val.as_str() {
            return Ok(DecisionAnswer::Error {
                code: None,
                message: sanitize(msg, 1024),
            });
        }
    }

    let confidence = match obj.get("confidence") {
        Some(Value::Null) | None => None,
        Some(v) => {
            let c = v.as_f64().ok_or_else(|| {
                DecisionError::protocol_with_private(
                    "decision confidence must be numeric",
                    format!("question {id} confidence is not numeric"),
                )
            })?;
            Some(validate_probability(c, "confidence")?)
        }
    };

    match question {
        DecisionQuestion::Predicate { .. } => {
            let probability = obj
                .get("probability")
                .and_then(Value::as_f64)
                .ok_or_else(|| {
                    DecisionError::protocol_with_private(
                        "predicate answer missing numeric probability",
                        format!("question {id} missing numeric probability"),
                    )
                })?;
            validate_probability(probability, id)?;
            Ok(DecisionAnswer::Predicate {
                probability,
                confidence,
            })
        }
        DecisionQuestion::Choice { .. } => {
            let selected = obj
                .get("selected")
                .or_else(|| obj.get("value"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DecisionError::protocol_with_private(
                        "choice answer missing selected label",
                        format!("question {id} missing selected/value string"),
                    )
                })?
                .to_owned();
            let probabilities =
                validate_probability_map(obj.get("probabilities").and_then(Value::as_object), id)?;
            Ok(DecisionAnswer::Choice {
                selected,
                probabilities,
                confidence,
            })
        }
        DecisionQuestion::Score { .. } => {
            let score = obj
                .get("score")
                .or_else(|| obj.get("expected_score"))
                .and_then(Value::as_f64)
                .ok_or_else(|| {
                    DecisionError::protocol_with_private(
                        "score answer missing numeric score",
                        format!("question {id} missing score/expected_score number"),
                    )
                })?;
            if !score.is_finite() {
                return Err(DecisionError::protocol_with_private(
                    "score answer is not finite",
                    format!("question {id} score is non-finite"),
                ));
            }
            let probabilities =
                validate_probability_map(obj.get("probabilities").and_then(Value::as_object), id)?;
            Ok(DecisionAnswer::Score {
                score,
                probabilities,
                confidence,
            })
        }
    }
}

pub(crate) fn check_top_level_refusal(
    obj: &serde_json::Map<String, Value>,
) -> Result<(), DecisionError> {
    if let Some(refusal) = obj.get("refusal").and_then(Value::as_str) {
        return Err(DecisionError::refusal_with_private(
            "provider refused decision request",
            sanitize(refusal, 1024),
        ));
    }
    Ok(())
}

pub(crate) fn decode_answer_map(
    request: &DecisionRequest,
    raw_map: &serde_json::Map<String, Value>,
) -> Result<BTreeMap<String, DecisionAnswer>, DecisionError> {
    for key in raw_map.keys() {
        if !request.questions.contains_key(key) {
            return Err(DecisionError::protocol_with_private(
                "decision response returned unknown question id",
                format!("unknown question id {key:?}"),
            ));
        }
    }
    let mut answers = BTreeMap::new();
    for (id, question) in &request.questions {
        let Some(entry) = raw_map.get(id) else {
            return Err(DecisionError::protocol_with_private(
                "decision response omitted a requested question",
                format!("missing answer for question {id:?}"),
            ));
        };
        let answer = decode_answer_for_question(id, question, entry)?;
        answers.insert(id.clone(), answer);
    }
    Ok(answers)
}

pub(crate) fn parse_usage(raw: Option<&Value>) -> Option<DecisionUsage> {
    let obj = raw?.as_object()?;
    let input_tokens = obj
        .get("input_tokens")
        .or_else(|| obj.get("prompt_tokens"))
        .and_then(Value::as_u64);
    let output_tokens = obj
        .get("output_tokens")
        .or_else(|| obj.get("completion_tokens"))
        .and_then(Value::as_u64);
    let total_tokens = obj.get("total_tokens").and_then(Value::as_u64);
    let cached_tokens = obj
        .get("cached_tokens")
        .or_else(|| {
            obj.get("input_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
        })
        .and_then(Value::as_u64);
    if input_tokens.is_none()
        && output_tokens.is_none()
        && total_tokens.is_none()
        && cached_tokens.is_none()
    {
        return None;
    }
    Some(DecisionUsage {
        input_tokens,
        output_tokens,
        total_tokens,
        cached_tokens,
    })
}
