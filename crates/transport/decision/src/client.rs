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

/// Per-call wire observation. Only the HTTP adapter sees the final body.
#[async_trait]
pub trait DecisionObserver: Send {
    async fn prepare(&mut self, body: &str, limit: Option<u64>) -> Result<(), DecisionError>;
    fn dispatch(&mut self, model: &str, body: &str);
    fn headers(&mut self, status: u16, content_type: Option<&str>);
    fn received(&mut self, bytes: &[u8], complete: bool);
}

#[async_trait]
pub trait DecisionClient: Send + Sync + 'static {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
    ) -> Result<DecisionResponse, DecisionError>;

    /// Opaque clients without wire access keep their existing evaluation semantics.
    async fn evaluate_observed(
        &self,
        request: &DecisionRequest,
        cancellation: CancellationToken,
        _observer: Option<&mut dyn DecisionObserver>,
    ) -> Result<DecisionResponse, DecisionError> {
        self.evaluate(request, cancellation).await
    }
}

#[derive(Clone)]
pub(crate) struct HttpTransport {
    pub(crate) config: std::sync::Arc<DecisionConfig>,
    pub(crate) endpoint: reqwest::Url,
    pub(crate) http: reqwest::Client,
    pub(crate) headers:
        std::sync::Arc<[(reqwest::header::HeaderName, reqwest::header::HeaderValue)]>,
}

impl HttpTransport {
    pub(crate) fn new(mut config: DecisionConfig) -> Result<Self, DecisionError> {
        config.validate()?;
        let endpoint = config.request_endpoint()?;
        let http = build_provider_client(
            &endpoint,
            true,
            &config.model,
            config.timeout_ms,
            config.max_request_bytes,
        )?;
        let headers = parse_custom_headers(&std::mem::take(&mut config.headers))?;
        Ok(Self {
            config: std::sync::Arc::new(config),
            endpoint,
            http,
            headers: headers.into(),
        })
    }

    pub(crate) async fn post_json(
        &self,
        body: &Value,
        native_auth_header: Option<&'static str>,
        cancellation: &CancellationToken,
        mut observer: Option<&mut dyn DecisionObserver>,
    ) -> Result<Value, DecisionError> {
        if cancellation.is_cancelled() {
            return Err(DecisionError::Cancelled);
        }
        let serialized = serde_json::to_string(body)?;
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
                .body(serialized.clone());

        builder = self.config.auth.apply_with_header(
            builder,
            native_auth_header,
            self.config.api_key.as_deref(),
        );

        let request = builder.build().map_err(|err| {
            DecisionError::config_with_private(
                "cannot build decision HTTP request",
                sanitize(&err.without_url().to_string(), 512),
            )
        })?;
        if let Some(audit) = observer.as_deref_mut() {
            audit
                .prepare(&serialized, self.config.max_request_bytes)
                .await?;
        }
        let timeout = Duration::from_millis(self.config.timeout_ms);
        let response = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(DecisionError::Cancelled),
            res = async {
                if let Some(audit) = observer.as_deref_mut() {
                    audit.dispatch(&self.config.model, &serialized);
                }
                tokio::time::timeout(timeout, self.http.execute(request)).await
            } => match res {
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
        if let Some(audit) = observer.as_deref_mut() {
            audit.headers(
                status.as_u16(),
                response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
            );
        }
        let mut response = response;
        let mut bytes = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let next = tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(DecisionError::Cancelled),
                chunk = tokio::time::timeout_at(deadline, response.chunk()) => chunk,
            };
            let Some(chunk) = next.map_err(|_| DecisionError::Timeout)?.map_err(|err| {
                DecisionError::Transport(microcrab_protocol::ErrorReason::with_private(
                    "failed reading decision response body",
                    sanitize(&err.to_string(), 512),
                ))
            })?
            else {
                break;
            };
            if bytes.len().saturating_add(chunk.len()) > MAX_DECISION_RESPONSE_BYTES {
                return Err(DecisionError::protocol(
                    "decision response exceeded maximum byte budget",
                ));
            }
            bytes.extend_from_slice(&chunk);
            if let Some(audit) = observer.as_deref_mut() {
                audit.received(&chunk, false);
            }
        }
        if let Some(audit) = observer {
            audit.received(&[], true);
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

        crate::generated::decode_json(&bytes)
    }
}

pub(crate) fn format_instructions(prompt: &str, criteria: Option<&[String]>) -> String {
    let Some(items) = criteria.filter(|c| !c.is_empty()) else {
        return prompt.to_owned();
    };
    let mut out = String::with_capacity(prompt.len() + 32);
    out.push_str(prompt);
    if !prompt.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("Criteria:\n");
    for item in items {
        out.push_str("- ");
        out.push_str(item);
        out.push('\n');
    }
    out.pop();
    out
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
                let mut crit_map = serde_json::Map::with_capacity(options.len());
                for opt in options {
                    crit_map.insert(
                        opt.label.clone(),
                        opt.description.as_ref().map_or(Value::Null, |d| json!(d)),
                    );
                }
                obj.insert("type".into(), json!("choice"));
                obj.insert(
                    "instructions".into(),
                    json!(format_instructions(prompt, criteria.as_deref())),
                );
                obj.insert("criteria".into(), Value::Object(crit_map));
            }
            DecisionQuestion::Score {
                prompt,
                levels,
                criteria,
            } => {
                let crit_list: Vec<Value> = levels
                    .iter()
                    .map(|lvl| {
                        json!(
                            lvl.description
                                .clone()
                                .unwrap_or_else(|| format!("{} ({})", lvl.label, lvl.value))
                        )
                    })
                    .collect();
                obj.insert("type".into(), json!("score"));
                obj.insert(
                    "instructions".into(),
                    json!(format_instructions(prompt, criteria.as_deref())),
                );
                obj.insert("criteria".into(), Value::Array(crit_list));
            }
        }
        map.insert(id.clone(), Value::Object(obj));
    }
    map
}

fn decode_probability_table(
    raw: Option<&Value>,
    id: &str,
) -> Result<BTreeMap<String, f64>, DecisionError> {
    match raw {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(map)) => validate_probability_map(Some(map), id),
        Some(Value::Array(items)) => {
            let mut map = serde_json::Map::with_capacity(items.len());
            for item in items {
                let obj = item.as_object().ok_or_else(|| {
                    DecisionError::protocol_with_private(
                        "decision probabilities array entry must be an object",
                        format!("question {id} probability array item is not an object"),
                    )
                })?;
                let label = obj
                    .get("value")
                    .or_else(|| obj.get("label"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        DecisionError::protocol_with_private(
                            "decision probabilities array entry missing label",
                            format!("question {id} probability array item missing value/label"),
                        )
                    })?;
                let prob = obj.get("probability").ok_or_else(|| {
                    DecisionError::protocol_with_private(
                        "decision probabilities array entry missing probability",
                        format!("question {id} probability array item missing probability"),
                    )
                })?;
                if map.contains_key(label) {
                    return Err(DecisionError::protocol_with_private(
                        "decision probabilities contained duplicate label",
                        format!("question {id} duplicate probability label {label:?}"),
                    ));
                }
                map.insert(label.to_owned(), prob.clone());
            }
            validate_probability_map(Some(&map), id)
        }
        Some(_) => Err(DecisionError::protocol_with_private(
            "decision probabilities must be an object or array",
            format!("question {id} invalid probabilities type"),
        )),
    }
}

// Protocol aliases are alternative encodings of a single selection. Validate before
// normalization so a second verdict or an extra instruction cannot disappear.
fn choice_label<'a>(
    id: &str,
    obj: &'a serde_json::Map<String, Value>,
) -> Result<&'a str, DecisionError> {
    let mut label = None;
    for (key, value) in obj {
        match key.as_str() {
            "choice" | "selected" | "value" => {
                if label.is_some() {
                    return Err(DecisionError::protocol(
                        "choice answer contains multiple selectors",
                    ));
                }
                label = Some(value.as_str().ok_or_else(|| {
                    DecisionError::protocol("choice answer label must be a string")
                })?);
            }
            "name" | "id" if value.as_str() == Some(id) => {}
            "type" if value.as_str() == Some("choice") => {}
            "confidence" | "probabilities" => {}
            "name" | "id" => {
                return Err(DecisionError::protocol(
                    "choice answer question id mismatch",
                ));
            }
            "type" => return Err(DecisionError::protocol("choice answer type mismatch")),
            _ => {
                return Err(DecisionError::protocol(
                    "choice answer contains an unexpected field",
                ));
            }
        }
    }
    label.ok_or_else(|| DecisionError::protocol("choice answer missing selected label"))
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
    if obj.get("type").and_then(Value::as_str) == Some("refusal")
        || obj.get("status").and_then(Value::as_str) == Some("refused")
    {
        let reason = obj
            .get("reason")
            .or_else(|| obj.get("refusal"))
            .or_else(|| obj.get("message"))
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
    } else if obj.get("type").and_then(Value::as_str) == Some("error") {
        let code = obj
            .get("code")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let message = obj
            .get("message")
            .or_else(|| obj.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("decision evaluation error");
        return Ok(DecisionAnswer::Error {
            code,
            message: sanitize(message, 1024),
        });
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
                .get("noul")
                .or_else(|| obj.get("probability"))
                .and_then(Value::as_f64)
                .ok_or_else(|| {
                    DecisionError::protocol_with_private(
                        "predicate answer missing numeric probability",
                        format!("question {id} missing numeric noul/probability"),
                    )
                })?;
            validate_probability(probability, id)?;
            Ok(DecisionAnswer::Predicate {
                probability,
                confidence,
            })
        }
        DecisionQuestion::Choice { .. } => {
            let selected = choice_label(id, obj)?.to_owned();
            let probabilities = decode_probability_table(obj.get("probabilities"), id)?;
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
            let probabilities = decode_probability_table(obj.get("probabilities"), id)?;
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
        .or_else(|| obj.get("total_input_tokens"))
        .and_then(Value::as_u64);
    let output_tokens = obj
        .get("output_tokens")
        .or_else(|| obj.get("completion_tokens"))
        .or_else(|| obj.get("total_output_tokens"))
        .and_then(Value::as_u64);
    let total_tokens = obj.get("total_tokens").and_then(Value::as_u64);
    let cached_tokens = obj
        .get("cached_tokens")
        .or_else(|| obj.get("total_cached_tokens"))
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
