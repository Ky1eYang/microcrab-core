//! Strict JSON prompt codec and zero-repair decoder for System 1 Decision over Generate.
use crate::error::DecisionError;
use crate::types::{
    DecisionAnswer, DecisionBackendKind, DecisionQuestion, DecisionRequest, DecisionResponse,
    DecisionUsage, finalize_answers,
};
use microcrab_protocol::diagnostic::sanitize;
use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;
use std::fmt;

/// Version identifier of the generated-decision prompt contract.
pub const GENERATED_DECISION_PROMPT_VERSION: &str = "microcrab-decision-generated/v1";

/// Fixed, versioned system prompt instructing a Generate backend to emit canonical JSON only.
pub const GENERATED_DECISION_SYSTEM_PROMPT_V1: &str = concat!(
    "You are evaluating a structured System 1 decision request under schema version microcrab-decision-generated/v1.\n",
    "Evaluate the supplied JSON payload containing `input` and `questions`.\n",
    "Respond ONLY with a single valid raw JSON object of the exact form:\n",
    "{\"answers\": {\"<question_id>\": <answer_object>}}\n",
    "Rules:\n",
    "- Output raw JSON only. Do NOT include prose, explanations, markdown, code fences, or tool calls.\n",
    "- Top-level object MUST contain exactly one key: \"answers\".\n",
    "- \"answers\" MUST contain every requested question ID and no extra or duplicate keys.\n",
    "- Each answer object MUST have one of these exact schemas:\n",
    "  * predicate: {\"type\":\"predicate\",\"probability\":<0.0..=1.0>,\"confidence\":<optional 0.0..=1.0>}\n",
    "  * choice: {\"type\":\"choice\",\"selected\":\"<allowed_label>\",\"probabilities\":{...},\"confidence\":<optional 0.0..=1.0>}\n",
    "  * score: {\"type\":\"score\",\"score\":<within rubric min..=max>,\"probabilities\":{...},\"confidence\":<optional 0.0..=1.0>}\n",
    "  * refused: {\"type\":\"refused\",\"reason\":\"<nonempty reason>\"}\n",
    "  * error: {\"type\":\"error\",\"code\":<optional string>,\"message\":\"<nonempty message>\"}"
);

/// Serialize only `input` and `questions` as deterministic JSON data for a Generate backend.
/// Rejects transport policy fields (`safety_identifier`, non-empty `metadata`) that Generate cannot preserve.
pub fn encode_generated_prompt(request: &DecisionRequest) -> Result<String, DecisionError> {
    request.validate()?;
    if request.safety_identifier.is_some() {
        return Err(DecisionError::config(
            "generated decision backend does not support safety_identifier policy",
        ));
    }
    if request
        .metadata
        .as_ref()
        .is_some_and(|metadata| !metadata.is_empty())
    {
        return Err(DecisionError::config(
            "generated decision backend does not support transport metadata",
        ));
    }
    #[derive(serde::Serialize)]
    struct PromptPayload<'a> {
        input: &'a crate::types::DecisionInput,
        questions: &'a BTreeMap<String, DecisionQuestion>,
    }
    serde_json::to_string(&PromptPayload {
        input: &request.input,
        questions: &request.questions,
    })
    .map_err(|_| DecisionError::protocol("failed to serialize generated decision payload"))
}

/// Custom visitor rejecting duplicate keys at every JSON object nesting level before materializing maps.
struct StrictJsonSeed;

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| serde::de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1024));
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed)? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key {key:?}"
                )));
            }
            let val = map.next_value_seed(StrictJsonSeed)?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum StrictGeneratedAnswer {
    Predicate {
        probability: f64,
        #[serde(default)]
        confidence: Option<f64>,
    },
    Choice {
        selected: String,
        #[serde(default)]
        probabilities: BTreeMap<String, f64>,
        #[serde(default)]
        confidence: Option<f64>,
    },
    Score {
        score: f64,
        #[serde(default)]
        probabilities: BTreeMap<String, f64>,
        #[serde(default)]
        confidence: Option<f64>,
    },
    Refused {
        reason: String,
    },
    Error {
        #[serde(default)]
        code: Option<String>,
        message: String,
    },
}

fn parse_strict_json_object(raw_text: &str) -> Result<Map<String, Value>, DecisionError> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(DecisionError::protocol(
            "generated decision response must be a single raw JSON object",
        ));
    }
    match decode_json(trimmed.as_bytes())? {
        Value::Object(obj) => Ok(obj),
        _ => Err(DecisionError::protocol(
            "generated decision response must be a JSON object",
        )),
    }
}

/// Both transports must reject duplicate keys before a JSON map loses evidence.
pub(crate) fn decode_json(bytes: &[u8]) -> Result<Value, DecisionError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let root = StrictJsonSeed.deserialize(&mut de).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("duplicate JSON key") {
            DecisionError::protocol("decision response contains duplicate JSON keys")
        } else {
            DecisionError::protocol("decision response is not valid JSON")
        }
    })?;
    de.end()
        .map_err(|_| DecisionError::protocol("decision response contains trailing content"))?;
    Ok(root)
}

/// Strictly decode a generated JSON decision response without format repair or silent fallbacks.
pub fn decode_generated_response(
    request: &DecisionRequest,
    raw_text: &str,
    model: Option<String>,
    usage: Option<DecisionUsage>,
) -> Result<DecisionResponse, DecisionError> {
    request.validate()?;
    let mut root = parse_strict_json_object(raw_text)?;
    if root.len() != 1 {
        return Err(DecisionError::protocol(
            "generated decision response must contain only top-level 'answers'",
        ));
    }
    let answers_value = root.remove("answers").ok_or_else(|| {
        DecisionError::protocol("generated decision response missing top-level 'answers' object")
    })?;
    let raw_answers = match answers_value {
        Value::Object(map) => map,
        _ => {
            return Err(DecisionError::protocol(
                "generated decision 'answers' must be a JSON object",
            ));
        }
    };

    for key in raw_answers.keys() {
        if !request.questions.contains_key(key) {
            return Err(DecisionError::protocol_with_private(
                "generated decision response returned unknown question id",
                format!("unknown question id {key:?}"),
            ));
        }
    }

    let mut answers = BTreeMap::new();
    for id in request.questions.keys() {
        let entry = raw_answers.get(id).ok_or_else(|| {
            DecisionError::protocol_with_private(
                "generated decision response omitted a requested question",
                format!("missing answer for question {id:?}"),
            )
        })?;
        let strict: StrictGeneratedAnswer =
            serde_json::from_value(entry.clone()).map_err(|_| {
                DecisionError::protocol_with_private(
                    "generated decision answer has invalid schema or unknown fields",
                    format!("question {id:?} answer failed strict schema decode"),
                )
            })?;
        let answer = match strict {
            StrictGeneratedAnswer::Predicate {
                probability,
                confidence,
            } => DecisionAnswer::Predicate {
                probability,
                confidence,
            },
            StrictGeneratedAnswer::Choice {
                selected,
                probabilities,
                confidence,
            } => DecisionAnswer::Choice {
                selected,
                probabilities,
                confidence,
            },
            StrictGeneratedAnswer::Score {
                score,
                probabilities,
                confidence,
            } => DecisionAnswer::Score {
                score,
                probabilities,
                confidence,
            },
            StrictGeneratedAnswer::Refused { reason } => {
                if reason.trim().is_empty() {
                    return Err(DecisionError::protocol_with_private(
                        "generated refused answer requires a nonempty reason",
                        format!("question {id:?} refused reason was empty"),
                    ));
                }
                DecisionAnswer::Refused {
                    reason: sanitize(&reason, 1024),
                }
            }
            StrictGeneratedAnswer::Error { code, message } => {
                if message.trim().is_empty() {
                    return Err(DecisionError::protocol_with_private(
                        "generated error answer requires a nonempty message",
                        format!("question {id:?} error message was empty"),
                    ));
                }
                let code = match code {
                    Some(c) if c.trim().is_empty() => {
                        return Err(DecisionError::protocol_with_private(
                            "generated error answer code must be nonempty when set",
                            format!("question {id:?} error code was empty"),
                        ));
                    }
                    Some(c) => Some(sanitize(&c, 128)),
                    None => None,
                };
                DecisionAnswer::Error {
                    code,
                    message: sanitize(&message, 1024),
                }
            }
        };
        answers.insert(id.clone(), answer);
    }

    let answers = finalize_answers(request, answers)?;
    Ok(DecisionResponse {
        model,
        backend: Some(DecisionBackendKind::Generated),
        answers,
        usage,
    })
}
