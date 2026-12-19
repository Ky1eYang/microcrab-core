//! Provider-neutral System 1 decision request, question, answer, and usage AST.
use crate::error::DecisionError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionMessage {
    pub role: String,
    pub content: String,
}

/// Shared evaluation input across System 1 decision models.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DecisionInput {
    Text(String),
    Messages(Vec<DecisionMessage>),
    Json(Value),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChoiceOption {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreLevel {
    pub label: String,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DecisionQuestion {
    Predicate {
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        criteria: Option<Vec<String>>,
    },
    Choice {
        prompt: String,
        options: Vec<ChoiceOption>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        criteria: Option<Vec<String>>,
    },
    Score {
        prompt: String,
        levels: Vec<ScoreLevel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        criteria: Option<Vec<String>>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub input: DecisionInput,
    pub questions: BTreeMap<String, DecisionQuestion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DecisionAnswer {
    Predicate {
        probability: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f64>,
    },
    Choice {
        selected: String,
        #[serde(default)]
        probabilities: BTreeMap<String, f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f64>,
    },
    Score {
        score: f64,
        #[serde(default)]
        probabilities: BTreeMap<String, f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f64>,
    },
    Refused {
        reason: String,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        message: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionUsage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionBackendKind {
    Native,
    Generated,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<DecisionBackendKind>,
    pub answers: BTreeMap<String, DecisionAnswer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<DecisionUsage>,
}

impl DecisionRequest {
    pub fn validate(&self) -> Result<(), DecisionError> {
        if self.questions.is_empty() {
            return Err(DecisionError::config(
                "decision request must contain at least one question",
            ));
        }
        match &self.input {
            DecisionInput::Text(text) if text.trim().is_empty() => {
                return Err(DecisionError::config(
                    "decision input text must be nonempty",
                ));
            }
            DecisionInput::Messages(messages) if messages.is_empty() => {
                return Err(DecisionError::config(
                    "decision message list must be nonempty",
                ));
            }
            _ => {}
        }
        for (id, question) in &self.questions {
            if id.trim().is_empty() {
                return Err(DecisionError::config(
                    "decision question id must be nonempty",
                ));
            }
            match question {
                DecisionQuestion::Predicate { prompt, .. } => {
                    if prompt.trim().is_empty() {
                        return Err(DecisionError::config(
                            "decision question prompt must be nonempty",
                        ));
                    }
                }
                DecisionQuestion::Choice {
                    prompt, options, ..
                } => {
                    if prompt.trim().is_empty() {
                        return Err(DecisionError::config(
                            "decision question prompt must be nonempty",
                        ));
                    }
                    if options.len() < 2 {
                        return Err(DecisionError::config(
                            "choice decision question requires at least two options",
                        ));
                    }
                    let mut seen = HashSet::with_capacity(options.len());
                    for option in options {
                        if option.label.trim().is_empty() || !seen.insert(option.label.as_str()) {
                            return Err(DecisionError::config(
                                "choice option labels must be nonempty and unique",
                            ));
                        }
                    }
                }
                DecisionQuestion::Score { prompt, levels, .. } => {
                    if prompt.trim().is_empty() {
                        return Err(DecisionError::config(
                            "decision question prompt must be nonempty",
                        ));
                    }
                    if levels.len() < 2 {
                        return Err(DecisionError::config(
                            "score decision question requires at least two levels",
                        ));
                    }
                    let mut seen = HashSet::with_capacity(levels.len());
                    for level in levels {
                        if level.label.trim().is_empty() || !seen.insert(level.label.as_str()) {
                            return Err(DecisionError::config(
                                "score level labels must be nonempty and unique",
                            ));
                        }
                        if !level.value.is_finite() {
                            return Err(DecisionError::config(
                                "score level values must be finite numbers",
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_probability(value: f64, label: &str) -> Result<f64, DecisionError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(DecisionError::protocol_with_private(
            "decision probability is out of [0.0, 1.0] range",
            format!("{label} probability {value} is not finite in [0.0, 1.0]"),
        ));
    }
    Ok(value)
}

pub(crate) fn validate_probability_map(
    raw: Option<&serde_json::Map<String, Value>>,
    field_label: &str,
) -> Result<BTreeMap<String, f64>, DecisionError> {
    let mut map = BTreeMap::new();
    let Some(raw) = raw else {
        return Ok(map);
    };
    for (key, value) in raw {
        let p = value.as_f64().ok_or_else(|| {
            DecisionError::protocol_with_private(
                "decision probability map entry must be numeric",
                format!("{field_label}.{key} is not numeric"),
            )
        })?;
        validate_probability(p, key)?;
        map.insert(key.clone(), p);
    }
    Ok(map)
}

const PROBABILITY_SIMPLEX_TOLERANCE: f64 = 0.02;

fn validate_probability_distribution(
    id: &str,
    probabilities: &BTreeMap<String, f64>,
    allowed_labels: &[&str],
    kind: &str,
) -> Result<(), DecisionError> {
    if probabilities.is_empty() {
        return Ok(());
    }
    let mut sum = 0.0_f64;
    for (label, value) in probabilities {
        validate_probability(*value, label)?;
        if !allowed_labels.contains(&label.as_str()) {
            return Err(DecisionError::protocol_with_private(
                "decision probability distribution contains an unknown label",
                format!("question {id} {kind} probabilities included unknown label {label:?}"),
            ));
        }
        sum += *value;
    }
    if !sum.is_finite() || (sum - 1.0).abs() > PROBABILITY_SIMPLEX_TOLERANCE {
        return Err(DecisionError::protocol_with_private(
            "decision probability distribution must sum to 1.0",
            format!("question {id} {kind} probabilities summed to {sum:.6}"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_answer_against_question(
    id: &str,
    question: &DecisionQuestion,
    answer: &DecisionAnswer,
) -> Result<(), DecisionError> {
    match (question, answer) {
        (_, DecisionAnswer::Refused { .. } | DecisionAnswer::Error { .. }) => Ok(()),
        (
            DecisionQuestion::Predicate { .. },
            DecisionAnswer::Predicate {
                probability,
                confidence,
            },
        ) => {
            validate_probability(*probability, id)?;
            if let Some(c) = confidence {
                validate_probability(*c, "confidence")?;
            }
            Ok(())
        }
        (
            DecisionQuestion::Choice { options, .. },
            DecisionAnswer::Choice {
                selected,
                probabilities,
                confidence,
            },
        ) => {
            let allowed: Vec<&str> = options.iter().map(|opt| opt.label.as_str()).collect();
            if !allowed.contains(&selected.as_str()) {
                return Err(DecisionError::protocol_with_private(
                    "choice answer selected an unknown option label",
                    format!("question {id} selected unknown option {selected:?}"),
                ));
            }
            validate_probability_distribution(id, probabilities, &allowed, "choice")?;
            if let Some(c) = confidence {
                validate_probability(*c, "confidence")?;
            }
            Ok(())
        }
        (
            DecisionQuestion::Score { levels, .. },
            DecisionAnswer::Score {
                score,
                probabilities,
                confidence,
            },
        ) => {
            if !score.is_finite() {
                return Err(DecisionError::protocol_with_private(
                    "score answer is not finite",
                    format!("question {id} returned non-finite score"),
                ));
            }
            let min_val = levels.iter().map(|l| l.value).fold(f64::INFINITY, f64::min);
            let max_val = levels
                .iter()
                .map(|l| l.value)
                .fold(f64::NEG_INFINITY, f64::max);
            if levels.is_empty() || !min_val.is_finite() || !max_val.is_finite() {
                return Err(DecisionError::config(
                    "score decision question must define finite rubric bounds",
                ));
            }
            if *score < min_val || *score > max_val {
                return Err(DecisionError::protocol_with_private(
                    "score answer is outside rubric bounds",
                    format!(
                        "question {id} score {score} is outside rubric bounds [{min_val}, {max_val}]"
                    ),
                ));
            }
            let allowed: Vec<&str> = levels.iter().map(|l| l.label.as_str()).collect();
            validate_probability_distribution(id, probabilities, &allowed, "score")?;
            if let Some(c) = confidence {
                validate_probability(*c, "confidence")?;
            }
            Ok(())
        }
        _ => Err(DecisionError::protocol_with_private(
            "decision answer type does not match requested question",
            format!("question {id} answer variant mismatch"),
        )),
    }
}

pub(crate) fn finalize_answers(
    request: &DecisionRequest,
    answers: BTreeMap<String, DecisionAnswer>,
) -> Result<BTreeMap<String, DecisionAnswer>, DecisionError> {
    for (id, question) in &request.questions {
        let Some(answer) = answers.get(id) else {
            return Err(DecisionError::protocol_with_private(
                "decision response omitted a requested question",
                format!("missing answer for question {id:?}"),
            ));
        };
        validate_answer_against_question(id, question, answer)?;
    }
    Ok(answers)
}
