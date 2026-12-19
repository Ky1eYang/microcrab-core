//! Supported System 1 decision wire protocols.
use crate::error::DecisionError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionProtocol {
    /// OpenAI Decisions API (`/v1/decisions`) and OpenAI-compatible vLLM decisions.
    Openai,
    /// Google Gemini Decisions API (`/v1beta/decisions`).
    Google,
    /// SystemOne decision API (`/v1/systemone`: TypeSafe AI Jev, Microsoft Foundry, vLLM).
    SystemOne,
}

impl DecisionProtocol {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Openai => "openai-decision",
            Self::Google => "google-decision",
            Self::SystemOne => "systemone",
        }
    }
}

impl fmt::Display for DecisionProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DecisionProtocol {
    type Err = DecisionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai-decision" | "openai-decisions" => Ok(Self::Openai),
            "google-decision" | "google-decisions" => Ok(Self::Google),
            "systemone" | "system-one" | "typesafe-decision" | "typesafe-decisions" => {
                Ok(Self::SystemOne)
            }
            other => Err(DecisionError::config_with_private(
                "unknown decision protocol; choose systemone, openai-decision or google-decision",
                format!("unknown decision protocol: {other}"),
            )),
        }
    }
}

impl Serialize for DecisionProtocol {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DecisionProtocol {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}
