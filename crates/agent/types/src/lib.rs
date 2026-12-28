//! Data contracts shared by agent guests, Hosts and runtime discovery.
//! Values remain JSON values throughout injection and template extraction.
#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod catalog;
pub mod resolution;

use alloc::string::String;
use alloc::vec::Vec;
use microcrab_protocol::ToolDefinition;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

/// Canonical bare MIME witness for a private stream. It describes the declared
/// content, not a validation of the bytes. Use application/octet-stream when unknown.
pub fn is_capture_mime(value: &str) -> bool {
    fn token(value: &str) -> bool {
        !value.is_empty()
            && value.as_bytes()[0].is_ascii_alphanumeric()
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$&^_.+-".contains(&byte)
            })
    }
    value.len() <= 127
        && value
            .split_once('/')
            .is_some_and(|(major, minor)| token(major) && token(minor))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPromptOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_compact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_review: Option<String>,
}

impl AgentPromptOverrides {
    pub fn is_empty(&self) -> bool {
        self.compact.is_none()
            && self.auto_compact.is_none()
            && self.rename.is_none()
            && self.action_review.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleEventKind {
    AfterCompactSummary,
    BeforeEnterEpoch,
    OnSessionRestored,
    BeforeSessionClose,
    OnTurnEnded,
    OnModeChanged,
    BeforeTurnComplete,
    OnTurnStarted,
}

impl LifecycleEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AfterCompactSummary => "after-compact-summary",
            Self::BeforeEnterEpoch => "before-enter-epoch",
            Self::OnSessionRestored => "on-session-restored",
            Self::BeforeSessionClose => "before-session-close",
            Self::OnTurnEnded => "on-turn-ended",
            Self::OnModeChanged => "on-mode-changed",
            Self::BeforeTurnComplete => "before-turn-complete",
            Self::OnTurnStarted => "on-turn-started",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoundEdge {
    BeforeRound,
    AfterRound,
}

impl RoundEdge {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeforeRound => "before-round",
            Self::AfterRound => "after-round",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CollaborationEventKind {
    ChildCreated,
    ChildTurnSettled,
    ChildClosed,
    PeerEdgeChanged,
    MessageReceived,
}

impl CollaborationEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChildCreated => "child-created",
            Self::ChildTurnSettled => "child-turn-settled",
            Self::ChildClosed => "child-closed",
            Self::PeerEdgeChanged => "peer-edge-changed",
            Self::MessageReceived => "message-received",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompactTrigger {
    User,
    Auto,
    #[serde(rename = "self")]
    SelfTriggered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EpochReason {
    Compact,
    Rollback,
    EnvironmentRefresh,
    ProtocolChange,
    Initial,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInfo {
    pub name: String,
    pub modes: Vec<AgentMode>,
    pub tools: Vec<ToolDefinition>,
    pub variables: Variable,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_overrides: Option<AgentPromptOverrides>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_events: Vec<LifecycleEventKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub round_hooks: Vec<RoundEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collaboration_events: Vec<CollaborationEventKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMode {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Agent-owned literal instructions; never evaluated as a template.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt: String,
    pub role: AgentRole,
    #[serde(default)]
    pub permissions: Vec<microcrab_permission::Permission>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    MainAgent,
    SubAgent,
    Both,
}

impl AgentRole {
    pub fn allows_main(self) -> bool {
        matches!(self, Self::MainAgent | Self::Both)
    }

    pub fn allows_delegation(self) -> bool {
        matches!(self, Self::SubAgent | Self::Both)
    }
}

/// Independent agent-owned variables; deserialization rejects non-object JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Variable(Map<String, Value>);

impl Variable {
    pub fn new(values: Map<String, Value>) -> Self {
        Self(values)
    }
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }
    pub fn extract<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, serde_json::Error> {
        self.get(name)
            .cloned()
            .map(serde_json::from_value)
            .transpose()
    }
    pub fn inject(
        &mut self,
        name: impl Into<String>,
        value: impl Serialize,
    ) -> Result<Option<Value>, serde_json::Error> {
        Ok(self.0.insert(name.into(), serde_json::to_value(value)?))
    }
    pub fn values(&self) -> &Map<String, Value> {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hint {
    pub name: String,
    pub description: String,
}

pub use microcrab_protocol::{
    HostFeatures, HostInfo, HostResources, OsFamily, PythonInfo, VirtualShellInfo,
};

#[cfg(test)]
mod tests {
    #[test]
    fn legacy_agent_bytes_remain_exact_without_media_declarations() {
        use microcrab_protocol::AttachmentType;

        let bytes = r#"{"name":"legacy","modes":[],"tools":[{"name":"vision","description":"","parameters":{}}],"variables":{}}"#;
        let mut agent: super::AgentInfo = serde_json::from_str(bytes).unwrap();
        assert!(agent.tools[0].attachment_types.is_empty());
        assert_eq!(serde_json::to_string(&agent).unwrap(), bytes);
        agent.tools[0].attachment_types = vec![
            AttachmentType::Image,
            AttachmentType::Audio,
            AttachmentType::Video,
            AttachmentType::Binary,
        ];
        let encoded = serde_json::to_vec(&agent).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&encoded).unwrap()["tools"][0]
                ["attachment_types"],
            serde_json::json!(["image", "audio", "video", "binary"])
        );
        assert_eq!(
            serde_json::from_slice::<super::AgentInfo>(&encoded).unwrap(),
            agent
        );
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn variables_preserve_structured_values_and_typed_extraction() {
        let mut variables = Variable::default();
        variables
            .inject(
                "rules",
                vec![Rule {
                    name: "cwd".into(),
                    description: "Use the Host root".into(),
                }],
            )
            .unwrap();
        variables
            .inject("nested", json!({"enabled":true,"limit":7}))
            .unwrap();
        assert_eq!(
            variables.get("nested"),
            Some(&json!({"enabled":true,"limit":7}))
        );
        assert_eq!(
            variables.extract::<Vec<Rule>>("rules").unwrap().unwrap()[0].name,
            "cwd"
        );
        assert!(variables.extract::<String>("nested").is_err());
        assert!(variables.extract::<Value>("absent").unwrap().is_none());
        assert!(serde_json::from_value::<Variable>(json!([])).is_err());
        assert_eq!(
            serde_json::to_value(AgentRole::MainAgent).unwrap(),
            "main_agent"
        );
    }
}

#[cfg(test)]
mod mode_metadata_tests {
    use super::*;
    #[test]
    fn historical_modes_round_trip_without_inventing_empty_metadata() {
        let frozen = serde_json::json!({"name":"historical","role":"both","permissions":[]});
        let mode: AgentMode = serde_json::from_value(frozen.clone()).unwrap();
        assert!(mode.description.is_empty());
        assert!(mode.prompt.is_empty());
        assert_eq!(serde_json::to_value(mode).unwrap(), frozen);
    }

    #[test]
    fn prompt_overrides_round_trip_and_reject_unknown_fields() {
        let raw = serde_json::json!({
            "name": "custom",
            "modes": [],
            "tools": [],
            "variables": {},
            "prompt_overrides": {
                "compact": "CUSTOM COMPACT {{ user_input }}",
                "action_review": "REVIEW {{ tool }}"
            }
        });
        let parsed: AgentInfo = serde_json::from_value(raw.clone()).unwrap();
        let overrides = parsed.prompt_overrides.as_ref().unwrap();
        assert_eq!(overrides.compact.as_deref(), Some("CUSTOM COMPACT {{ user_input }}"));
        assert!(overrides.auto_compact.is_none());
        assert!(overrides.rename.is_none());
        assert_eq!(overrides.action_review.as_deref(), Some("REVIEW {{ tool }}"));
        assert!(!overrides.is_empty());
        assert_eq!(serde_json::to_value(&parsed).unwrap(), raw);

        let bad = serde_json::json!({
            "name": "bad",
            "modes": [],
            "tools": [],
            "variables": {},
            "prompt_overrides": {
                "system": "FORBIDDEN"
            }
        });
        assert!(serde_json::from_value::<AgentInfo>(bad).is_err());
    }

    #[test]
    fn lifecycle_events_round_trip_and_skip_when_empty() {
        let bare = serde_json::json!({
            "name": "bare",
            "modes": [],
            "tools": [],
            "variables": {}
        });
        let parsed_bare: AgentInfo = serde_json::from_value(bare.clone()).unwrap();
        assert!(parsed_bare.lifecycle_events.is_empty());
        assert_eq!(serde_json::to_value(&parsed_bare).unwrap(), bare);

        let with_events = serde_json::json!({
            "name": "hooked",
            "modes": [],
            "tools": [],
            "variables": {},
            "lifecycle_events": ["after-compact-summary", "before-enter-epoch"]
        });
        let parsed_hooked: AgentInfo = serde_json::from_value(with_events.clone()).unwrap();
        assert_eq!(
            parsed_hooked.lifecycle_events,
            vec![
                LifecycleEventKind::AfterCompactSummary,
                LifecycleEventKind::BeforeEnterEpoch
            ]
        );
        assert_eq!(serde_json::to_value(&parsed_hooked).unwrap(), with_events);
    }

    #[test]
    fn round_hooks_round_trip_and_skip_when_empty() {
        let bare = serde_json::json!({
            "name": "bare",
            "modes": [],
            "tools": [],
            "variables": {}
        });
        let parsed_bare: AgentInfo = serde_json::from_value(bare.clone()).unwrap();
        assert!(parsed_bare.round_hooks.is_empty());
        assert_eq!(serde_json::to_value(&parsed_bare).unwrap(), bare);

        let with_rounds = serde_json::json!({
            "name": "round-hooked",
            "modes": [],
            "tools": [],
            "variables": {},
            "round_hooks": ["before-round", "after-round"]
        });
        let parsed: AgentInfo = serde_json::from_value(with_rounds.clone()).unwrap();
        assert_eq!(
            parsed.round_hooks,
            vec![RoundEdge::BeforeRound, RoundEdge::AfterRound]
        );
        assert_eq!(serde_json::to_value(&parsed).unwrap(), with_rounds);
    }

    #[test]
    fn collaboration_events_round_trip_and_skip_when_empty() {
        let bare = serde_json::json!({
            "name": "bare",
            "modes": [],
            "tools": [],
            "variables": {}
        });
        let parsed_bare: AgentInfo = serde_json::from_value(bare.clone()).unwrap();
        assert!(parsed_bare.collaboration_events.is_empty());
        assert_eq!(serde_json::to_value(&parsed_bare).unwrap(), bare);

        let with_collab = serde_json::json!({
            "name": "orch",
            "modes": [],
            "tools": [],
            "variables": {},
            "collaboration_events": ["child-created", "child-turn-settled", "peer-edge-changed", "message-received"]
        });
        let parsed: AgentInfo = serde_json::from_value(with_collab.clone()).unwrap();
        assert_eq!(
            parsed.collaboration_events,
            vec![
                CollaborationEventKind::ChildCreated,
                CollaborationEventKind::ChildTurnSettled,
                CollaborationEventKind::PeerEdgeChanged,
                CollaborationEventKind::MessageReceived,
            ]
        );
        assert_eq!(serde_json::to_value(&parsed).unwrap(), with_collab);
    }
}
