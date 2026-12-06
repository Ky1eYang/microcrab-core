//! Data contracts shared by agent guests, Hosts and runtime discovery.
//! Values remain JSON values throughout injection and template extraction.
#![forbid(unsafe_code)]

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInfo {
    pub name: String,
    pub modes: Vec<AgentMode>,
    pub tools: Vec<ToolDefinition>,
    pub variables: Variable,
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
}
