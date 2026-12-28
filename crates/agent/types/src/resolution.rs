//! Guest preparation result. Only the admitted projection is a frozen Epoch input.
use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::catalog::{AgentIdentity, ModeIdentity};
use crate::{
    AgentInfo, AgentMode, AgentPromptOverrides, CollaborationEventKind, LifecycleEventKind,
    RoundEdge, Variable,
};
use microcrab_permission::Permission;
use microcrab_protocol::ToolDefinition;
use serde::{Deserialize, Serialize};

/// An incompatible preparation has no model input or executable projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    Ready,
    Degraded,
}

/// The required Resolve payload cannot carry executable definitions or permissions.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedAgent {
    pub identity: AgentIdentity,
    pub mode: String,
    pub availability: Availability,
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

/// Preserve rule ordering within each mode. A list also lets the decoder reject
/// repeated mode keys instead of accepting JSON map last-write-wins behavior.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModePermissions {
    pub mode: String,
    pub permissions: Vec<Permission>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolProjection {
    pub agent: String,
    pub mode: String,
    pub tools: Vec<ToolDefinition>,
    pub permissions: Vec<ModePermissions>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Resolution {
    Ready(AgentInfo),
    Degraded(AgentInfo),
    Incompatible(String),
}

impl Resolution {
    /// Split a single Guest preparation. Projecting never calls the Guest again.
    pub(crate) fn into_parts(self, mode: &str) -> Result<(ResolvedAgent, ToolProjection), String> {
        let (availability, agent) = match self {
            Self::Ready(agent) => (Availability::Ready, agent),
            Self::Degraded(agent) => (Availability::Degraded, agent),
            Self::Incompatible(reason) => return Err(reason),
        };
        let mut permissions = Vec::new();
        let modes = agent
            .modes
            .into_iter()
            .map(|entry| {
                if !entry.permissions.is_empty() {
                    permissions.push(ModePermissions {
                        mode: entry.name.clone(),
                        permissions: entry.permissions,
                    });
                }
                ModeIdentity {
                    name: entry.name,
                    description: entry.description,
                    prompt: entry.prompt,
                    role: entry.role,
                }
            })
            .collect();
        let projection = ToolProjection {
            agent: agent.name.clone(),
            mode: mode.to_owned(),
            tools: agent.tools,
            permissions,
        };
        let resolved = ResolvedAgent {
            identity: AgentIdentity {
                name: agent.name,
                modes,
            },
            mode: mode.to_owned(),
            availability,
            variables: agent.variables,
            prompt_overrides: agent.prompt_overrides,
            lifecycle_events: agent.lifecycle_events,
            round_hooks: agent.round_hooks,
            collaboration_events: agent.collaboration_events,
        };
        Ok((resolved, projection))
    }
}

impl ResolvedAgent {
    /// Join only the selected Guest's projection. Runtime still validates tool
    /// schemas, implementations, Host availability and invocation authority.
    pub fn bind(
        self,
        expected: &AgentIdentity,
        selected_mode: &str,
        projection: Option<ToolProjection>,
    ) -> Result<AgentInfo, String> {
        if self.identity != *expected {
            return Err("Resolved Agent differs from the static identity".into());
        }
        if self.mode != selected_mode
            || !expected.modes.iter().any(|item| item.name == selected_mode)
        {
            return Err("Resolved mode differs from the selected mode".into());
        }
        let mut modes: Vec<_> = self
            .identity
            .modes
            .into_iter()
            .map(|entry| AgentMode {
                name: entry.name,
                description: entry.description,
                prompt: entry.prompt,
                role: entry.role,
                permissions: Vec::new(),
            })
            .collect();
        let tools = if let Some(projection) = projection {
            if projection.agent != self.identity.name || projection.mode != self.mode {
                return Err("Tool projection belongs to a different Agent or mode".into());
            }
            let mut seen = BTreeSet::new();
            for entry in projection.permissions {
                let mode = modes
                    .iter_mut()
                    .find(|item| item.name == entry.mode)
                    .ok_or("Tool projection references an undeclared mode")?;
                if !seen.insert(entry.mode) {
                    return Err("Duplicate mode in projected permissions".into());
                }
                mode.permissions = entry.permissions;
            }
            projection.tools
        } else {
            Vec::new()
        };
        Ok(AgentInfo {
            name: self.identity.name,
            modes,
            tools,
            variables: self.variables,
            prompt_overrides: self.prompt_overrides,
            lifecycle_events: self.lifecycle_events,
            round_hooks: self.round_hooks,
            collaboration_events: self.collaboration_events,
        })
    }
}

/// One outstanding projection per Guest instance. Never carry an earlier
/// selection through failed Host lookup, bootstrap decoding or preparation.
#[derive(Default)]
pub struct PendingProjection(Option<String>);

impl PendingProjection {
    pub fn prepare(
        &mut self,
        bootstrap: &str,
        has_tools: bool,
        resolve: impl FnOnce(&Variable) -> Result<(ResolvedAgent, ToolProjection), String>,
    ) -> Result<String, String> {
        self.0 = None;
        let view: Variable = serde_json::from_str(bootstrap)
            .map_err(|_| "Resolve bootstrap must be a JSON object")?;
        let (resolved, projection) = resolve(&view)?;
        let metadata = serde_json::to_string(&resolved).map_err(|e| e.to_string())?;
        if has_tools {
            self.0 = Some(serde_json::to_string(&projection).map_err(|e| e.to_string())?);
        } else if !projection.tools.is_empty() || !projection.permissions.is_empty() {
            return Err("Agent without Tools cannot project tools or permissions".into());
        }
        Ok(metadata)
    }

    pub fn take(&mut self) -> Result<String, String> {
        self.0
            .take()
            .ok_or_else(|| "No unconsumed Resolve projection".into())
    }
}

#[cfg(test)]
mod tests;
