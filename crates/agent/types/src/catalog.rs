//! Static identity for display and selection, never execution authority.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::resolution::{Resolution, ResolvedAgent, ToolProjection};
use crate::{AgentInfo, AgentMode, AgentRole, Variable};
use serde::{Deserialize, Serialize};

#[cfg(feature = "component-catalog")]
mod component;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIdentity {
    pub name: String,
    pub modes: Vec<ModeIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeIdentity {
    pub name: String,
    pub description: String,
    pub prompt: String,
    pub role: AgentRole,
}

impl From<&AgentInfo> for AgentIdentity {
    fn from(agent: &AgentInfo) -> Self {
        Self {
            name: agent.name.clone(),
            modes: agent
                .modes
                .iter()
                .map(|mode| ModeIdentity {
                    name: mode.name.clone(),
                    description: mode.description.clone(),
                    prompt: mode.prompt.clone(),
                    role: mode.role,
                })
                .collect(),
        }
    }
}

impl AgentIdentity {
    /// Selection metadata only. No tools, permissions or subscriptions are admitted.
    pub fn unresolved(&self) -> AgentInfo {
        AgentInfo {
            name: self.name.clone(),
            modes: self.modes.iter().map(|mode| AgentMode {
                name: mode.name.clone(),
                description: mode.description.clone(),
                prompt: mode.prompt.clone(),
                role: mode.role,
                permissions: Vec::new(),
            }).collect(),
            tools: Vec::new(),
            variables: Variable::default(),
            prompt_overrides: None,
            lifecycle_events: Vec::new(),
            round_hooks: Vec::new(),
            collaboration_events: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticCatalog(Vec<AgentIdentity>);

const MAX_BYTES: usize = 1024 * 1024;

/// Shared by the static reader and executable Agent admission.
pub const MAX_AGENTS: usize = 32;
pub const MAX_MODES: usize = 32;

pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl StaticCatalog {
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BYTES {
            return Err("agent catalog exceeds 1 MiB".into());
        }
        let agents: Vec<AgentIdentity> = serde_json::from_slice(bytes).map_err(|err| {
            // Do not include untrusted fields or prompt contents in diagnostics.
            format!(
                "agent catalog schema mismatch at line {}, column {}",
                err.line(),
                err.column()
            )
        })?;
        if !(1..=MAX_AGENTS).contains(&agents.len()) {
            return Err(format!("catalog requires 1..={MAX_AGENTS} agents"));
        }
        let mut names = BTreeSet::new();
        for agent in &agents {
            if !valid_name(&agent.name) {
                return Err("catalog agent name must match [A-Za-z0-9_-]{1,64}".into());
            }
            if !names.insert(&agent.name) {
                return Err("duplicate agent name in catalog".into());
            }
            if !(1..=MAX_MODES).contains(&agent.modes.len()) {
                return Err(format!("catalog agent requires 1..={MAX_MODES} modes"));
            }
            let mut modes = BTreeSet::new();
            for mode in &agent.modes {
                if !valid_name(&mode.name) {
                    return Err("catalog mode name must match [A-Za-z0-9_-]{1,64}".into());
                }
                if !modes.insert(&mode.name) {
                    return Err("duplicate mode name in catalog agent".into());
                }
                if mode.description.len() > 4096 || mode.prompt.len() > 65536 {
                    return Err(
                        "catalog mode description exceeds 4 KiB or prompt exceeds 64 KiB".into(),
                    );
                }
            }
        }
        Ok(Self(agents))
    }

    pub fn agents(&self) -> &[AgentIdentity] {
        &self.0
    }

    /// Validate the requested pair before Guest preparation. The Runtime still
    /// checks the role, Host and permissions independently at admission.
    pub fn resolve(
        &self,
        name: &str,
        mode: &str,
        prepare: impl FnOnce(AgentInfo) -> Resolution,
    ) -> Result<(ResolvedAgent, ToolProjection), String> {
        let Some(identity) = self.0.iter().find(|agent| agent.name == name) else {
            return Err("Selected Agent is not exported by this component".into());
        };
        if !identity
            .modes
            .iter()
            .any(|candidate| candidate.name == mode)
        {
            return Err("Selected mode is not available for this Agent".into());
        }
        let result = prepare(identity.unresolved());
        if let Resolution::Ready(agent) | Resolution::Degraded(agent) = &result
            && (agent.name != identity.name
                || agent.modes.len() != identity.modes.len()
                || agent
                    .modes
                    .iter()
                    .zip(&identity.modes)
                    .any(|(actual, expected)| {
                        actual.name != expected.name
                            || actual.role != expected.role
                            || actual.description != expected.description
                            || actual.prompt != expected.prompt
                    }))
        {
            return Err("Resolution changed the declared Agent identity".into());
        }
        result.into_parts(mode)
    }

    pub fn into_main_agents(self) -> Vec<AgentIdentity> {
        self.filtered(AgentRole::allows_main)
    }

    pub fn into_delegates(self) -> Vec<AgentIdentity> {
        self.filtered(AgentRole::allows_delegation)
    }

    fn filtered(mut self, allowed: fn(AgentRole) -> bool) -> Vec<AgentIdentity> {
        self.0.retain_mut(|agent| {
            agent.modes.retain(|mode| allowed(mode.role));
            !agent.modes.is_empty()
        });
        self.0
    }

    /// Compare the complete declaration, never a role-filtered presentation.
    pub fn verify_loaded(&self, loaded: &[AgentInfo]) -> Result<(), String> {
        if self.0.len() != loaded.len() {
            return Err("loaded agent count differs from the static catalog".into());
        }
        for agent in &self.0 {
            let actual = loaded
                .iter()
                .find(|item| item.name == agent.name)
                .ok_or("catalog agent is absent from the loaded component")?;
            if agent.modes.len() != actual.modes.len() {
                return Err("loaded mode count differs from the static catalog".into());
            }
            for mode in &agent.modes {
                let entry = actual
                    .modes
                    .iter()
                    .find(|item| item.name == mode.name)
                    .ok_or("catalog mode is absent from the loaded agent")?;
                if entry.role != mode.role {
                    return Err("loaded mode role differs from the static catalog".into());
                }
                if entry.description != mode.description || entry.prompt != mode.prompt {
                    return Err("loaded mode text differs from the static catalog".into());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
