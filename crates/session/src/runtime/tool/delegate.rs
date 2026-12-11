//! Delegate work to a creator-provided child-session executor after permission checks.
use super::{Tool, ToolContext};
use crate::Error;
use async_trait::async_trait;
use microcrab_protocol::ToolDefinition;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerDirection {
    #[default]
    Bidirectional,
    Outbound,
    Inbound,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerLinkSpec {
    pub agent_id: crate::state::communication::AgentId,
    #[serde(default)]
    pub direction: PeerDirection,
}

#[derive(Clone, Debug, Default)]
pub struct DelegateStartOptions {
    pub role: Option<String>,
    pub peers: Vec<PeerLinkSpec>,
    pub auto_allow: Vec<crate::policy::Permission>,
}

/// Own child assembly/execution through cancellation and deadline cleanup. Runtime
/// passes an explicit caller timeout only; omission does not synthesize a child
/// deadline. Implementations must observe cancellation, honor explicit deadlines and
/// acknowledge cleanup before returning a settled timeout as Error::Tool.
#[async_trait]
pub trait DelegateExecutor: Send + Sync {
    /// Session composition installs this weak parent control before publication.
    fn bind_parent(&self, _parent: std::sync::Weak<dyn DelegateParent>) {}
    async fn control(
        &self,
        _action: &str,
        _child_id: &str,
        _target: &str,
        _input: Option<&str>,
        _invocation: ToolContext,
    ) -> Result<super::ToolOutput, Error> {
        Err(Error::tool("delegate child control is unavailable"))
    }
    async fn control_with_references(
        &self,
        action: &str,
        child_id: &str,
        target: &str,
        input: Option<&str>,
        references: Vec<crate::state::reference::focus::FocusSelection>,
        invocation: ToolContext,
    ) -> Result<super::ToolOutput, Error> {
        if !references.is_empty() {
            return Err(Error::tool(
                "delegate executor does not support references on control actions",
            ));
        }
        self.control(action, child_id, target, input, invocation)
            .await
    }
    async fn link_peers(
        &self,
        _action: &str,
        _source_child_id: Option<&str>,
        _source_agent_id: Option<&str>,
        _peer_agent_id: &str,
        _direction: &str,
        _invocation: ToolContext,
    ) -> Result<super::ToolOutput, Error> {
        Err(Error::tool("delegate peer topology control is unavailable"))
    }

    async fn execute(
        &self,
        target: &str,
        input: &str,
        mode: Option<&str>,
        context_mode: &str,
        timeout_ms: Option<u64>,
        invocation: ToolContext,
    ) -> Result<String, Error>;

    /// Focused production extension. An older embedding executor may serve the
    /// unchanged persistent/no-selection path, but must never silently drop focus.
    #[expect(
        clippy::too_many_arguments,
        reason = "Public focused delegation keeps compatible target, mode, timeout, interaction, references and invocation parameters"
    )]
    async fn execute_focused_output(
        &self,
        target: &str,
        input: &str,
        mode: Option<&str>,
        context_mode: &str,
        timeout_ms: Option<u64>,
        interaction: crate::state::communication::SessionInteraction,
        references: Vec<crate::state::reference::focus::FocusSelection>,
        invocation: ToolContext,
    ) -> Result<super::ToolOutput, Error> {
        if interaction != crate::state::communication::SessionInteraction::Persistent
            || !references.is_empty()
        {
            return Err(Error::tool(
                "delegate executor does not support focused interaction",
            ));
        }
        self.execute_output(target, input, mode, context_mode, timeout_ms, invocation)
            .await
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Teamwork delegation preserves separate target, mode, interaction, references, topology options and invocation parameters"
    )]
    async fn execute_team_output(
        &self,
        target: &str,
        input: &str,
        mode: Option<&str>,
        context_mode: &str,
        timeout_ms: Option<u64>,
        interaction: crate::state::communication::SessionInteraction,
        references: Vec<crate::state::reference::focus::FocusSelection>,
        options: DelegateStartOptions,
        invocation: ToolContext,
    ) -> Result<super::ToolOutput, Error> {
        if options.role.is_some() || !options.peers.is_empty() {
            return Err(Error::tool(
                "delegate executor does not support peer topology options",
            ));
        }
        self.execute_focused_output(
            target,
            input,
            mode,
            context_mode,
            timeout_ms,
            interaction,
            references,
            invocation,
        )
        .await
    }
    /// Typed production path. Legacy embedding executors retain their inline
    /// result contract; assembled Creator executors override this with one
    /// Session-owned Buffered execution and acknowledged child cleanup.
    async fn execute_output(
        &self,
        target: &str,
        input: &str,
        mode: Option<&str>,
        context_mode: &str,
        timeout_ms: Option<u64>,
        invocation: ToolContext,
    ) -> Result<super::ToolOutput, Error> {
        self.execute(target, input, mode, context_mode, timeout_ms, invocation)
            .await
            .map(super::ToolOutput::text)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Delegate;
impl Delegate {
    pub fn definition() -> ToolDefinition {
        let auto_allow_schema = json!({
            "type": "array",
            "maxItems": 16,
            "description": "Optional child-only auto-allow rules for action=start; always requires explicit user approval before starting the child.",
            "items": {
                "type": "object",
                "additionalProperties": false,
                "required": ["tool"],
                "properties": {
                    "tool": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "args": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["pointer", "matcher"],
                            "properties": {
                                "pointer": {"type": "string", "maxLength": 512},
                                "matcher": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["kind", "value"],
                                    "properties": {
                                        "kind": {"type": "string", "enum": ["exact", "glob", "regex"]},
                                        "value": {"type": "string", "maxLength": 4096}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        ToolDefinition {
            attachment_types: Vec::new(),
            name: "delegate".into(),
            description: "Start an eligible sub-agent in an isolated child conversation sharing the authorized workspace without gaining permissions, or link/unlink same-lineage persistent sibling peers. The assembled executor returns a background execution handle; use job for committed replies and updates. State reports metadata, not reply bodies.".into(),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "allOf": [
                    {"if":{"properties":{"action":{"enum":["link","unlink"]}},"required":["action"]},"then":{"required":["peer_agent_id"]},"else":{"required":["target"]}},
                    {"if":{"properties":{"action":{"enum":["close","resume","link","unlink"]}},"required":["action"]},"then":{},"else":{"required":["input"]}}
                ],
                "properties": {
                    "action": {"type":"string","enum":["start","follow_up","resume","close","link","unlink"],"default":"start","description":"start creates a long-lived child; follow_up submits another child Turn; close waits for acknowledged cleanup; link/unlink manages same-lineage peer messaging edges."},
                    "child_id": {"type":"string","minLength":1,"description":"Exact child identity owned by this Session; required for follow_up/resume/close, optional source selector for link/unlink."},
                    "source_agent_id": {"type":"string","pattern":"^agt_[a-f0-9]{16}$","description":"Source persistent child AgentId for action=link/unlink when child_id is omitted."},
                    "peer_agent_id": {"type":"string","pattern":"^agt_[a-f0-9]{16}$","description":"Target persistent sibling AgentId for action=link/unlink."},
                    "direction": {"type":"string","enum":["bidirectional","directed"],"default":"bidirectional","description":"Edge direction for action=link/unlink (directed means source -> peer)."},
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Eligible agent or mode name listed in <state><delegatable_agents>. Required for start/follow_up/resume/close; null is invalid."
                    },
                    "input": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Focused task wording, 1..8192 UTF-8 bytes; mount longer material using references."
                    },
                    "role": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Optional teammate role label recorded on correspondent disclosures for action=start."
                    },
                    "peers": {
                        "type": "array",
                        "maxItems": 16,
                        "description": "Optional live persistent sibling peers to link with this child on action=start.",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["agent_id"],
                            "properties": {
                                "agent_id": {"type": "string", "pattern": "^agt_[a-f0-9]{16}$"},
                                "direction": {"type": "string", "enum": ["bidirectional", "outbound", "inbound"], "default": "bidirectional"}
                            }
                        }
                    },
                    "interaction": {"type":"string","enum":["persistent","return"],"default":"persistent"},
                    "references": {"type":"array","maxItems":32,"uniqueItems":true,"items":{"oneOf":[
                        {"type":"object","required":["section_id"],"additionalProperties":false,"properties":{"section_id":{"type":"string","minLength":1}}},
                        {"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string","minLength":1}}},
                        {"type":"object","required":["ref_id"],"additionalProperties":false,"properties":{"ref_id":{"type":"string","minLength":1,"maxLength":256}}}
                    ]}},
                    "mode": {
                        "type": "string",
                        "description": "Child mode. Omission selects the mode matching target, otherwise the first eligible mode in catalog order. Empty/whitespace-only strings also mean omission; null is invalid in the schema."
                    },
                    "context_mode": {
                        "type": "string",
                        "enum": ["clean"],
                        "default": "clean",
                        "description": "Initialize from input without copying the caller conversation. Omission defaults to 'clean', the only supported value; null is invalid."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Positive child deadline in milliseconds (unsigned 64-bit). Omission sets no deadline; null is invalid. The child executor handles deadline and cancellation cleanup before returning a settled timeout."
                    },
                    "auto_allow": auto_allow_schema
                }
            }),
        }
    }
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DelegatedAutoAllowInput {
    pub tool: String,
    #[serde(default)]
    pub args: Vec<crate::policy::ArgumentPredicate>,
}

pub(crate) fn parse_auto_allow(
    arguments: &Value,
) -> Result<Vec<crate::policy::Permission>, Error> {
    let Some(raw) = arguments.get("auto_allow") else {
        return Ok(Vec::new());
    };
    let entries: Vec<DelegatedAutoAllowInput> = serde_json::from_value(raw.clone())
        .map_err(|_| Error::tool("delegate auto_allow must be an array of {tool, args?} rules"))?;
    if entries.len() > 16 {
        return Err(Error::tool("delegate auto_allow exceeds 16 rules"));
    }
    let mut rules = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.tool.trim().is_empty() || matches!(entry.tool.as_str(), "delegate" | "escalate") {
            return Err(Error::tool("delegate auto_allow tool target is invalid"));
        }
        rules.push(crate::policy::Permission {
            agent: None,
            mode: None,
            tool: Some(crate::policy::Matcher::Exact(entry.tool)),
            args: entry.args,
            action: crate::policy::Action::Allow,
        });
    }
    if !rules.is_empty() {
        let preview = crate::policy::DelegatedGrant {
            grant_id: "preview".into(),
            delegate_call_id: "preview".into(),
            child_session_id: "preview".into(),
            target_agent: "preview".into(),
            target_mode: "preview".into(),
            project_id: None,
            parent_controller_id: 1,
            parent_revision: 1,
            rules: rules.clone(),
            revoked: false,
        };
        crate::policy::validate_delegated_grant(&preview)
            .map_err(|e| Error::tool_with_private("delegate auto_allow validation failed", e.to_string()))?;
    }
    Ok(rules)
}

pub(crate) async fn execute(
    executor: Option<&dyn DelegateExecutor>,
    arguments: &Value,
    invocation: ToolContext,
) -> Result<super::ToolOutput, Error> {
    invocation
        .ensure_admitted(None)
        .and_then(|()| invocation.ensure_admitted_arguments(arguments))
        .map_err(|e| e.into_runtime_error())?;
    invocation
        .begin_dispatch(None)
        .map_err(|e| e.into_runtime_error())?;
    execute_inner(executor, arguments, invocation).await
}

pub(crate) async fn execute_admitted(
    executor: Option<&dyn DelegateExecutor>,
    arguments: &Value,
    invocation: ToolContext,
) -> Result<super::ToolOutput, Error> {
    execute_inner(executor, arguments, invocation).await
}

async fn execute_inner(
    executor: Option<&dyn DelegateExecutor>,
    arguments: &Value,
    invocation: ToolContext,
) -> Result<super::ToolOutput, Error> {
    let snapshot = invocation.state.snapshot();
    if matches!(
        snapshot.session_kind,
        Some(crate::SessionKind::Delegated | crate::SessionKind::OneShot)
    ) || snapshot
        .communication
        .as_ref()
        .is_some_and(|communication| communication.identity.depth != 0)
    {
        return Err(Error::denied(
            "only a root conversational Session may delegate",
        ));
    }
    let action = arguments
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("start");
    if matches!(action, "link" | "unlink") {
        if arguments.get("auto_allow").is_some()
            || arguments.get("peers").is_some()
            || arguments.get("role").is_some()
        {
            return Err(Error::tool(
                "delegate link/unlink does not accept start-only options",
            ));
        }
        let source_child_id = arguments
            .get("child_id")
            .and_then(Value::as_str)
            .filter(|id| !id.trim().is_empty());
        let source_agent_id = arguments
            .get("source_agent_id")
            .and_then(Value::as_str)
            .filter(|id| !id.trim().is_empty());
        if source_child_id.is_none() && source_agent_id.is_none() {
            return Err(Error::tool(
                "delegate link/unlink requires child_id or source_agent_id",
            ));
        }
        let peer_agent_id = arguments
            .get("peer_agent_id")
            .and_then(Value::as_str)
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| Error::tool("delegate link/unlink requires peer_agent_id"))?;
        let direction = arguments
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("bidirectional");
        if !matches!(direction, "bidirectional" | "directed") {
            return Err(Error::tool(
                "delegate link/unlink direction must be bidirectional or directed",
            ));
        }
        return executor
            .ok_or_else(|| Error::tool("no child-session executor was supplied"))?
            .link_peers(
                action,
                source_child_id,
                source_agent_id,
                peer_agent_id,
                direction,
                invocation,
            )
            .await;
    }
    let target = arguments
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| Error::tool("delegate requires target"))?;
    if action != "start" {
        if arguments.get("auto_allow").is_some()
            || arguments.get("peers").is_some()
            || arguments.get("role").is_some()
        {
            return Err(Error::tool(
                "delegate auto_allow, role, and peers are valid only for action=start",
            ));
        }
        let child_id = arguments
            .get("child_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| Error::tool("delegate control requires child_id"))?;
        let references: Vec<crate::state::reference::focus::FocusSelection> = arguments
            .get("references")
            .map(|value| serde_json::from_value(value.clone()))
            .transpose()?
            .unwrap_or_default();
        if !references.is_empty() && action != "follow_up" {
            return Err(Error::tool(
                "delegate references on control actions are valid only for action=follow_up",
            ));
        }
        if references.len() > 16 {
            return Err(Error::tool(
                "delegate follow_up references exceeds 16 entries",
            ));
        }
        return executor
            .ok_or_else(|| Error::tool("no child-session executor was supplied"))?
            .control_with_references(
                action,
                child_id,
                target,
                arguments.get("input").and_then(Value::as_str),
                references,
                invocation,
            )
            .await;
    }
    let input = arguments
        .get("input")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| Error::tool("delegate requires input"))?;
    let mode = arguments
        .get("mode")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let context_mode = arguments
        .get("context_mode")
        .and_then(Value::as_str)
        .unwrap_or("clean");
    if context_mode != "clean" {
        return Err(Error::tool(
            "unsupported context_mode; currently only 'clean' is supported",
        ));
    }
    crate::budget::check(crate::LimitKind::InputBytes, input.len(), 8192)?;
    let interaction = arguments
        .get("interaction")
        .map(|value| serde_json::from_value(value.clone()))
        .transpose()?
        .unwrap_or(crate::state::communication::SessionInteraction::Persistent);
    let references = arguments
        .get("references")
        .map(|value| serde_json::from_value(value.clone()))
        .transpose()?
        .unwrap_or_default();
    let role = arguments
        .get("role")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| Error::tool("delegate role must be a string"))
                .map(str::to_owned)
        })
        .transpose()?;
    if let Some(role) = &role {
        crate::state::communication::CommunicationState::validate_role(role)?;
    }
    let peers: Vec<PeerLinkSpec> = arguments
        .get("peers")
        .map(|value| serde_json::from_value(value.clone()))
        .transpose()?
        .unwrap_or_default();
    if peers.len() > 16 {
        return Err(Error::tool("delegate peers exceeds 16 entries"));
    }
    let auto_allow = parse_auto_allow(arguments)?;
    let timeout_ms = arguments.get("timeout_ms").and_then(Value::as_u64);
    let executor = executor.ok_or_else(|| Error::tool("no child-session executor was supplied"))?;
    executor
        .execute_team_output(
            target,
            input,
            mode,
            context_mode,
            timeout_ms,
            interaction,
            references,
            DelegateStartOptions {
                role,
                peers,
                auto_allow,
            },
            invocation,
        )
        .await
}
#[async_trait]
impl Tool for Delegate {
    fn definition(&self) -> ToolDefinition {
        Self::definition()
    }
    async fn execute(
        &self,
        _arguments: Value,
        _invocation: ToolContext,
    ) -> Result<super::ToolOutput, Error> {
        Err(Error::tool(
            "delegate requires a configured Runtime child-session executor",
        ))
    }
}

/// One resolver owns both discovery and execution, including the default mode.
pub fn eligible_modes(
    agent: &microcrab_agent_types::AgentInfo,
    _caller_mode: Option<&str>,
) -> Vec<String> {
    agent
        .modes
        .iter()
        .filter(|mode| {
            matches!(
                mode.role,
                microcrab_agent_types::AgentRole::SubAgent | microcrab_agent_types::AgentRole::Both
            )
        })
        .map(|mode| mode.name.clone())
        .collect()
}
pub fn select_child(
    catalog: &[microcrab_agent_types::AgentInfo],
    caller_mode: Option<&str>,
    target: &str,
    requested_mode: Option<&str>,
) -> Result<(microcrab_agent_types::AgentInfo, String), Error> {
    let canonical = catalog.iter().any(|agent| agent.name == target);
    let mut selected_child = None;
    for agent in catalog {
        if canonical && agent.name != target {
            continue;
        }
        let modes = eligible_modes(agent, caller_mode);
        if agent.name != target && !modes.iter().any(|mode| mode == target) {
            continue;
        }
        let selected = match requested_mode {
            Some(mode) => modes.iter().find(|candidate| candidate.as_str() == mode),
            None => modes
                .iter()
                .find(|mode| mode.as_str() == target)
                .or_else(|| modes.first()),
        };
        if let Some(mode) = selected {
            if selected_child.is_some() {
                return Err(Error::denied(
                    "delegate target/mode is ambiguous; use a unique canonical agent name and explicit mode",
                ));
            }
            selected_child = Some((agent.clone(), mode.clone()));
        }
    }
    selected_child.ok_or_else(|| Error::denied("delegate target/mode is not an eligible sub-agent"))
}

/// Prepared dependency validation and conversational controls owned by Session.
#[async_trait]
pub trait DelegateParent: Send + Sync {
    async fn capture_focus(
        &self,
        selections: Vec<crate::state::reference::focus::FocusSelection>,
        invocation: &ToolContext,
    ) -> Result<crate::state::reference::focus::CapturedFocus, Error>;
    fn adopt_child(
        &self,
        target: &str,
        mode: Option<&str>,
        issuer_epoch: u64,
        child: &crate::Session,
        options: &DelegateStartOptions,
        invocation: &ToolContext,
    ) -> Result<(), Error>;
    fn link_child_peers(
        &self,
        action: &str,
        source_child_id: Option<&str>,
        source_agent_id: Option<&str>,
        peer_agent_id: &str,
        direction: &str,
        invocation: &ToolContext,
    ) -> Result<serde_json::Value, Error>;
    fn child_settled(
        &self,
        child_id: &str,
        target: &str,
        result: Result<(), crate::observation::diagnostics::ToolDiagnostic>,
    );
    async fn submit_child(
        &self,
        child_id: &str,
        target: &str,
        input: String,
    ) -> Result<crate::runtime::TurnOutcome, Error>;
    async fn submit_child_with_focus(
        &self,
        child_id: &str,
        target: &str,
        input: String,
        focus: crate::state::reference::focus::CapturedFocus,
    ) -> Result<crate::runtime::TurnOutcome, Error> {
        if !focus.snapshots.is_empty() || !focus.shared_refs.is_empty() {
            return Err(Error::tool("delegate parent does not support follow-up focus"));
        }
        self.submit_child(child_id, target, input).await
    }
    async fn resume_child(
        &self,
        child_id: &str,
        target: &str,
    ) -> Result<crate::runtime::TurnOutcome, Error>;
    async fn close_child(&self, child_id: &str, target: &str) -> Result<(), Error>;
}
