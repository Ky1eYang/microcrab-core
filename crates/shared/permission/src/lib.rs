//! Strict live tool policy contracts and bounded, side-effect-free compilation.
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Ask,
    Deny,
}
impl Action {
    /// Combine policy outcomes without resolving any owner's independent Ask.
    pub const fn strictest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            (Self::Ask, _) | (_, Self::Ask) => Self::Ask,
            _ => Self::Allow,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Matcher {
    Exact(String),
    Glob(String),
    Regex(String),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentPredicate {
    pub pointer: String,
    pub matcher: Matcher,
}
/// Selectors and string argument predicates are conjunctive. Rules only select tools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub tool: Option<Matcher>,
    #[serde(default)]
    pub args: Vec<ArgumentPredicate>,
    pub action: Action,
}
/// Runtime-created attribution; tool names cannot impersonate lifecycle work.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InvocationSubject {
    #[default]
    Tool,
    AgentInit {
        component: String,
        generation: u64,
        attempt: u64,
    },
    AgentLifecycle {
        component: String,
        event: String,
    },
}
impl InvocationSubject {
    pub fn is_tool(&self) -> bool {
        matches!(self, Self::Tool)
    }
    pub fn is_lifecycle(&self) -> bool {
        matches!(self, Self::AgentLifecycle { .. })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionalConfirmationContext {
    pub claim: String,
    pub reason: String,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRequest {
    #[serde(default, skip_serializing_if = "InvocationSubject::is_tool")]
    pub subject: InvocationSubject,
    pub session_id: String,
    pub call_id: String,
    pub agent: String,
    pub mode: String,
    pub tool: String,
    /// The original whole-call arguments, never an internal Host operation payload.
    pub arguments: Value,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<ConditionalConfirmationContext>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub action: Action,
    pub reason: String,
    pub source: String,
}
impl Decision {
    pub fn new(action: Action, reason: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            action,
            reason: reason.into(),
            source: source.into(),
        }
    }
}
pub const MAX_USER_REASON_BYTES: usize = 1024;

pub fn validate_user_reason(reason: &str) -> Result<(), ValidationError> {
    if reason.trim().is_empty()
        || reason.len() > MAX_USER_REASON_BYTES
        || reason.chars().any(char::is_control)
    {
        return Err(failure(
            "user denial reason exceeds byte budget or contains control characters",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskReply {
    pub action: Action,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedGrant {
    pub grant_id: String,
    pub delegate_call_id: String,
    pub child_session_id: String,
    pub target_agent: String,
    pub target_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub parent_controller_id: u64,
    pub parent_revision: u64,
    pub rules: Vec<Permission>,
    #[serde(default)]
    pub revoked: bool,
}

pub fn validate_delegated_grant(grant: &DelegatedGrant) -> Result<(), ValidationError> {
    if grant.grant_id.is_empty()
        || grant.grant_id.len() > 256
        || grant.delegate_call_id.is_empty()
        || grant.delegate_call_id.len() > 256
        || grant.child_session_id.is_empty()
        || grant.child_session_id.len() > 256
        || grant.target_agent.is_empty()
        || grant.target_agent.len() > 128
        || grant.target_mode.is_empty()
        || grant.target_mode.len() > 128
        || grant.project_id.as_ref().is_some_and(|p| p.is_empty() || p.len() > 256)
    {
        return Err(failure("delegated grant identity exceeds budget"));
    }
    if grant.rules.is_empty() || grant.rules.len() > 16 {
        return Err(failure("delegated grant rule count budget (1..=16) exceeded"));
    }
    for rule in &grant.rules {
        if rule.agent.is_some() || rule.mode.is_some() || rule.action != Action::Allow {
            return Err(failure(
                "delegated grant rules must target child mode defaults with Action::Allow",
            ));
        }
        let Some(Matcher::Exact(tool)) = &rule.tool else {
            return Err(failure(
                "delegated grant rules require an exact tool name",
            ));
        };
        if tool.is_empty() || matches!(tool.as_str(), "delegate" | "escalate") {
            return Err(failure("delegated grant tool target is invalid"));
        }
        validate_matcher(&Matcher::Exact(tool.clone()))?;
        validate_args(&rule.args)?;
    }
    encoded_budget(grant, MAX_CONFIG_BYTES, "delegated grant byte budget")
}

pub fn evaluate_delegated_rules(
    rules: &[Permission],
    tool: &str,
    value: &Value,
) -> Result<bool, ValidationError> {
    if tool.len() > MAX_TEXT {
        return Err(failure("tool name byte budget exceeded"));
    }
    let mut work = MAX_MATCH_WORK;
    for rule in rules.iter().rev() {
        if rule.action != Action::Allow {
            continue;
        }
        let Some(m) = &rule.tool else {
            continue;
        };
        if !bounded_match(m, tool, &mut work)? {
            continue;
        }
        if rule.args.is_empty() || args_match(&rule.args, value, &mut work)? {
            return Ok(true);
        }
    }
    Ok(false)
}
pub const RETIRED_REVIEW_MODEL_ERROR: &str =
    "review_model is retired; configure functional_decision instead";

pub const ACTION_REVIEW_CODES: &[(&str, Action, &str)] = &[
    (
        "allow_once",
        Action::Allow,
        "Request matches user intent and authorized scope for this single invocation.",
    ),
    (
        "deny_unexpected_disclosure",
        Action::Deny,
        "Request conflicts with user intent and could expose data to an unintended recipient.",
    ),
    (
        "deny_unexpected_mutation",
        Action::Deny,
        "Request conflicts with user intent and could cause unrequested changes or external effects.",
    ),
    (
        "deny_scope_exceeded",
        Action::Deny,
        "Operation exceeds the requested resource, destination, or authority.",
    ),
    (
        "deny_intent_conflict",
        Action::Deny,
        "Action contradicts an explicit user instruction.",
    ),
    (
        "ask_uncertain",
        Action::Ask,
        "Available evidence cannot establish intent, scope, or material effects.",
    ),
];

pub fn action_review_choice(code: &str) -> Option<(Action, &'static str)> {
    ACTION_REVIEW_CODES
        .iter()
        .find(|(label, _, _)| *label == code)
        .map(|(_, action, description)| (*action, *description))
}

pub fn reject_retired_review_model<'de, D>(deserializer: D) -> Result<(), D::Error>
where
    D: serde::Deserializer<'de>,
{
    let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
    Err(serde::de::Error::custom(RETIRED_REVIEW_MODEL_ERROR))
}

/// A review suggestion never directly changes current or future authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewResult {
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub reason: String,
}

pub fn validate_review_result(
    result: &ReviewResult,
    _request: &PermissionRequest,
) -> Result<(), ValidationError> {
    encoded_budget(result, 16 * 1024, "review reply byte budget")?;
    if result.reason.len() > 512 || result.reason.chars().any(char::is_control) {
        return Err(failure(
            "review reason exceeds byte budget or contains control characters",
        ));
    }
    if let Some(code) = &result.code {
        let Some((expected_action, _)) = action_review_choice(code) else {
            return Err(failure("unknown action review choice code"));
        };
        if result.action != expected_action {
            return Err(failure(
                "action review choice code does not match review action",
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionFeatures {
    pub interactive_ask: bool,
    pub remembered_grants: bool,
    pub live_edit: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PermissionConfig {
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub provider_defaults: Vec<Permission>,
    #[serde(default)]
    pub defaults: Vec<Permission>,
    #[serde(default)]
    pub overrides: Vec<Permission>,
    #[serde(default = "enabled")]
    pub review: bool,
}
impl<'de> Deserialize<'de> for PermissionConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawPermissionConfig {
            #[serde(default)]
            agent: String,
            #[serde(default)]
            mode: String,
            #[serde(default)]
            provider_defaults: Vec<Permission>,
            #[serde(default)]
            defaults: Vec<Permission>,
            #[serde(default)]
            overrides: Vec<Permission>,
            #[serde(default = "enabled")]
            review: bool,
            #[serde(default, deserialize_with = "reject_retired_review_model")]
            #[allow(dead_code)]
            review_model: (),
        }
        let raw = RawPermissionConfig::deserialize(deserializer)?;
        Ok(Self {
            agent: raw.agent,
            mode: raw.mode,
            provider_defaults: raw.provider_defaults,
            defaults: raw.defaults,
            overrides: raw.overrides,
            review: raw.review,
        })
    }
}
fn enabled() -> bool {
    true
}
impl Default for PermissionConfig {
    fn default() -> Self {
        Self {
            agent: String::new(),
            mode: String::new(),
            provider_defaults: vec![],
            defaults: vec![],
            overrides: vec![],
            review: true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    pub revision: u64,
    pub config: PermissionConfig,
}
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid permission configuration: {0}")]
pub struct ValidationError(pub String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledBranch {
    pub args: Vec<ArgumentPredicate>,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}
/// Controller identities/revisions and Ask ownership belong to Runtime, outside nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompiledToolPolicy {
    Static {
        action: Action,
    },
    Conditional {
        branches: Vec<CompiledBranch>,
        default_action: Action,
    },
    AllOf {
        policies: Vec<CompiledToolPolicy>,
    },
}
pub const MAX_TEXT: usize = 4096;
pub const MAX_RULES: usize = 256;
pub const MAX_PREDICATES: usize = 16;
pub const MAX_POLICY_DEPTH: usize = 32;
pub const MAX_POLICY_NODES: usize = 1024;
pub const MAX_POLICY_BRANCHES: usize = 4096;
pub const MAX_PROJECTION_BYTES: usize = 1024 * 1024;
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
pub const MAX_MATCH_WORK: usize = 1_000_000;
fn failure(message: &str) -> ValidationError {
    ValidationError(message.into())
}
pub const MAX_REGEX_BYTES: usize = 2048;
pub const MAX_REGEX_COMPILED_BYTES: usize = 256 * 1024;
fn regex(pattern: &str) -> Result<regex::Regex, ValidationError> {
    if pattern.len() > MAX_REGEX_BYTES {
        return Err(failure("regex pattern byte budget (2048) exceeded"));
    }
    regex::RegexBuilder::new(&format!("\\A(?:{pattern})\\z"))
        .size_limit(MAX_REGEX_COMPILED_BYTES)
        .dfa_size_limit(MAX_REGEX_COMPILED_BYTES)
        .nest_limit(32)
        .build()
        .map_err(|error| ValidationError(format!("invalid or over-budget regex: {error}")))
}
fn validate_matcher(m: &Matcher) -> Result<(), ValidationError> {
    let (Matcher::Exact(s) | Matcher::Glob(s) | Matcher::Regex(s)) = m;
    if s.len() > MAX_TEXT {
        return Err(failure("matcher byte budget (4096) exceeded"));
    }
    if let Matcher::Regex(pattern) = m {
        regex(pattern)?;
    }
    Ok(())
}
fn validate_args(args: &[ArgumentPredicate]) -> Result<(), ValidationError> {
    if args.len() > MAX_PREDICATES {
        return Err(failure("predicate count budget (16) exceeded"));
    }
    for arg in args {
        if arg.pointer.len() > 512
            || (!arg.pointer.is_empty() && !arg.pointer.starts_with('/'))
            || arg.pointer.split('/').count() > 33
        {
            return Err(failure(
                "invalid JSON pointer or pointer depth/byte budget exceeded",
            ));
        }
        let bytes = arg.pointer.as_bytes();
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'~' && !matches!(bytes.get(i + 1), Some(b'0' | b'1')) {
                return Err(failure("invalid JSON pointer escape"));
            }
        }
        validate_matcher(&arg.matcher)?;
    }
    Ok(())
}
/// Count encoded bytes without first allocating an unbounded serialization buffer.
fn encoded_budget(
    value: &impl Serialize,
    limit: usize,
    label: &str,
) -> Result<(), ValidationError> {
    struct Counter {
        remaining: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.remaining = self
                .remaining
                .checked_sub(bytes.len())
                .ok_or_else(|| std::io::Error::other("encoded byte budget exceeded"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Counter { remaining: limit }, value)
        .map_err(|e| ValidationError(format!("{label}: {e}")))
}
pub fn validate(config: &PermissionConfig) -> Result<(), ValidationError> {
    if config.agent.len() > 128
        || config.mode.len() > 128
        || config
            .provider_defaults
            .len()
            .saturating_add(config.defaults.len())
            .saturating_add(config.overrides.len())
            > MAX_RULES
    {
        return Err(failure("policy selector/rule count budget exceeded"));
    }
    for (layer, rules) in [
        ("provider", &config.provider_defaults),
        ("mode", &config.defaults),
        ("override", &config.overrides),
    ] {
        for (index, rule) in rules.iter().enumerate() {
            let check = || {
                if rule.agent.as_ref().is_some_and(|v| v.len() > 128)
                    || rule.mode.as_ref().is_some_and(|v| v.len() > 128)
                {
                    return Err(failure("agent/mode selector byte budget exceeded"));
                }
                if let Some(m) = &rule.tool {
                    if matches!(m, Matcher::Regex(_)) {
                        return Err(failure(
                            "regex is supported only for JSON-pointer argument strings",
                        ));
                    }
                    validate_matcher(m)?;
                }
                validate_args(&rule.args)
            };
            check().map_err(|e| ValidationError(format!("{layer}:{index}: {}", e.0)))?;
        }
    }
    encoded_budget(config, MAX_CONFIG_BYTES, "configuration byte budget")
}
/// Glob matches bytes literally except '*' and '?'; it makes no shell safety claim.
pub fn matches(matcher: &Matcher, text: &str) -> bool {
    if text.len() > MAX_TEXT {
        return false;
    }
    match matcher {
        Matcher::Exact(expected) => expected.len() <= MAX_TEXT && expected == text,
        Matcher::Regex(pattern) => regex(pattern).is_ok_and(|compiled| compiled.is_match(text)),
        Matcher::Glob(pattern) => {
            if pattern.len() > MAX_TEXT {
                return false;
            }
            let text = text.as_bytes();
            let mut row = vec![false; text.len() + 1];
            row[0] = true;
            for p in pattern.bytes() {
                let mut next = vec![false; text.len() + 1];
                next[0] = p == b'*' && row[0];
                for j in 1..=text.len() {
                    next[j] = if p == b'*' {
                        row[j] || next[j - 1]
                    } else {
                        row[j - 1] && (p == b'?' || p == text[j - 1])
                    };
                }
                row = next;
            }
            row[text.len()]
        }
    }
}
fn bounded_match(m: &Matcher, text: &str, work: &mut usize) -> Result<bool, ValidationError> {
    if text.len() > MAX_TEXT {
        return Err(failure("predicate input byte budget (4096) exceeded"));
    }
    let cost = match m {
        Matcher::Exact(p) => p.len().saturating_add(text.len()),
        Matcher::Glob(p) => p.len().saturating_mul(text.len().saturating_add(1)),
        Matcher::Regex(p) => MAX_REGEX_COMPILED_BYTES
            .saturating_add(p.len().saturating_mul(text.len().saturating_add(1))),
    };
    *work = work
        .checked_sub(cost)
        .ok_or_else(|| failure("matcher work budget (1000000) exceeded"))?;
    Ok(matches(m, text))
}
fn selects_tool(
    rule: &Permission,
    config: &PermissionConfig,
    tool: &str,
    work: &mut usize,
) -> Result<bool, ValidationError> {
    if rule.agent.as_ref().is_some_and(|v| v != &config.agent)
        || rule.mode.as_ref().is_some_and(|v| v != &config.mode)
    {
        return Ok(false);
    }
    match &rule.tool {
        Some(matcher) => bounded_match(matcher, tool, work),
        None => Ok(true),
    }
}

/// Resolve the highest-priority matching user override for a delegated invocation.
/// The snapshot has already passed normal policy compilation at admission.
pub fn matching_override(
    config: &PermissionConfig,
    tool: &str,
    arguments: &Value,
) -> Result<Option<Action>, ValidationError> {
    let mut work = MAX_MATCH_WORK;
    for rule in config.overrides.iter().rev() {
        if selects_tool(rule, config, tool, &mut work)?
            && args_match(&rule.args, arguments, &mut work)?
        {
            return Ok(Some(rule.action));
        }
    }
    Ok(None)
}

/// Compile one controller's reverse-priority decision list for its own agent/mode.
pub fn compile(
    snapshot: &PolicySnapshot,
    tool: &str,
) -> Result<CompiledToolPolicy, ValidationError> {
    validate(&snapshot.config)?;
    if tool.len() > MAX_TEXT {
        return Err(failure("tool name byte budget exceeded"));
    }
    let mut work = MAX_MATCH_WORK;
    let mut branches = Vec::new();
    let mut default_action = Action::Deny;
    'layers: for (layer, rules) in [
        ("override", &snapshot.config.overrides),
        ("mode", &snapshot.config.defaults),
        ("provider", &snapshot.config.provider_defaults),
    ] {
        for (index, rule) in rules.iter().enumerate().rev() {
            if !selects_tool(rule, &snapshot.config, tool, &mut work)? {
                continue;
            }
            if rule.args.is_empty() {
                default_action = rule.action;
                break 'layers;
            }
            branches.push(CompiledBranch {
                args: rule.args.clone(),
                action: rule.action,
                source: Some(format!("{layer}:{index}")),
            });
        }
    }
    let policy = if branches.iter().all(|b| b.action == default_action) {
        CompiledToolPolicy::Static {
            action: default_action,
        }
    } else {
        CompiledToolPolicy::Conditional {
            branches,
            default_action,
        }
    };
    validate_compiled(&policy)?;
    Ok(policy)
}
fn validate_compiled(policy: &CompiledToolPolicy) -> Result<(), ValidationError> {
    let mut stack = vec![(policy, 1usize)];
    let mut nodes = 0usize;
    let mut branches = 0usize;
    while let Some((node, depth)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_POLICY_NODES || depth > MAX_POLICY_DEPTH {
            return Err(failure("compiled policy node/depth budget exceeded"));
        }
        match node {
            CompiledToolPolicy::Static { .. } => {}
            CompiledToolPolicy::Conditional { branches: list, .. } => {
                branches = branches.saturating_add(list.len());
                if branches > MAX_POLICY_BRANCHES {
                    return Err(failure("compiled policy branch budget exceeded"));
                }
                for branch in list {
                    validate_args(&branch.args)?;
                    if branch.source.as_ref().is_some_and(|s| s.len() > 512) {
                        return Err(failure("compiled source byte budget exceeded"));
                    }
                }
            }
            CompiledToolPolicy::AllOf { policies } => {
                if policies.is_empty() {
                    return Err(failure("all_of requires at least one policy"));
                }
                if stack
                    .len()
                    .saturating_add(policies.len())
                    .saturating_add(nodes)
                    > MAX_POLICY_NODES
                {
                    return Err(failure("compiled policy node budget exceeded"));
                }
                stack.extend(policies.iter().map(|p| (p, depth + 1)));
            }
        }
    }
    encoded_budget(
        policy,
        MAX_PROJECTION_BYTES,
        "compiled projection byte budget",
    )
}
fn args_match(
    args: &[ArgumentPredicate],
    value: &Value,
    work: &mut usize,
) -> Result<bool, ValidationError> {
    for p in args {
        let Some(text) = value.pointer(&p.pointer).and_then(Value::as_str) else {
            return Ok(false);
        };
        if !bounded_match(&p.matcher, text, work)? {
            return Ok(false);
        }
    }
    Ok(true)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchSource {
    Static,
    ConditionalBranch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberEvaluation {
    pub action: Action,
    pub match_source: MatchSource,
}

fn evaluate_node(
    policy: &CompiledToolPolicy,
    value: &Value,
    work: &mut usize,
) -> Result<(Action, Option<String>, MatchSource), ValidationError> {
    match policy {
        CompiledToolPolicy::Static { action } => Ok((*action, None, MatchSource::Static)),
        CompiledToolPolicy::Conditional {
            branches,
            default_action,
        } => {
            for branch in branches {
                if args_match(&branch.args, value, work).map_err(|e| {
                    ValidationError(format!(
                        "{}: {}",
                        branch.source.as_deref().unwrap_or("compiled branch"),
                        e.0
                    ))
                })? {
                    let match_source = if branch.args.is_empty() {
                        MatchSource::Static
                    } else {
                        MatchSource::ConditionalBranch
                    };
                    return Ok((branch.action, branch.source.clone(), match_source));
                }
            }
            Ok((*default_action, None, MatchSource::Static))
        }
        CompiledToolPolicy::AllOf { policies } => {
            let mut action = Action::Allow;
            let mut has_conditional = false;
            // Evaluate every member: a Deny must not hide malformed/exhausted ceilings.
            for policy in policies {
                let (next, _, source) = evaluate_node(policy, value, work)?;
                if source == MatchSource::ConditionalBranch {
                    has_conditional = true;
                }
                action = action.strictest(next);
            }
            let match_source = if action == Action::Allow && has_conditional {
                MatchSource::ConditionalBranch
            } else {
                MatchSource::Static
            };
            Ok((action, None, match_source))
        }
    }
}
pub fn evaluate_compiled(
    policy: &CompiledToolPolicy,
    arguments: &Value,
) -> Result<Action, ValidationError> {
    validate_compiled(policy)?;
    let mut work = MAX_MATCH_WORK;
    Ok(evaluate_node(policy, arguments, &mut work)?.0)
}
/// Evaluate immediate owner policies in order using the same arguments and one shared work budget,
/// preserving whether each member matched a conditional branch versus static/fallback rule.
pub fn evaluate_compiled_members_detailed(
    policy: &CompiledToolPolicy,
    arguments: &Value,
) -> Result<Vec<MemberEvaluation>, ValidationError> {
    validate_compiled(policy)?;
    let members = match policy {
        CompiledToolPolicy::AllOf { policies } => policies.as_slice(),
        _ => std::slice::from_ref(policy),
    };
    let mut work = MAX_MATCH_WORK;
    members
        .iter()
        .map(|member| {
            evaluate_node(member, arguments, &mut work).map(|(action, _, match_source)| {
                MemberEvaluation {
                    action,
                    match_source,
                }
            })
        })
        .collect()
}
/// Evaluate immediate owner policies in order using the same arguments and one shared work budget.
/// Nested AllOf nodes remain one member; Deny never skips later member validation.
pub fn evaluate_compiled_members(
    policy: &CompiledToolPolicy,
    arguments: &Value,
) -> Result<Vec<Action>, ValidationError> {
    Ok(evaluate_compiled_members_detailed(policy, arguments)?
        .into_iter()
        .map(|member| member.action)
        .collect())
}

/// Runtime retains controller/Ask ownership separately from this raw summary.
pub fn combine(policies: Vec<CompiledToolPolicy>) -> Result<CompiledToolPolicy, ValidationError> {
    let policy = CompiledToolPolicy::AllOf { policies };
    validate_compiled(&policy)?;
    let CompiledToolPolicy::AllOf { mut policies } = policy else {
        unreachable!("constructed all_of")
    };
    if policies.len() == 1 {
        return Ok(policies.remove(0));
    }
    if policies
        .iter()
        .all(|p| matches!(p, CompiledToolPolicy::Static { .. }))
    {
        let action = policies.iter().fold(Action::Allow, |action, p| {
            let CompiledToolPolicy::Static { action: next } = p else {
                unreachable!("checked static members")
            };
            action.strictest(*next)
        });
        return Ok(CompiledToolPolicy::Static { action });
    }
    Ok(CompiledToolPolicy::AllOf { policies })
}
pub fn evaluate(
    snapshot: &PolicySnapshot,
    request: &PermissionRequest,
) -> Result<Decision, ValidationError> {
    validate(&snapshot.config)?;
    if request.revision != snapshot.revision {
        return Err(failure("stale permission revision"));
    }
    if !request.subject.is_tool() {
        return Err(failure("tool policy cannot authorize a Guest lifecycle subject"));
    }
    let policy = compile(snapshot, &request.tool)?;
    let (action, source, _) = evaluate_node(&policy, &request.arguments, &mut MAX_MATCH_WORK.clone())?;
    Ok(Decision::new(
        action,
        "compiled tool policy",
        source.unwrap_or_else(|| "compiled".into()),
    ))
}

#[cfg(test)]
mod review_tests;
#[cfg(test)]
mod tests;
