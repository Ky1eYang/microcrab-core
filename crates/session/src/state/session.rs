//! Runtime execution metadata; model-facing context is owned separately.
use super::reference::References;
use super::{Limits, Variables};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Persisted descriptor for dynamic Host or inline references mounted after Session construction
/// (for example during `agent wasm init` or Rhai scripting), restored automatically on Recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DynamicReferenceMount {
    Host {
        target_kind: String,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default)]
        plain_text: bool,
    },
    Inline {
        target_kind: String,
        title: String,
        media_type: String,
        content: String,
        #[serde(default)]
        plain_text: bool,
    },
}

/// Runtime-owned state exposed immutably to lifecycle plugins.
///
/// Mutation is serialized by the session owner. Cloning captures runtime state,
/// including variables, but does not snapshot the model-facing context.
/// Reference kinds are init wiring: clones share them, and recovery does not
/// persist them.
#[derive(Debug, Clone)]
pub struct SessionState {
    pub epoch_id: u64,
    pub turn_id: Option<u64>,
    pub round_id: Option<u64>,
    pub selected_mode: Option<String>,
    /// None preserves the absence in frozen historical checkpoints.
    pub session_kind: Option<crate::SessionKind>,
    pub parent_relationship: Option<crate::DelegationRelationship>,
    pub communication: Option<super::communication::CommunicationState>,
    pub(crate) dialogue_turn: Option<super::communication::turn::DialogueTurnWitness>,
    pub(crate) dialogue_turn_live: bool,
    pub(crate) active_external_dialogues: Vec<super::communication::turn::ActiveExternalDialogue>,
    pub limits: Limits,
    pub variables: Variables,
    pub(crate) vault_store: super::vault::VaultSecretStore,
    /// Bounded observations only. Pending rows restore as interrupted, never replayed futures.
    pub executions: Vec<crate::runtime::execution::ExecutionSnapshot>,
    /// Durable init attempt evidence; absent for unchanged historical snapshots.
    pub agent_init: Vec<crate::runtime::journal::AgentInitRecord>,
    /// Exact component owning the frozen Guest projection, independent of init attempts.
    pub(crate) agent_component: Option<String>,
    /// Sorted Guest-owned names in the frozen catalog. None means no ownership witness.
    pub(crate) agent_tools: Option<Vec<String>>,
    /// True only while a fresh Session's initial setup batch is unfinished.
    pub agent_initialization_pending: bool,
    /// A new fork owner may be checkpointed before its first setup attempt.
    pub(crate) agent_fork_pending: bool,
    /// Historical observations are inert bytes, never executable handles. Keeping
    /// this field separate preserves old checkpoints without inventing an ID map.
    pub(crate) tool_tasks: Option<serde_json::Value>,
    /// Last allocated turn within the selected epoch; restored with that history.
    pub(crate) last_turn_id: u64,
    pub(crate) references: References,
    pub(crate) dynamic_reference_mounts: Vec<DynamicReferenceMount>,
    pub(crate) agent_seed: Option<String>,
    pub(crate) travel_failure_barrier: Option<crate::runtime::journal::TravelFailureRecord>,
    pub consecutive_agent_wakes: usize,
    pub last_agent_wake: Option<AgentWakeReceipt>,
    pub(crate) slash_item_prefixes: Vec<SlashItemPrefix>,
    // Immutable decoded history keeps its original limit keys for content hashes.
    // Live activation clears this marker; changing effective limits also retires it.
    historical_limits: Option<(serde_json::Value, Limits)>,
}

/// Durable witness recording the originating coordinates of the last admitted Agent Wake turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWakeReceipt {
    pub epoch_id: u64,
    pub turn_id: u64,
    pub operation_id: String,
}

/// Persisted count of synthetic slash directive parts on an admitted user item
/// so settled or cancelled slash turns do not replay directives as direct user text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SlashItemPrefix {
    pub epoch_id: u64,
    pub baseline_generation: u64,
    pub item_index: u64,
    pub generated_part_count: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub review_commands: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<u64>,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[derive(Serialize)]
#[serde(untagged)]
enum LimitsEncoding<'a> {
    Historical(&'a serde_json::Value),
    Current(&'a Limits),
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Serialize for SessionState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            epoch_id: u64,
            turn_id: Option<u64>,
            round_id: Option<u64>,
            selected_mode: &'a Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            session_kind: &'a Option<crate::SessionKind>,
            #[serde(skip_serializing_if = "Option::is_none")]
            parent_relationship: &'a Option<crate::DelegationRelationship>,
            #[serde(skip_serializing_if = "Option::is_none")]
            communication: &'a Option<super::communication::CommunicationState>,
            #[serde(skip_serializing_if = "Option::is_none")]
            dialogue_turn: &'a Option<super::communication::turn::DialogueTurnWitness>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            active_external_dialogues: &'a Vec<super::communication::turn::ActiveExternalDialogue>,
            limits: LimitsEncoding<'a>,
            variables: &'a Variables,
            #[serde(skip_serializing_if = "serde_json::Map::is_empty")]
            invisible_variables: serde_json::Map<String, serde_json::Value>,
            #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
            variable_metadata: std::collections::BTreeMap<String, serde_json::Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            sealed_vault: Option<&'a str>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            executions: &'a Vec<crate::runtime::execution::ExecutionSnapshot>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            agent_init: &'a Vec<crate::runtime::journal::AgentInitRecord>,
            #[serde(skip_serializing_if = "Option::is_none")]
            agent_component: &'a Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            agent_tools: &'a Option<Vec<String>>,
            #[serde(skip_serializing_if = "is_false")]
            agent_initialization_pending: bool,
            #[serde(skip_serializing_if = "is_false")]
            agent_fork_pending: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            tool_tasks: &'a Option<serde_json::Value>,
            last_turn_id: u64,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            dynamic_reference_mounts: &'a Vec<DynamicReferenceMount>,
            #[serde(skip_serializing_if = "Option::is_none")]
            agent_seed: &'a Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            travel_failure_barrier: &'a Option<crate::runtime::journal::TravelFailureRecord>,
            #[serde(skip_serializing_if = "is_zero_usize")]
            consecutive_agent_wakes: usize,
            #[serde(skip_serializing_if = "Option::is_none")]
            last_agent_wake: &'a Option<AgentWakeReceipt>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            slash_item_prefixes: &'a Vec<SlashItemPrefix>,
        }
        let limits = match &self.historical_limits {
            Some((raw, decoded)) if decoded == &self.limits => LimitsEncoding::Historical(raw),
            _ => LimitsEncoding::Current(&self.limits),
        };
        Wire {
            epoch_id: self.epoch_id,
            turn_id: self.turn_id,
            round_id: self.round_id,
            selected_mode: &self.selected_mode,
            session_kind: &self.session_kind,
            parent_relationship: &self.parent_relationship,
            communication: &self.communication,
            dialogue_turn: &self.dialogue_turn,
            active_external_dialogues: &self.active_external_dialogues,
            limits,
            variables: &self.variables,
            invisible_variables: self.variables.persisted_invisible(),
            variable_metadata: self.variables.persisted_metadata(),
            sealed_vault: self.vault_store.sealed_box(),
            executions: &self.executions,
            agent_init: &self.agent_init,
            agent_component: &self.agent_component,
            agent_tools: &self.agent_tools,
            agent_initialization_pending: self.agent_initialization_pending,
            agent_fork_pending: self.agent_fork_pending,
            tool_tasks: &self.tool_tasks,
            last_turn_id: self.last_turn_id,
            dynamic_reference_mounts: &self.dynamic_reference_mounts,
            agent_seed: &self.agent_seed,
            travel_failure_barrier: &self.travel_failure_barrier,
            consecutive_agent_wakes: self.consecutive_agent_wakes,
            last_agent_wake: &self.last_agent_wake,
            slash_item_prefixes: &self.slash_item_prefixes,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            epoch_id: u64,
            turn_id: Option<u64>,
            round_id: Option<u64>,
            #[serde(default)]
            selected_mode: Option<String>,
            #[serde(default)]
            session_kind: Option<crate::SessionKind>,
            #[serde(default)]
            parent_relationship: Option<crate::DelegationRelationship>,
            #[serde(default)]
            communication: Option<super::communication::CommunicationState>,
            #[serde(default)]
            dialogue_turn: Option<super::communication::turn::DialogueTurnWitness>,
            #[serde(default)]
            active_external_dialogues: Vec<super::communication::turn::ActiveExternalDialogue>,
            limits: serde_json::Value,
            variables: Variables,
            #[serde(default)]
            invisible_variables: serde_json::Map<String, serde_json::Value>,
            #[serde(default)]
            variable_metadata: std::collections::BTreeMap<String, serde_json::Value>,
            #[serde(default)]
            sealed_vault: Option<String>,
            #[serde(default)]
            executions: Vec<crate::runtime::execution::ExecutionSnapshot>,
            #[serde(default)]
            agent_init: Vec<crate::runtime::journal::AgentInitRecord>,
            #[serde(default)]
            agent_component: Option<String>,
            #[serde(default)]
            agent_tools: Option<Vec<String>>,
            #[serde(default)]
            agent_initialization_pending: bool,
            #[serde(default)]
            agent_fork_pending: bool,
            #[serde(default)]
            tool_tasks: Option<serde_json::Value>,
            last_turn_id: u64,
            #[serde(default)]
            dynamic_reference_mounts: Vec<DynamicReferenceMount>,
            #[serde(default)]
            agent_seed: Option<String>,
            #[serde(default)]
            travel_failure_barrier: Option<crate::runtime::journal::TravelFailureRecord>,
            #[serde(default)]
            consecutive_agent_wakes: usize,
            #[serde(default)]
            last_agent_wake: Option<AgentWakeReceipt>,
            #[serde(default)]
            slash_item_prefixes: Vec<SlashItemPrefix>,
        }
        let mut wire = Wire::deserialize(deserializer)?;
        wire.variables
            .restore_metadata(wire.variable_metadata, wire.invisible_variables)
            .map_err(serde::de::Error::custom)?;
        let limits: Limits =
            serde_json::from_value(wire.limits.clone()).map_err(serde::de::Error::custom)?;
        let legacy = [
            "max_tool_tasks",
            "max_closed_tool_tasks",
            "max_jobs",
            "max_closed_jobs",
            "job_output_bytes",
        ]
        .iter()
        .any(|key| wire.limits.get(key).is_some());
        let historical_limits = legacy.then(|| (wire.limits, limits.clone()));
        Ok(Self {
            epoch_id: wire.epoch_id,
            turn_id: wire.turn_id,
            round_id: wire.round_id,
            selected_mode: wire.selected_mode,
            session_kind: wire.session_kind,
            parent_relationship: wire.parent_relationship,
            communication: wire.communication,
            dialogue_turn: wire.dialogue_turn,
            dialogue_turn_live: false,
            active_external_dialogues: wire.active_external_dialogues,
            limits,
            variables: wire.variables,
            vault_store: super::vault::VaultSecretStore::from_sealed_box(wire.sealed_vault),
            executions: wire.executions,
            agent_init: wire.agent_init,
            agent_component: wire.agent_component,
            agent_tools: wire.agent_tools,
            agent_initialization_pending: wire.agent_initialization_pending,
            agent_fork_pending: wire.agent_fork_pending,
            tool_tasks: wire.tool_tasks,
            last_turn_id: wire.last_turn_id,
            references: References::default(),
            dynamic_reference_mounts: wire.dynamic_reference_mounts,
            agent_seed: wire.agent_seed,
            travel_failure_barrier: wire.travel_failure_barrier,
            consecutive_agent_wakes: wire.consecutive_agent_wakes,
            last_agent_wake: wire.last_agent_wake,
            slash_item_prefixes: wire.slash_item_prefixes,
            historical_limits,
        })
    }
}

/// Derived from the checkpoint, never stored as a second startup authority.
/// A pending create without Intent still needs proof of a fresh owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentStartup {
    Published,
    PendingCreate,
    PendingFork,
    Interrupted { fork: bool },
}

impl AgentStartup {
    pub fn unstarted(self) -> bool {
        matches!(self, Self::PendingCreate | Self::PendingFork)
    }

    pub(crate) fn pending_fork(self) -> bool {
        matches!(self, Self::PendingFork | Self::Interrupted { fork: true })
    }
}

impl SessionState {
    pub(crate) fn enter_epoch(&mut self, epoch: u64) {
        self.epoch_id = epoch;
        self.turn_id = None;
        self.round_id = None;
        self.last_turn_id = 0;
        // A dialogue certificate is valid only at its original coordinates.
        self.dialogue_turn = None;
        self.dialogue_turn_live = false;
        self.slash_item_prefixes.clear();
    }

    pub(crate) fn record_slash_item_prefix(&mut self, prefix: SlashItemPrefix) {
        self.slash_item_prefixes.retain_mut(|entry| {
            // Only the newest direct input is eligible for review. Older
            // prefix lengths are still required to rebuild the input tracker.
            entry.review_commands = String::new();
            entry.epoch_id == prefix.epoch_id
                && entry.baseline_generation == prefix.baseline_generation
                && entry.item_index != prefix.item_index
        });
        if self.slash_item_prefixes.len() >= 1024 {
            self.slash_item_prefixes.remove(0);
        }
        self.slash_item_prefixes.push(prefix);
    }

    /// Last allocated Turn within this selected epoch, restored with its history.
    /// This counter is not a globally unique request or invocation identity.
    pub fn last_turn_id(&self) -> u64 {
        self.last_turn_id
    }

    pub fn agent_seed(&self) -> Option<&str> {
        self.agent_seed.as_deref()
    }

    /// Exact component identity recorded by the Session, not an activation grant.
    pub fn agent_component(&self) -> Option<&str> {
        self.agent_component.as_deref()
    }

    /// Pre-sealed `MCV1` base64url Vault cipher box carried inside a durable checkpoint.
    pub fn sealed_vault_box(&self) -> Option<&str> {
        self.vault_store.sealed_box()
    }

    /// Non-sensitive surrogate metadata currently unlocked in this `SessionState`.
    pub fn public_vault_surrogates(&self) -> Vec<super::vault::PublicVaultSurrogate> {
        self.vault_store.public_surrogates()
    }

    pub fn agent_startup(&self) -> AgentStartup {
        use crate::runtime::journal::AgentInitStatus;
        if self.agent_initialization_pending && self.agent_init.is_empty() {
            if self.agent_fork_pending {
                AgentStartup::PendingFork
            } else {
                AgentStartup::PendingCreate
            }
        } else if self.agent_initialization_pending
            || self
                .agent_init
                .iter()
                .any(|record| !matches!(record.status, AgentInitStatus::Ready))
        {
            AgentStartup::Interrupted {
                fork: self.agent_fork_pending,
            }
        } else {
            AgentStartup::Published
        }
    }

    pub fn unstarted_agent_fork(&self) -> bool {
        self.agent_startup() == AgentStartup::PendingFork
    }

    pub fn travel_failure_barrier(&self) -> Option<&crate::runtime::journal::TravelFailureRecord> {
        self.travel_failure_barrier.as_ref()
    }

    pub(crate) fn clear_historical_limits(&mut self) {
        self.historical_limits = None;
    }

    pub fn new(limits: Limits) -> Self {
        Self {
            epoch_id: 0,
            turn_id: None,
            round_id: None,
            selected_mode: None,
            session_kind: None,
            parent_relationship: None,
            communication: None,
            dialogue_turn: None,
            dialogue_turn_live: false,
            active_external_dialogues: Vec::new(),
            limits,
            variables: Variables::default(),
            vault_store: super::vault::VaultSecretStore::default(),
            executions: Vec::new(),
            agent_init: Vec::new(),
            agent_component: None,
            agent_tools: None,
            agent_initialization_pending: false,
            agent_fork_pending: false,
            tool_tasks: None,
            last_turn_id: 0,
            references: References::default(),
            dynamic_reference_mounts: Vec::new(),
            agent_seed: None,
            travel_failure_barrier: None,
            consecutive_agent_wakes: 0,
            last_agent_wake: None,
            slash_item_prefixes: Vec::new(),
            historical_limits: None,
        }
    }
}
