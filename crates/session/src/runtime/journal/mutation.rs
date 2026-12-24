//! Durable mutation evidence, ledger, and travel-failure contracts.
use crate::Error;
use serde::{Deserialize, Serialize};

pub const MAX_EVIDENCE_BLOB_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MUTATION_PATHS: usize = 64;
pub const MAX_MUTATION_EVIDENCE_REFS: usize = 64;
pub const MAX_MUTATION_RECEIPTS: usize = 64;
pub const MAX_MUTATION_TEXT_BYTES: usize = 4_500_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationDirection {
    Undo,
    Redo,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationInvocation {
    pub epoch_id: u64,
    pub turn_id: u64,
    pub round_id: u64,
    pub call_id: String,
    pub tool_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub sha256: String,
    pub length: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostEffectStatus {
    Committed,
    PartialMove,
    Failed,
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEffectReceipt {
    pub sequence: u32,
    pub kind: String,
    pub paths: Vec<String>,
    pub status: HostEffectStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub bytes: u64,
    #[serde(default)]
    pub source_removed: bool,
    #[serde(default)]
    pub destination_written: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMutationRecord {
    pub version: u8,
    pub invocation: MutationInvocation,
    pub component: String,
    pub host_authority: String,
    pub affected_paths: Vec<String>,
    pub arguments_json: String,
    pub result_json: String,
    pub before_sha256: String,
    pub after_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_before_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_after_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled_state_before: Option<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled_state_after: Option<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<HostEffectReceipt>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PendingMutationStatus {
    Intent,
    Writing,
    Settled { record: Box<AgentMutationRecord> },
    Ambiguous { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingMutation {
    pub invocation: MutationInvocation,
    pub component: String,
    pub host_authority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<MutationDirection>,
    pub affected_paths: Vec<String>,
    pub before_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_before_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<HostEffectReceipt>,
    pub status: PendingMutationStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TravelFailureRecord {
    pub operation_id: String,
    pub direction: MutationDirection,
    pub expected_head: String,
    pub target_head: String,
    pub failed_invocation: MutationInvocation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified_step: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_effects: Vec<HostEffectReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncertain_effects: Vec<HostEffectReceipt>,
    pub failure_code: String,
    pub failure_message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingTravelCommit {
    pub operation_id: String,
    pub direction: MutationDirection,
    pub expected_head: String,
    pub target_head: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled_state_after: Option<EvidenceRef>,
}

impl PendingTravelCommit {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_text(&self.operation_id, 256)
            || !valid_text(&self.expected_head, 256)
            || !valid_text(&self.target_head, 256)
        {
            return Err(Error::config("invalid pending travel commit witness"));
        }
        if let Some(state_ref) = &self.controlled_state_after {
            state_ref.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationLedger {
    pub version: u8,
    pub session: String,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controlled_state_ref: Option<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<PendingMutation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settled_buffer: Vec<AgentMutationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub travel_failure: Option<TravelFailureRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_travel: Option<PendingTravelCommit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub irreversible_barriers: Vec<String>,
}

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.contains('\0')
}

impl MutationInvocation {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_text(&self.call_id, 512) || !valid_text(&self.tool_name, 128) {
            return Err(Error::config("invalid mutation invocation identity"));
        }
        Ok(())
    }
}

impl EvidenceRef {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_sha256(&self.sha256) || self.length > MAX_EVIDENCE_BLOB_BYTES as u64 {
            return Err(Error::config("invalid mutation evidence reference"));
        }
        Ok(())
    }
}

impl HostEffectReceipt {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_text(&self.kind, 64) || self.paths.is_empty() || self.paths.len() > 2 {
            return Err(Error::config("invalid host effect receipt"));
        }
        for path in &self.paths {
            if !valid_text(path, 4096) {
                return Err(Error::config("invalid host effect receipt path"));
            }
        }
        if let Some(version) = &self.version
            && !valid_sha256(version)
        {
            return Err(Error::config("invalid host effect receipt version hash"));
        }
        if let Some(diagnostic) = &self.diagnostic
            && diagnostic.len() > 4096
        {
            return Err(Error::config(
                "host effect receipt diagnostic exceeds bound",
            ));
        }
        Ok(())
    }
}

impl AgentMutationRecord {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != 1 {
            return Err(Error::config("unsupported agent mutation record version"));
        }
        self.invocation.validate()?;
        if !valid_sha256(&self.component)
            || !valid_text(&self.host_authority, 8192)
            || self.affected_paths.is_empty()
            || self.affected_paths.len() > MAX_MUTATION_PATHS
            || self.arguments_json.len() > MAX_MUTATION_TEXT_BYTES
            || self.result_json.len() > MAX_MUTATION_TEXT_BYTES
            || !valid_sha256(&self.before_sha256)
            || !valid_sha256(&self.after_sha256)
            || self.evidence.len() > MAX_MUTATION_EVIDENCE_REFS
            || self.receipts.len() > MAX_MUTATION_RECEIPTS
        {
            return Err(Error::config("invalid agent mutation record fields"));
        }
        for window in self.affected_paths.windows(2) {
            if window[0] >= window[1] {
                return Err(Error::config(
                    "agent mutation affected_paths must be strictly sorted and unique",
                ));
            }
        }
        for path in &self.affected_paths {
            if !valid_text(path, 4096) {
                return Err(Error::config("invalid agent mutation affected path"));
            }
        }
        if let Some(root) = &self.batch_before_root
            && !valid_sha256(root)
        {
            return Err(Error::config("invalid batch_before_root hash"));
        }
        if let Some(root) = &self.batch_after_root
            && !valid_sha256(root)
        {
            return Err(Error::config("invalid batch_after_root hash"));
        }
        if let Some(state) = &self.controlled_state_before {
            state.validate()?;
        }
        if let Some(state) = &self.controlled_state_after {
            state.validate()?;
        }
        for reference in &self.evidence {
            reference.validate()?;
        }
        for receipt in &self.receipts {
            receipt.validate()?;
        }
        Ok(())
    }
}

impl PendingMutation {
    pub fn validate(&self) -> Result<(), Error> {
        self.invocation.validate()?;
        if !valid_sha256(&self.component)
            || !valid_text(&self.host_authority, 8192)
            || self.affected_paths.is_empty()
            || self.affected_paths.len() > MAX_MUTATION_PATHS
            || !valid_sha256(&self.before_sha256)
            || self.evidence.len() > MAX_MUTATION_EVIDENCE_REFS
            || self.receipts.len() > MAX_MUTATION_RECEIPTS
        {
            return Err(Error::config("invalid pending mutation record"));
        }
        for path in &self.affected_paths {
            if !valid_text(path, 4096) {
                return Err(Error::config("invalid pending mutation path"));
            }
        }
        if let Some(root) = &self.batch_before_root
            && !valid_sha256(root)
        {
            return Err(Error::config("invalid pending mutation batch root"));
        }
        for reference in &self.evidence {
            reference.validate()?;
        }
        for receipt in &self.receipts {
            receipt.validate()?;
        }
        match &self.status {
            PendingMutationStatus::Intent | PendingMutationStatus::Writing => Ok(()),
            PendingMutationStatus::Settled { record } => record.validate(),
            PendingMutationStatus::Ambiguous { reason } => {
                if reason.len() > 2048 {
                    return Err(Error::config("ambiguous mutation reason exceeds bound"));
                }
                Ok(())
            }
        }
    }
}

impl TravelFailureRecord {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_text(&self.operation_id, 128)
            || !valid_sha256(&self.expected_head)
            || !valid_sha256(&self.target_head)
            || !valid_text(&self.failure_code, 128)
            || self.failure_message.len() > 4096
            || self.known_effects.len() > MAX_MUTATION_RECEIPTS
            || self.uncertain_effects.len() > MAX_MUTATION_RECEIPTS
        {
            return Err(Error::config("invalid travel failure record"));
        }
        self.failed_invocation.validate()?;
        for receipt in &self.known_effects {
            receipt.validate()?;
        }
        for receipt in &self.uncertain_effects {
            receipt.validate()?;
        }
        Ok(())
    }
}

impl MutationLedger {
    pub fn new(session: &str) -> Self {
        Self {
            version: 1,
            session: session.to_owned(),
            revision: 0,
            seed: None,
            controlled_state_ref: None,
            in_flight: None,
            settled_buffer: Vec::new(),
            travel_failure: None,
            last_travel: None,
            irreversible_barriers: Vec::new(),
        }
    }

    pub fn validate(&self, session: &str) -> Result<(), Error> {
        if self.version != 1
            || self.session != session
            || !valid_text(session, 4096)
            || self.settled_buffer.len() > 256
        {
            return Err(Error::config("invalid mutation ledger metadata"));
        }
        if let Some(seed) = &self.seed
            && !valid_sha256(seed)
        {
            return Err(Error::config("invalid mutation ledger seed"));
        }
        if let Some(state_ref) = &self.controlled_state_ref {
            state_ref.validate()?;
        }
        if let Some(in_flight) = &self.in_flight {
            in_flight.validate()?;
        }
        for record in &self.settled_buffer {
            record.validate()?;
        }
        if let Some(failure) = &self.travel_failure {
            failure.validate()?;
        }
        if let Some(last_travel) = &self.last_travel {
            last_travel.validate()?;
        }
        for barrier in &self.irreversible_barriers {
            if !valid_sha256(barrier) {
                return Err(Error::config("invalid irreversible barrier hash"));
            }
        }
        Ok(())
    }

    pub fn check_successor(&self, session: &str, prior: Option<&Self>) -> Result<bool, Error> {
        self.validate(session)?;
        if let Some(prior) = prior {
            prior.validate(session)?;
            if self == prior {
                return Ok(false);
            }
            if Some(self.revision) != prior.revision.checked_add(1) {
                return Err(Error::config("mutation ledger revision conflict"));
            }
            if let Some(prior_seed) = &prior.seed
                && self.seed.as_ref() != Some(prior_seed)
            {
                return Err(Error::config("mutation ledger seed is immutable"));
            }
        } else if self.revision != 1 {
            return Err(Error::config("invalid initial mutation ledger revision"));
        }
        Ok(true)
    }

    pub fn advance(&mut self) -> Result<(), Error> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| Error::config("mutation ledger revision exhausted"))?;
        Ok(())
    }
}
