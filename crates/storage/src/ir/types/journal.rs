//! Journal, evidence, mutation ledger, file version, and recovery IR value types.

use super::{Digest32, StoreError, StoreResult, validate_id};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryNodeKind {
    EpochBaseline,
    SessionPatch,
    SkipBaseline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryNodeEntry {
    pub owner: String,
    pub session_id: String,
    pub node: Digest32,
    pub parent_node: Option<Digest32>,
    pub epoch: u64,
    pub request_head: Option<Digest32>,
    pub kind: HistoryNodeKind,
    pub payload: Digest32,
    pub header_bytes: Vec<u8>,
    pub replay_nodes: u64,
    pub replay_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelIntent {
    pub direction: String,
    pub target_node: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryCommit {
    pub owner: String,
    pub session_id: String,
    pub commit_id: String,
    pub op_id: Option<String>,
    pub step: u64,
    pub input_hash: Digest32,
    pub expected_rev: u64,
    pub expected_selected: Option<Digest32>,
    pub node: HistoryNodeEntry,
    /// Immutable bodies referenced by this node, published in the same transaction.
    pub segments: Vec<Vec<u8>>,
    pub payload_bytes: Vec<u8>,
    pub action: String,
    pub travel: Option<TravelIntent>,
    /// Persistent redo stack link update: `None` keeps current redo, `Some(None)` clears,
    /// `Some(Some(node))` pushes `node` on top of the immutable linked redo stack.
    pub redo_update: RedoUpdate,
}

impl HistoryCommit {
    /// Canonical input validation shared by Memory, File, SQLite, and PostgreSQL.
    pub fn validate_input(&self) -> StoreResult<()> {
        validate_id("commit_id", &self.commit_id)?;
        if self.owner != self.node.owner || self.session_id != self.node.session_id {
            return Err(StoreError::DeniedScope(
                "commit scope does not match node scope".into(),
            ));
        }
        if self.travel.is_some() && self.op_id.is_none() {
            return Err(StoreError::InvalidInput(
                "travel commit requires bound Creator operation".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedoUpdate {
    Keep,
    Clear,
    Push(Digest32),
    Pop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalCommitWitness {
    pub owner: String,
    pub session_id: String,
    pub commit_id: String,
    pub op_id: Option<String>,
    pub step: u64,
    pub input_hash: Digest32,
    pub before_rev: u64,
    pub after_rev: u64,
    pub prior: Option<Digest32>,
    pub target: Digest32,
    pub action: String,
    pub travel: Option<TravelIntent>,
}

impl JournalCommitWitness {
    /// Verify all 8 canonical replay-binding fields against an incoming `HistoryCommit`.
    pub fn verify_replay(&self, commit: &HistoryCommit) -> StoreResult<()> {
        if self.op_id != commit.op_id
            || self.step != commit.step
            || self.before_rev != commit.expected_rev
            || self.prior != commit.expected_selected
            || self.travel != commit.travel
            || self.action != commit.action
            || self.target != commit.node.node
            || self.input_hash != commit.input_hash
        {
            return Err(StoreError::Conflict(
                "commit_id already bound to different target/input/action".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalHeadEntry {
    pub owner: String,
    pub session_id: String,
    pub rev: u64,
    pub selected: Option<Digest32>,
    /// Top node of the persistent linked redo stack (O(1) per push/pop, never reserializes full Vec).
    pub redo_top: Option<Digest32>,
    pub redo_depth: u64,
    pub witness: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSourceKind {
    Operation,
    Checkpoint,
    Ledger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSlotRef {
    pub owner: String,
    pub session_id: String,
    pub source_kind: EvidenceSourceKind,
    pub source_id: String,
    pub slot: String,
    pub digest: Digest32,
    pub length: u64,
}

impl EvidenceSlotRef {
    /// Verify the immutable slot and its supplied bytes even on an exact replay.
    /// Returns true only when the existing binding can be reused without writes.
    pub fn validate_put(
        &self,
        bytes: &[u8],
        existing: Option<(Digest32, u64)>,
    ) -> StoreResult<bool> {
        if existing.is_some_and(|binding| binding != (self.digest, self.length)) {
            return Err(StoreError::Conflict(
                "evidence slot already bound to different bytes".into(),
            ));
        }
        if bytes.len() as u64 != self.length || Digest32::of_bytes(bytes) != self.digest {
            return Err(StoreError::Corrupt("evidence bytes mismatch ref".into()));
        }
        Ok(existing.is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationStateEntry {
    pub owner: String,
    pub session_id: String,
    pub rev: u64,
    pub ledger: Digest32,
    pub version_rev: u64,
    pub generation: u64,
    pub salt: String,
    pub authority_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationBarrierEntry {
    pub owner: String,
    pub session_id: String,
    pub seq: u64,
    pub barrier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVersionEntry {
    pub owner: String,
    pub session_id: String,
    pub alias: String,
    pub entry: Digest32,
}

pub struct RecoveryRead {
    pub state: MutationStateEntry,
    pub barriers: Vec<(u64, String)>,
    pub versions: Vec<(String, Digest32)>,
}

pub enum RecoveryWrite {
    Ledger {
        expected: u64,
        body: Vec<u8>,
        start: u64,
        barriers: Vec<String>,
    },
    Versions {
        session_id: String,
        revision: u64,
        generation: u64,
        salt: String,
        authority_bytes: Option<Vec<u8>>,
        changed: Vec<(String, Vec<u8>)>,
    },
}

pub struct RecoveryChanges {
    pub state: MutationStateEntry,
    pub barriers: Vec<MutationBarrierEntry>,
    pub versions: Vec<FileVersionEntry>,
}

pub fn prepare_recovery_write(
    owner: &str,
    sid: &str,
    prior: Option<MutationStateEntry>,
    update: RecoveryWrite,
    empty: Digest32,
) -> StoreResult<(RecoveryChanges, Vec<Vec<u8>>)> {
    let mut state = prior.unwrap_or_else(|| MutationStateEntry {
        owner: owner.into(),
        session_id: sid.into(),
        rev: 0,
        ledger: empty,
        version_rev: 0,
        generation: 0,
        salt: String::new(),
        authority_bytes: None,
    });
    let mut bodies = Vec::new();
    let mut versions = Vec::new();
    let mut barriers = Vec::new();
    match update {
        RecoveryWrite::Ledger {
            expected,
            body,
            start,
            barriers: append,
        } => {
            if state.rev != expected || expected >= i64::MAX as u64 {
                return Err(StoreError::Conflict("stale mutation revision".into()));
            }
            state.rev += 1;
            state.ledger = Digest32::of_bytes(&body);
            bodies.push(body);
            for (n, barrier) in append.into_iter().enumerate() {
                barriers.push(MutationBarrierEntry {
                    owner: owner.into(),
                    session_id: sid.into(),
                    seq: start + n as u64,
                    barrier,
                });
            }
        }
        RecoveryWrite::Versions {
            session_id,
            revision,
            generation,
            salt,
            authority_bytes,
            changed,
        } => {
            if session_id != sid
                || revision > i64::MAX as u64
                || Some(revision) != state.version_rev.checked_add(1)
            {
                return Err(StoreError::Conflict("stale file version revision".into()));
            }
            state.version_rev = revision;
            state.generation = generation;
            state.salt = salt;
            state.authority_bytes = authority_bytes;
            for (alias, body) in changed {
                versions.push(FileVersionEntry {
                    owner: owner.into(),
                    session_id: sid.into(),
                    alias,
                    entry: Digest32::of_bytes(&body),
                });
                bodies.push(body);
            }
        }
    }
    Ok((
        RecoveryChanges {
            state,
            versions,
            barriers,
        },
        bodies,
    ))
}
