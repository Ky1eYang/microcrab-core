//! Canonical value types, scopes, digests, errors, and write accounting for Storage IR.
//!
//! Field semantics mirror `docs/plans/261219/storage_ir_relational_design.md` §2–§5.
//! Core retains full 32-byte SHA-256 digests (`Digest32`) internally; hex encoding is
//! strictly a boundary conversion.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Canonical encoding format version for new IR bindings and manifests.
pub const IR_FORMAT_VERSION: u32 = 1;

/// Maximum UTF-8 byte length for canonical identity strings (owner, session, op, binding).
pub const MAX_IDENTITY_BYTES: usize = 1024;

/// Maximum UTF-8 byte length for content chunk frame cap default (matches `SQLITE_FRAME_BYTES`).
pub const DEFAULT_CONTENT_FRAME_BYTES: usize = 1024 * 1024;

/// Fixed 32-byte SHA-256 digest stored natively as BLOB/bytea in relational adapters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest32(pub [u8; 32]);

impl Digest32 {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn of_bytes(bytes: &[u8]) -> Self {
        let out = Sha256::digest(bytes);
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        Self(arr)
    }

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &b in &self.0 {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    pub fn from_hex(hex: &str) -> StoreResult<Self> {
        if hex.len() != 64 {
            return Err(StoreError::InvalidInput("digest hex must be 64 characters".into()));
        }
        let mut out = [0u8; 32];
        let bytes = hex.as_bytes();
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[i * 2])?;
            let lo = hex_nibble(bytes[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn hex_nibble(b: u8) -> StoreResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(StoreError::InvalidInput("invalid hex digit in digest".into())),
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest32({})", self.to_hex())
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Produce canonical JSON bytes with sorted object keys so semantic digests are order-independent.
pub fn canonical_bytes<T: Serialize>(value: &T) -> StoreResult<Vec<u8>> {
    let v = serde_json::to_value(value)
        .map_err(|e| StoreError::InvalidInput(format!("canonical encode failed: {e}")))?;
    let sorted = sort_json(v);
    serde_json::to_vec(&sorted)
        .map_err(|e| StoreError::InvalidInput(format!("canonical serialize failed: {e}")))
}

fn sort_json(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut ordered = BTreeMap::new();
            for (k, val) in map {
                ordered.insert(k, sort_json(val));
            }
            let mut out = serde_json::Map::new();
            for (k, val) in ordered {
                out.insert(k, val);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(sort_json).collect())
        }
        other => other,
    }
}

/// Compute versioned canonical SHA-256 digest prefixed by `IR_FORMAT_VERSION` and domain tag.
pub fn canonical_hash<T: Serialize>(domain_tag: &str, value: &T) -> StoreResult<Digest32> {
    let payload = canonical_bytes(value)?;
    let mut hasher = Sha256::new();
    hasher.update(IR_FORMAT_VERSION.to_be_bytes());
    hasher.update((domain_tag.len() as u32).to_be_bytes());
    hasher.update(domain_tag.as_bytes());
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(&payload);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(Digest32(arr))
}

pub fn validate_id(label: &str, value: &str) -> StoreResult<()> {
    if value.is_empty() || value.len() > MAX_IDENTITY_BYTES || value.contains('\0') {
        return Err(StoreError::InvalidInput(format!(
            "{label} must be 1..={MAX_IDENTITY_BYTES} bytes without NUL"
        )));
    }
    Ok(())
}

/// Typed storage failure taxonomy separating retryable uncertainty, conflicts,
/// scope denials, corruption, expired results and volatility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    SessionRetired(String),
    Pending(String),
    Unknown(String),
    Conflict(String),
    ExpiredResult(String),
    DeniedScope(String),
    ExhaustedBudget(String),
    Corrupt(String),
    Unavailable(String),
    Unsupported(String),
    InvalidInput(String),
    NotDurable(String),
    NotFound(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionRetired(m) => write!(f, "session retired: {m}"),
            Self::Pending(m) => write!(f, "operation pending: {m}"),
            Self::Unknown(m) => write!(f, "outcome unknown; observe by identity before retry: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::ExpiredResult(m) => write!(f, "result expired for settled operation: {m}"),
            Self::DeniedScope(m) => write!(f, "scope denied: {m}"),
            Self::ExhaustedBudget(m) => write!(f, "budget exhausted: {m}"),
            Self::Corrupt(m) => write!(f, "corrupt storage state: {m}"),
            Self::Unavailable(m) => write!(f, "storage unavailable: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported store format or operation: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::NotDurable(m) => write!(f, "backend does not provide restart durability: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

pub type StoreResult<T> = Result<T, StoreError>;

/// Logical mutation accounting returned alongside write receipts for §2.2 verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteCounts {
    pub rows_inserted: u64,
    pub rows_updated: u64,
    pub rows_deleted: u64,
    pub content_manifests_added: u64,
    pub content_chunks_added: u64,
    pub content_bytes_added: u64,
    pub content_reused_hits: u64,
}

impl WriteCounts {
    pub const fn zero() -> Self {
        Self {
            rows_inserted: 0,
            rows_updated: 0,
            rows_deleted: 0,
            content_manifests_added: 0,
            content_chunks_added: 0,
            content_bytes_added: 0,
            content_reused_hits: 0,
        }
    }

    pub const fn total_row_mutations(&self) -> u64 {
        self.rows_inserted + self.rows_updated + self.rows_deleted
    }

    pub fn is_zero_business_write(&self) -> bool {
        self.total_row_mutations() == 0
            && self.content_manifests_added == 0
            && self.content_chunks_added == 0
            && self.content_bytes_added == 0
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.rows_inserted += other.rows_inserted;
        self.rows_updated += other.rows_updated;
        self.rows_deleted += other.rows_deleted;
        self.content_manifests_added += other.content_manifests_added;
        self.content_chunks_added += other.content_chunks_added;
        self.content_bytes_added += other.content_bytes_added;
        self.content_reused_hits += other.content_reused_hits;
    }
}

/// Outcome of a write operation pairing the committed value with exact logical write counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutcome<T> {
    pub value: T,
    pub replayed: bool,
    pub writes: WriteCounts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreMeta {
    pub namespace: String,
    pub format: u64,
    pub writer_epoch: u64,
    pub dashboard_since_ms: Option<u64>,
    pub durable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OwnerScope {
    pub owner: String,
}

impl OwnerScope {
    pub fn new(owner: impl Into<String>) -> StoreResult<Self> {
        let owner = owner.into();
        validate_id("owner", &owner)?;
        Ok(Self { owner })
    }
}

/// Immutable Session scope bound at admission.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionScope {
    pub owner: String,
    pub root_session: String,
    pub session_id: String,
    pub parent_session: Option<String>,
    pub project_id: Option<String>,
}

impl SessionScope {
    pub fn validate(&self) -> StoreResult<()> {
        validate_id("owner", &self.owner)?;
        validate_id("root_session", &self.root_session)?;
        validate_id("session_id", &self.session_id)?;
        if let Some(parent) = &self.parent_session {
            validate_id("parent_session", parent)?;
            if parent == &self.session_id || self.root_session == self.session_id {
                return Err(StoreError::InvalidInput(
                    "child session must differ from root and parent".into(),
                ));
            }
        } else if self.root_session != self.session_id {
            return Err(StoreError::InvalidInput(
                "root session must have root_session == session_id and no parent".into(),
            ));
        }
        if let Some(project) = &self.project_id {
            validate_id("project_id", project)?;
        }
        Ok(())
    }
}

/// Content sharing boundary. Empty scope string is reserved strictly for `OwnerLibrary`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ContentDomain {
    Session { owner: String, session_id: String },
    OwnerLibrary { owner: String },
}

impl ContentDomain {
    pub fn owner(&self) -> &str {
        match self {
            Self::Session { owner, .. } | Self::OwnerLibrary { owner } => owner,
        }
    }

    pub fn scope_key(&self) -> &str {
        match self {
            Self::Session { session_id, .. } => session_id,
            Self::OwnerLibrary { .. } => "",
        }
    }

    pub fn validate(&self) -> StoreResult<()> {
        validate_id("owner", self.owner())?;
        if let Self::Session { session_id, .. } = self {
            validate_id("session_id", session_id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentRef {
    pub domain: ContentDomain,
    pub digest: Digest32,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStateKind {
    Creating,
    Ready,
    Retiring,
    Retired,
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxHeadEntry {
    pub owner: String,
    pub session_id: String,
    pub agent: String,
    pub rev: u64,
    pub next_ordinal: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxStatus {
    Queued,
    Consumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxMessageEntry {
    pub owner: String,
    pub session_id: String,
    pub agent: String,
    pub message_op: String,
    pub ordinal: u64,
    pub receipt_seq: u64,
    pub input_hash: Digest32,
    pub status: InboxStatus,
    pub carrier: Option<Digest32>,
    pub dialogue_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Audit,
    Display,
    Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StreamKey {
    pub owner: String,
    pub session_id: String,
    pub kind: StreamKind,
    /// Empty string for Audit and Display; non-empty canonical ledger name for Usage.
    pub ledger: String,
}

impl StreamKey {
    /// Validate nested rows before origin lookup, including deletion intents and retries.
    pub fn validate_display(
        &self,
        attempt: Option<&str>,
        blocks: &[DisplayBlockEntry],
        links: &[DisplayLinkEntry],
    ) -> StoreResult<()> {
        if self.kind != StreamKind::Display {
            if !blocks.is_empty() || !links.is_empty() {
                return Err(StoreError::InvalidInput(
                    "display rows require a display stream".into(),
                ));
            }
            return Ok(());
        }
        if attempt.is_none() {
            return Err(StoreError::InvalidInput(
                "display stream event requires attempt".into(),
            ));
        }
        if blocks
            .iter()
            .any(|b| b.owner != self.owner || b.session_id != self.session_id)
            || links
                .iter()
                .any(|l| l.owner != self.owner || l.session_id != self.session_id)
        {
            return Err(StoreError::DeniedScope(
                "display row scope does not match stream scope".into(),
            ));
        }
        for link in links {
            if link.kind == DisplayLinkKind::SelectionIntent {
                // A selection with neither field set deletes the intent.
                if link.target.is_some() {
                    return Err(StoreError::InvalidInput(
                        "selection_intent link forbids target".into(),
                    ));
                }
            } else if link.intent_bytes.is_some() {
                return Err(StoreError::InvalidInput(
                    "non-selection display link forbids intent_bytes".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> StoreResult<()> {
        validate_id("owner", &self.owner)?;
        validate_id("session_id", &self.session_id)?;
        match self.kind {
            StreamKind::Audit | StreamKind::Display => {
                if !self.ledger.is_empty() {
                    return Err(StoreError::InvalidInput(
                        "audit and display streams require empty ledger".into(),
                    ));
                }
            }
            StreamKind::Usage => validate_id("usage ledger", &self.ledger)?,
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHeadEntry {
    pub key: StreamKey,
    pub seq: u64,
    pub chain: Option<Digest32>,
    pub checkpoint_seq: Option<u64>,
    pub checkpoint: Option<Digest32>,
    pub dashboard_through: Option<u64>,
}

impl StreamHeadEntry {
    /// Check a monotone usage summary CAS under the backend's writer fence.
    /// A lost commit acknowledgement must be observable without rewriting
    /// either the summary object or its head, even if newer events arrived.
    pub fn check_usage_checkpoint(
        &self,
        expected: u64,
        next: u64,
        summary: &[u8],
    ) -> StoreResult<Option<CommitOutcome<Self>>> {
        self.key.validate()?;
        if self.key.kind != StreamKind::Usage || next == 0 || next > self.seq || expected > next {
            return Err(StoreError::InvalidInput("invalid usage checkpoint range".into()));
        }
        let current = self.checkpoint_seq.unwrap_or(0);
        if current > self.seq || self.checkpoint.is_some() != self.checkpoint_seq.is_some() {
            return Err(StoreError::Corrupt("inconsistent usage checkpoint".into()));
        }
        if current == next {
            if self.checkpoint != Some(Digest32::of_bytes(summary)) {
                return Err(StoreError::Conflict("usage checkpoint content differs".into()));
            }
            return Ok(Some(CommitOutcome {
                value: self.clone(),
                replayed: true,
                writes: WriteCounts::zero(),
            }));
        }
        if expected != current || next < current {
            return Err(StoreError::Conflict("stale usage checkpoint".into()));
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEventEntry {
    pub key: StreamKey,
    pub seq: u64,
    pub origin: String,
    pub input_hash: Digest32,
    pub body: Digest32,
    pub event_kind: String,
    pub prev_hash: Option<Digest32>,
    pub record_hash: Option<Digest32>,
    pub epoch: Option<u64>,
    pub turn_no: Option<u64>,
    pub round_no: Option<u64>,
    pub call_id: Option<String>,
    pub request_hash: Option<Digest32>,
    pub attempt: Option<String>,
    pub occurred_ms: u64,
    pub metrics_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayBlockEntry {
    pub owner: String,
    pub session_id: String,
    pub block_id: String,
    pub parent_block: Option<String>,
    pub block_type: String,
    pub content_ref: String,
    pub content_bytes: u64,
    pub seq: u64,
    pub occurred_ms: u64,
    pub attempt: String,
    pub stream_key: String,
    pub origin_scope: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayLinkKind {
    Checkpoint,
    AttemptParent,
    SelectionIntent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayLinkEntry {
    pub owner: String,
    pub session_id: String,
    pub kind: DisplayLinkKind,
    pub link_key: String,
    pub target: Option<String>,
    pub intent_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxBatchRow {
    pub message_op: String,
    pub ordinal: u64,
    pub input_hash: Digest32,
    pub status: InboxStatus,
    pub carrier_bytes: Option<Vec<u8>>,
    pub dialogue_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxBatchCommit {
    pub owner: OwnerScope,
    pub session_id: String,
    pub agent: String,
    pub expected_rev: Option<u64>,
    pub next_rev: u64,
    pub next_ordinal: u64,
    pub complete: bool,
    pub rows: Vec<InboxBatchRow>,
}

/// A stream publication with independently reusable contents. The same write
/// transaction owns the envelope, its bodies and the stream-specific metadata.
pub struct SegmentedEvent<'a> {
    pub key: StreamKey,
    pub expected_seq: u64,
    pub origin: String,
    pub input_hash: Digest32,
    pub envelope_bytes: &'a [u8],
    pub extra_blobs: Vec<Vec<u8>>,
    pub occurred_ms: u64,
    pub details: EventDetails,
}

pub enum EventDetails {
    Audit {
        prev_hash: Option<Digest32>,
        record_hash: Option<Digest32>,
        segmented: bool,
    },
    Display {
        attempt: Option<String>,
        blocks: Vec<DisplayBlockEntry>,
        links: Vec<DisplayLinkEntry>,
        checkpoint: Option<Vec<u8>>,
    },
}

#[derive(Default)]
pub struct StreamFields {
    pub event_kind: String,
    pub prev_hash: Option<Digest32>,
    pub record_hash: Option<Digest32>,
    pub attempt: Option<String>,
    pub blocks: Vec<DisplayBlockEntry>,
    pub links: Vec<DisplayLinkEntry>,
    pub checkpoint: Option<Vec<u8>>,
}

pub const AUDIT_BODIES: &str = "audit_bodies_v1";

impl EventDetails {
    pub fn for_stream(self, kind: StreamKind, input_hash: Digest32) -> StoreResult<StreamFields> {
        match (kind, self) {
            (
                StreamKind::Audit,
                Self::Audit {
                    prev_hash,
                    record_hash,
                    segmented,
                },
            ) => Ok(StreamFields {
                event_kind: if segmented { AUDIT_BODIES } else { "audit" }.into(),
                prev_hash,
                record_hash,
                ..Default::default()
            }),
            (
                StreamKind::Display,
                Self::Display {
                    attempt,
                    blocks,
                    links,
                    checkpoint,
                },
            ) => Ok(StreamFields {
                event_kind: "display".into(),
                record_hash: Some(input_hash),
                attempt,
                blocks,
                links,
                checkpoint,
                ..Default::default()
            }),
            _ => Err(StoreError::InvalidInput(
                "event details disagree with stream kind".into(),
            )),
        }
    }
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

/// Shared mapping from `StoreError` to `microcrab_session::Error`.
pub fn map_store_error(err: StoreError) -> microcrab_session::Error {
    use microcrab_session::Error;
    match err {
        StoreError::SessionRetired(msg) => Error::Protocol(msg.into()),
        StoreError::Conflict(msg) => Error::Protocol(msg.into()),
        StoreError::NotFound(msg) => Error::Protocol(msg.into()),
        StoreError::DeniedScope(msg) => Error::denied_with_private("Storage scope denied", msg),
        StoreError::InvalidInput(msg) => Error::Config(msg.into()),
        StoreError::ExhaustedBudget(msg) => Error::Protocol(msg.into()),
        StoreError::Pending(_) => Error::Busy,
        StoreError::Unknown(_) => Error::ExecutionInterrupted,
        StoreError::ExpiredResult(msg) => Error::ExpiredResult(msg.into()),
        StoreError::NotDurable(msg) | StoreError::Unsupported(msg) => Error::Config(msg.into()),
        StoreError::Corrupt(msg) => Error::audit_with_private("Storage integrity check failed", msg),
        StoreError::Unavailable(msg) => {
            Error::Lifecycle(format!("Storage unavailable: {msg}").into())
        }
    }
}

/// Typed stream-write error mapping: maps retired-session rejections to `Error::Closed`
/// so destructive close never confuses real corruption/missing-content errors with retirement.
pub fn map_stream_write_error(err: StoreError) -> microcrab_session::Error {
    match err {
        StoreError::SessionRetired(_) => microcrab_session::Error::Closed,
        other => map_store_error(other),
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}
