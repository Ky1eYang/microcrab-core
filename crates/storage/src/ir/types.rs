//! Canonical value types, scopes, digests, errors, and write accounting for Storage IR.
//!
//! Core retains full 32-byte SHA-256 digests (`Digest32`) internally; hex encoding is
//! strictly a boundary conversion.

mod inbox;
mod journal;
mod stream;

pub use inbox::*;
pub use journal::*;
pub use stream::*;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Canonical encoding format version for new IR bindings and manifests.
pub(super) const IR_FORMAT_VERSION: u32 = 1;

/// Maximum UTF-8 byte length for canonical identity strings (owner, session, op, binding).
const MAX_IDENTITY_BYTES: usize = 1024;

/// Maximum UTF-8 byte length for content chunk frame cap default (matches `SQLITE_FRAME_BYTES`).
pub(super) const DEFAULT_CONTENT_FRAME_BYTES: usize = 1024 * 1024;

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
            return Err(StoreError::InvalidInput(
                "digest hex must be 64 characters".into(),
            ));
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
        _ => Err(StoreError::InvalidInput(
            "invalid hex digit in digest".into(),
        )),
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

/// Canonical JSON key ordering: recursively sort object keys in place while preserving array order.
pub(crate) fn sort_canonical(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.sort_keys();
            for child in map.values_mut() {
                sort_canonical(child);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                if matches!(
                    child,
                    serde_json::Value::Object(_) | serde_json::Value::Array(_)
                ) {
                    sort_canonical(child);
                }
            }
        }
        _ => {}
    }
}

/// Produce canonical JSON bytes with sorted object keys so semantic digests are order-independent.
fn canonical_bytes<T: Serialize>(value: &T) -> StoreResult<Vec<u8>> {
    let mut v = serde_json::to_value(value)
        .map_err(|e| StoreError::InvalidInput(format!("canonical encode failed: {e}")))?;
    sort_canonical(&mut v);
    serde_json::to_vec(&v)
        .map_err(|e| StoreError::InvalidInput(format!("canonical serialize failed: {e}")))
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

/// Logical mutation accounting returned alongside write receipts.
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
        StoreError::Corrupt(msg) => {
            Error::audit_with_private("Storage integrity check failed", msg)
        }
        StoreError::Unavailable(msg) => {
            Error::Lifecycle(format!("Storage unavailable: {msg}").into())
        }
    }
}

/// Typed stream-write error mapping: maps retired-session rejections to `Error::Closed`
/// so destructive close never confuses real corruption/missing-content errors with retirement.
pub(crate) fn map_stream_write_error(err: StoreError) -> microcrab_session::Error {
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
