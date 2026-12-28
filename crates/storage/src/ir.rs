//! Backend-neutral storage Intermediate Representation (IR), scoped async contracts,
//! deterministic fault injection, and the reference in-memory model.
//!
//! This module has zero filesystem, SQLite, PostgreSQL, or Apps-DTO dependencies.
//! Durable adapters live in `microcrab-apps` and implement these contracts against
//! relational or transactional file stores.

pub mod contracts;
pub mod kernel;
pub mod memory;
pub mod types;

#[cfg(test)]
pub mod vectors;

pub use contracts::{
    ContentPort, InboxPort, InstanceAuthority, JournalPort, RuntimeStoragePort, StreamPort,
};
pub use kernel::{
    ContentOp, PreparedCommit, RuntimeDelta, RuntimeStateKernel, SessionRuntimeRecord,
    stream_key_str,
};
pub use memory::{FaultInjector, FaultPoint, MemoryStorageInstance};
pub use types::{
    AUDIT_BODIES, CommitOutcome, ContentDomain, ContentRef, Digest32, DisplayBlockEntry,
    DisplayLinkEntry, DisplayLinkKind, EventDetails, EvidenceSlotRef, EvidenceSourceKind,
    FileVersionEntry, HistoryCommit, HistoryNodeEntry, HistoryNodeKind, InboxBatchCommit,
    InboxBatchRow, InboxHeadEntry, InboxMessageEntry, InboxStatus, JournalCommitWitness,
    JournalHeadEntry, MutationBarrierEntry, MutationStateEntry, OwnedSegmentedEvent, OwnerScope,
    RecoveryChanges, RecoveryRead, RecoveryWrite, RedoUpdate, SegmentedEvent, SessionScope,
    SessionStateKind, StoreError, StoreMeta, StoreResult, StreamEventEntry, StreamFields,
    StreamHeadEntry, StreamKey, StreamKind, TravelIntent, WriteCounts, canonical_hash,
    map_store_error, prepare_recovery_write, validate_id,
};

pub(crate) use types::{map_stream_write_error, now_ms, sort_canonical};
