//! Scoped async storage contracts separating Core semantics from Apps persistence.
//!
//! No method exposes raw SQL transactions, file paths, or Apps-only DTOs.

use super::types::*;
use async_trait::async_trait;

#[async_trait]
pub trait InstanceAuthority: Send + Sync {
    async fn meta(&self) -> StoreResult<StoreMeta>;
    async fn is_durable(&self) -> bool;
    /// Fail closed on volatile backends when a caller requires restart durability.
    async fn require_restart_durability(&self) -> StoreResult<()> {
        if self.is_durable().await {
            Ok(())
        } else {
            Err(StoreError::NotDurable(
                "memory reference instance cannot persist across restarts".into(),
            ))
        }
    }
    async fn drain(&self) -> StoreResult<()>;

    /// A missing session and a session outside the calling owner both read as None.
    async fn get_session_scope(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<(SessionScope, SessionStateKind)>>;

    async fn list_session_descendants(
        &self,
        owner: &OwnerScope,
        root_session: &str,
    ) -> StoreResult<Vec<SessionScope>>;
}

#[async_trait]
pub trait ContentPort: Send + Sync {
    async fn put_bytes(
        &self,
        domain: &ContentDomain,
        bytes: &[u8],
    ) -> StoreResult<CommitOutcome<ContentRef>>;
    async fn get_bytes(
        &self,
        domain: &ContentDomain,
        digest: Digest32,
    ) -> StoreResult<Option<Vec<u8>>>;
    async fn chunk_count(&self, domain: &ContentDomain, digest: Digest32) -> StoreResult<Option<u64>>;
}

#[async_trait]
pub trait JournalPort: Send + Sync {
    async fn get_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<JournalHeadEntry>>;

    async fn get_node(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        node: Digest32,
    ) -> StoreResult<Option<HistoryNodeEntry>>;

    async fn get_commit_witness(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        commit_id: &str,
    ) -> StoreResult<Option<JournalCommitWitness>>;

    /// Walk persistent linked redo stack up to `limit` entries without reserializing history.
    async fn get_redo_stack(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<Digest32>>;

    async fn commit_history(
        &self,
        commit: HistoryCommit,
    ) -> StoreResult<CommitOutcome<(JournalHeadEntry, JournalCommitWitness)>>;

    /// Bind a slot once. Verify the bytes on every call and reject a changed binding.
    async fn put_evidence(
        &self,
        evidence: EvidenceSlotRef,
        bytes: &[u8],
    ) -> StoreResult<CommitOutcome<EvidenceSlotRef>>;

    async fn get_evidence(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        source_kind: EvidenceSourceKind,
        source_id: &str,
        slot: &str,
    ) -> StoreResult<Option<EvidenceSlotRef>>;

    async fn get_latest_travel_intent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<TravelIntent>>;

    async fn read_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        include_versions: bool,
    ) -> StoreResult<Option<RecoveryRead>>;

    async fn write_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        update: RecoveryWrite,
    ) -> StoreResult<()>;
}

#[async_trait]
pub trait InboxPort: Send + Sync {
    async fn init_agent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: String,
    ) -> StoreResult<CommitOutcome<InboxHeadEntry>>;

    async fn get_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<InboxHeadEntry>>;

    async fn admit_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        message_op: String,
        input_hash: Digest32,
        carrier_bytes: &[u8],
        dialogue_bytes: Option<Vec<u8>>,
    ) -> StoreResult<CommitOutcome<(InboxHeadEntry, InboxMessageEntry)>>;

    async fn consume_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
        expected_rev: u64,
    ) -> StoreResult<CommitOutcome<(InboxHeadEntry, InboxMessageEntry)>>;

    async fn get_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
    ) -> StoreResult<Option<InboxMessageEntry>>;

    async fn list_queued(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<InboxMessageEntry>>;

    /// Read both queued and consumed admissions in ascending ordinal order.
    async fn list_inbox_messages(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        limit: Option<usize>,
    ) -> StoreResult<Vec<InboxMessageEntry>>;

    async fn apply_inbox_batch(&self, batch: InboxBatchCommit) -> StoreResult<()>;
}

#[async_trait]
pub trait StreamPort: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn append_event(
        &self,
        key: StreamKey,
        expected_seq: u64,
        origin: String,
        input_hash: Digest32,
        body_bytes: &[u8],
        event_kind: String,
        prev_hash: Option<Digest32>,
        record_hash: Option<Digest32>,
        attempt: Option<String>,
        occurred_ms: u64,
        metrics_bytes: Option<Vec<u8>>,
        display_blocks: Vec<DisplayBlockEntry>,
        display_links: Vec<DisplayLinkEntry>,
        checkpoint_bytes: Option<Vec<u8>>,
    ) -> StoreResult<CommitOutcome<(StreamHeadEntry, StreamEventEntry)>>;

    async fn get_head(&self, key: &StreamKey) -> StoreResult<Option<StreamHeadEntry>>;

    async fn read_events(
        &self,
        key: &StreamKey,
        after_seq: u64,
        limit: usize,
    ) -> StoreResult<Vec<StreamEventEntry>>;

    async fn advance_usage_checkpoint(
        &self,
        key: &StreamKey,
        expected_checkpoint_seq: u64,
        new_checkpoint_seq: u64,
        summary_bytes: &[u8],
    ) -> StoreResult<CommitOutcome<StreamHeadEntry>>;

    async fn read_display_block(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        block_id: &str,
    ) -> StoreResult<Option<DisplayBlockEntry>>;

    async fn read_display_link(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        kind: DisplayLinkKind,
        link_key: &str,
    ) -> StoreResult<Option<DisplayLinkEntry>>;

    async fn append_segmented_event(
        &self,
        event: SegmentedEvent<'_>,
    ) -> StoreResult<CommitOutcome<(StreamHeadEntry, StreamEventEntry)>>;

    /// Atomically store deduplicated Display payload blobs alongside the event envelope,
    /// stream head advance, Display graph deltas, and checkpoint in one transaction.
    #[allow(clippy::too_many_arguments)]
    async fn append_display_event(
        &self,
        key: StreamKey,
        expected_seq: u64,
        origin: String,
        input_hash: Digest32,
        envelope_bytes: &[u8],
        extra_blobs: Vec<Vec<u8>>,
        attempt: Option<String>,
        occurred_ms: u64,
        display_blocks: Vec<DisplayBlockEntry>,
        display_links: Vec<DisplayLinkEntry>,
        checkpoint_bytes: Option<Vec<u8>>,
    ) -> StoreResult<CommitOutcome<(StreamHeadEntry, StreamEventEntry)>> {
        self.append_segmented_event(SegmentedEvent {
            key,
            expected_seq,
            origin,
            input_hash,
            envelope_bytes,
            extra_blobs,
            occurred_ms,
            details: EventDetails::Display {
                attempt,
                blocks: display_blocks,
                links: display_links,
                checkpoint: checkpoint_bytes,
            },
        })
        .await
    }

    async fn list_display_blocks(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayBlockEntry>>;

    async fn list_display_links(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayLinkEntry>>;
}

/// Runtime-only async storage port consumed by Core (`CreatorJournal`, `AuditHandle`,
/// `DisplayArchive`, `UsageStreamHandle`). Contains zero Server-only domain ports.
pub trait RuntimeStoragePort:
    InstanceAuthority + ContentPort + JournalPort + InboxPort + StreamPort + 'static
{
}

impl<T> RuntimeStoragePort for T where
    T: InstanceAuthority + ContentPort + JournalPort + InboxPort + StreamPort + 'static
{
}
