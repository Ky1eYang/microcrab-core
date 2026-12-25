//! Reference in-memory implementation of `RuntimeStoragePort` over the pure
//! two-phase Sans-I/O `RuntimeStateKernel` with deterministic fault injection
//! and exact logical `WriteCounts` accounting.
//!
//! Enforces every runtime invariant except restart durability
//! (`require_restart_durability` always returns `StoreError::NotDurable`).

use super::contracts::*;
use super::kernel::{ContentOp, PreparedCommit, RuntimeDelta, RuntimeStateKernel};
use super::types::*;
use async_trait::async_trait;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Deterministic failure injection points for crash/fault matrix tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultPoint {
    PreAdmission,
    PostStaging,
    PostEvidence,
    PreJournalCommit,
    PostJournalCommitLostAck,
    PreSettlement,
    PostSettlementLostAck,
    DuringPurge,
}

#[derive(Default)]
struct FaultState {
    armed: VecDeque<(FaultPoint, StoreError)>,
}

/// Thread-safe one-shot fault injector for deterministic contract testing.
#[derive(Clone, Default)]
pub struct FaultInjector {
    inner: Arc<Mutex<FaultState>>,
}

impl FaultInjector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn arm(&self, point: FaultPoint, error: StoreError) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .armed
            .push_back((point, error));
    }

    pub fn take(&self, point: FaultPoint) -> Option<StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pos = guard.armed.iter().position(|(p, _)| *p == point)?;
        guard.armed.remove(pos).map(|(_, err)| err)
    }

    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .armed
            .clear();
    }
}

#[derive(Clone)]
struct ContentRecord {
    length: u64,
    inline_bytes: Option<Vec<u8>>,
    chunks: Vec<Vec<u8>>,
}

impl ContentRecord {
    fn reconstruct(&self) -> Vec<u8> {
        if let Some(inline) = &self.inline_bytes {
            return inline.clone();
        }
        let mut out = Vec::with_capacity(self.length as usize);
        for chunk in &self.chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    fn chunk_count(&self) -> u64 {
        self.chunks.len() as u64
    }
}

struct Inner {
    meta: StoreMeta,
    frame_cap: usize,
    kernel: RuntimeStateKernel,
    contents: HashMap<(String, String, Digest32), ContentRecord>,
}

impl Inner {
    fn put_content_inner(
        &mut self,
        domain: &ContentDomain,
        bytes: &[u8],
        writes: &mut WriteCounts,
    ) -> StoreResult<ContentRef> {
        domain.validate()?;
        if self.frame_cap == 0 {
            return Err(StoreError::InvalidInput(
                "frame cap must be positive".into(),
            ));
        }
        let digest = Digest32::of_bytes(bytes);
        let key = (
            domain.owner().to_owned(),
            domain.scope_key().to_owned(),
            digest,
        );
        if let Some(existing) = self.contents.get(&key) {
            if existing.length != bytes.len() as u64 || existing.reconstruct() != bytes {
                return Err(StoreError::Corrupt(
                    "digest collision or corrupt manifest bytes in scope".into(),
                ));
            }
            writes.content_reused_hits += 1;
            return Ok(ContentRef {
                domain: domain.clone(),
                digest,
                length: existing.length,
            });
        }
        let record = if bytes.len() <= self.frame_cap {
            ContentRecord {
                length: bytes.len() as u64,
                inline_bytes: Some(bytes.to_vec()),
                chunks: Vec::new(),
            }
        } else {
            let chunks = bytes.chunks(self.frame_cap).map(|c| c.to_vec()).collect();
            ContentRecord {
                length: bytes.len() as u64,
                inline_bytes: None,
                chunks,
            }
        };
        let chunk_count = record.chunk_count();
        self.contents.insert(key, record);
        writes.rows_inserted += 1 + chunk_count;
        writes.content_manifests_added += 1;
        writes.content_chunks_added += chunk_count;
        writes.content_bytes_added += bytes.len() as u64;
        Ok(ContentRef {
            domain: domain.clone(),
            digest,
            length: bytes.len() as u64,
        })
    }

    fn execute_content_ops(
        &mut self,
        ops: Vec<ContentOp>,
        writes: &mut WriteCounts,
    ) -> StoreResult<()> {
        for op in ops {
            match op {
                ContentOp::Put { domain, bytes } => {
                    let _ = self.put_content_inner(&domain, &bytes, writes)?;
                }
                ContentOp::VerifyExisting {
                    domain,
                    digest,
                    expected_len,
                } => {
                    domain.validate()?;
                    let key = (
                        domain.owner().to_owned(),
                        domain.scope_key().to_owned(),
                        digest,
                    );
                    let existing = self
                        .contents
                        .get(&key)
                        .ok_or_else(|| StoreError::NotFound("referenced content missing".into()))?;
                    if existing.length != expected_len {
                        return Err(StoreError::InvalidInput("content length mismatch".into()));
                    }
                }
            }
        }
        Ok(())
    }

    fn commit_prepared<T>(
        &mut self,
        prepared: PreparedCommit<T, RuntimeDelta>,
    ) -> StoreResult<CommitOutcome<T>> {
        if prepared.replayed && prepared.content_ops.is_empty() && prepared.deltas.is_empty() {
            return Ok(CommitOutcome {
                value: prepared.value,
                replayed: true,
                writes: WriteCounts::zero(),
            });
        }
        let mut writes = prepared.row_writes;
        self.execute_content_ops(prepared.content_ops, &mut writes)?;
        for delta in prepared.deltas {
            self.kernel.apply(delta);
        }
        Ok(CommitOutcome {
            value: prepared.value,
            replayed: prepared.replayed,
            writes,
        })
    }

    fn get_content_inner(&self, domain: &ContentDomain, digest: Digest32) -> Option<Vec<u8>> {
        let key = (
            domain.owner().to_owned(),
            domain.scope_key().to_owned(),
            digest,
        );
        self.contents.get(&key).map(ContentRecord::reconstruct)
    }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ReadCounts {
    pub(crate) messages: std::sync::atomic::AtomicUsize,
    pub(crate) listings: std::sync::atomic::AtomicUsize,
    pub(crate) contents: std::sync::atomic::AtomicUsize,
}

/// Reference volatile storage instance over `RuntimeStateKernel`.
#[derive(Clone)]
pub struct MemoryStorageInstance {
    inner: Arc<Mutex<Inner>>,
    faults: FaultInjector,
    #[cfg(test)]
    pub(crate) reads: Arc<ReadCounts>,
}

impl MemoryStorageInstance {
    pub fn new(namespace: impl Into<String>, frame_cap: usize) -> Self {
        let meta = StoreMeta {
            namespace: namespace.into(),
            format: IR_FORMAT_VERSION as u64,
            writer_epoch: 1,
            dashboard_since_ms: None,
            durable: false,
        };
        Self {
            inner: Arc::new(Mutex::new(Inner {
                meta,
                frame_cap,
                kernel: RuntimeStateKernel::default(),
                contents: HashMap::new(),
            })),
            faults: FaultInjector::new(),
            #[cfg(test)]
            reads: Arc::default(),
        }
    }

    pub fn with_default_frame_cap(namespace: impl Into<String>) -> Self {
        Self::new(namespace, DEFAULT_CONTENT_FRAME_BYTES)
    }

    pub fn faults(&self) -> &FaultInjector {
        &self.faults
    }

    pub fn content_manifest_count(&self, domain: &ContentDomain) -> usize {
        let g = self.lock();
        g.contents
            .keys()
            .filter(|(owner, scope, _)| owner == domain.owner() && scope == domain.scope_key())
            .count()
    }

    /// Ensure an ephemeral `Ready` session scope exists for standalone Core runtime handles.
    pub fn ensure_ephemeral_session(&self, scope: SessionScope) -> StoreResult<()> {
        scope.validate()?;
        let mut g = self.lock();
        if let Some(existing) = g.kernel.sessions.get(&scope.session_id) {
            if existing.scope.owner != scope.owner {
                return Err(StoreError::DeniedScope(
                    "ephemeral session owner mismatch".into(),
                ));
            }
            return Ok(());
        }
        g.kernel.apply(RuntimeDelta::SessionScopeUpserted {
            scope,
            state: SessionStateKind::Ready,
        });
        Ok(())
    }

    /// Create a fresh volatile instance pre-seeded with one `"ephemeral"` `Ready` session.
    pub(crate) fn ephemeral_session(session_id: &str) -> StoreResult<Arc<Self>> {
        let memory = Arc::new(Self::with_default_frame_cap("ephemeral"));
        memory.ensure_ephemeral_session(SessionScope {
            owner: "ephemeral".into(),
            root_session: session_id.into(),
            session_id: session_id.into(),
            parent_session: None,
            project_id: None,
        })?;
        Ok(memory)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl InstanceAuthority for MemoryStorageInstance {
    async fn meta(&self) -> StoreResult<StoreMeta> {
        Ok(self.lock().meta.clone())
    }

    async fn is_durable(&self) -> bool {
        false
    }

    async fn drain(&self) -> StoreResult<()> {
        Ok(())
    }

    async fn get_session_scope(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<(SessionScope, SessionStateKind)>> {
        self.lock().kernel.get_session_scope(owner, session_id)
    }

    async fn list_session_descendants(
        &self,
        owner: &OwnerScope,
        root_session: &str,
    ) -> StoreResult<Vec<SessionScope>> {
        Ok(self
            .lock()
            .kernel
            .list_session_descendants(owner, root_session))
    }
}

#[async_trait]
impl ContentPort for MemoryStorageInstance {
    async fn put_bytes(
        &self,
        domain: &ContentDomain,
        bytes: &[u8],
    ) -> StoreResult<CommitOutcome<ContentRef>> {
        if let Some(err) = self.faults.take(FaultPoint::PostStaging) {
            return Err(err);
        }
        let mut g = self.lock();
        if let ContentDomain::Session { owner, session_id } = domain {
            let _ = g.kernel.check_live(owner, session_id, true)?;
        }
        let mut writes = WriteCounts::zero();
        let cref = g.put_content_inner(domain, bytes, &mut writes)?;
        let replayed = writes.content_manifests_added == 0;
        Ok(CommitOutcome {
            value: cref,
            replayed,
            writes,
        })
    }

    async fn get_bytes(
        &self,
        domain: &ContentDomain,
        digest: Digest32,
    ) -> StoreResult<Option<Vec<u8>>> {
        #[cfg(test)]
        self.reads
            .contents
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        domain.validate()?;
        let g = self.lock();
        Ok(g.get_content_inner(domain, digest))
    }

    async fn chunk_count(
        &self,
        domain: &ContentDomain,
        digest: Digest32,
    ) -> StoreResult<Option<u64>> {
        domain.validate()?;
        let g = self.lock();
        let key = (
            domain.owner().to_owned(),
            domain.scope_key().to_owned(),
            digest,
        );
        Ok(g.contents.get(&key).map(ContentRecord::chunk_count))
    }
}

#[async_trait]
impl JournalPort for MemoryStorageInstance {
    async fn get_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<JournalHeadEntry>> {
        self.lock().kernel.get_journal_head(owner, session_id)
    }

    async fn get_node(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        node: Digest32,
    ) -> StoreResult<Option<HistoryNodeEntry>> {
        self.lock().kernel.get_node(owner, session_id, node)
    }

    async fn get_commit_witness(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        commit_id: &str,
    ) -> StoreResult<Option<JournalCommitWitness>> {
        self.lock()
            .kernel
            .get_commit_witness(owner, session_id, commit_id)
    }

    async fn get_redo_stack(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<Digest32>> {
        self.lock().kernel.get_redo_stack(owner, session_id, limit)
    }

    async fn commit_history(
        &self,
        commit: HistoryCommit,
    ) -> StoreResult<CommitOutcome<(JournalHeadEntry, JournalCommitWitness)>> {
        if let Some(err) = self.faults.take(FaultPoint::PreJournalCommit) {
            return Err(err);
        }
        let outcome = {
            let mut g = self.lock();
            let prepared = g.kernel.prepare_commit_history(commit)?;
            g.commit_prepared(prepared)?
        };
        if !outcome.replayed
            && let Some(err) = self.faults.take(FaultPoint::PostJournalCommitLostAck)
        {
            return Err(err);
        }
        Ok(outcome)
    }

    async fn put_evidence(
        &self,
        evidence: EvidenceSlotRef,
        bytes: &[u8],
    ) -> StoreResult<CommitOutcome<EvidenceSlotRef>> {
        let outcome = {
            let mut g = self.lock();
            let prepared = g.kernel.prepare_put_evidence(evidence, bytes)?;
            g.commit_prepared(prepared)?
        };
        if !outcome.replayed
            && let Some(err) = self.faults.take(FaultPoint::PostEvidence)
        {
            return Err(err);
        }
        Ok(outcome)
    }

    async fn get_evidence(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        source_kind: EvidenceSourceKind,
        source_id: &str,
        slot: &str,
    ) -> StoreResult<Option<EvidenceSlotRef>> {
        self.lock()
            .kernel
            .get_evidence(owner, session_id, source_kind, source_id, slot)
    }

    async fn get_latest_travel_intent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<TravelIntent>> {
        self.lock()
            .kernel
            .get_latest_travel_intent(owner, session_id)
    }

    async fn read_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        include_versions: bool,
    ) -> StoreResult<Option<RecoveryRead>> {
        self.lock()
            .kernel
            .read_recovery(owner, session_id, include_versions)
    }

    async fn write_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        update: RecoveryWrite,
    ) -> StoreResult<()> {
        let mut g = self.lock();
        let prepared = g.kernel.prepare_write_recovery(owner, session_id, update)?;
        g.commit_prepared(prepared).map(|_| ())
    }
}

#[async_trait]
impl InboxPort for MemoryStorageInstance {
    async fn init_agent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: String,
    ) -> StoreResult<CommitOutcome<InboxHeadEntry>> {
        let mut g = self.lock();
        let prepared = g.kernel.prepare_init_agent(owner, session_id, agent)?;
        g.commit_prepared(prepared)
    }

    async fn get_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<InboxHeadEntry>> {
        self.lock().kernel.get_inbox_head(owner, session_id)
    }

    async fn admit_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        message_op: String,
        input_hash: Digest32,
        carrier_bytes: &[u8],
        dialogue_bytes: Option<Vec<u8>>,
    ) -> StoreResult<CommitOutcome<(InboxHeadEntry, InboxMessageEntry)>> {
        let mut g = self.lock();
        let prepared = g.kernel.prepare_admit_message(
            owner,
            session_id,
            agent,
            message_op,
            input_hash,
            carrier_bytes,
            dialogue_bytes,
        )?;
        g.commit_prepared(prepared)
    }

    async fn consume_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
        expected_rev: u64,
    ) -> StoreResult<CommitOutcome<(InboxHeadEntry, InboxMessageEntry)>> {
        let mut g = self.lock();
        let prepared =
            g.kernel
                .prepare_consume_message(owner, session_id, message_op, expected_rev)?;
        g.commit_prepared(prepared)
    }

    async fn get_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
    ) -> StoreResult<Option<InboxMessageEntry>> {
        #[cfg(test)]
        self.reads
            .messages
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.lock()
            .kernel
            .get_inbox_message(owner, session_id, message_op)
    }

    async fn list_queued(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<InboxMessageEntry>> {
        #[cfg(test)]
        self.reads
            .listings
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.lock().kernel.list_queued(owner, session_id)
    }

    async fn list_inbox_messages(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        limit: Option<usize>,
    ) -> StoreResult<Vec<InboxMessageEntry>> {
        #[cfg(test)]
        self.reads
            .listings
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.lock()
            .kernel
            .list_inbox_messages(owner, session_id, agent, limit)
    }

    async fn apply_inbox_batch(&self, batch: InboxBatchCommit) -> StoreResult<()> {
        let mut g = self.lock();
        let prepared = g.kernel.prepare_apply_inbox_batch(batch)?;
        g.commit_prepared(prepared).map(|_| ())
    }
}

#[async_trait]
impl StreamPort for MemoryStorageInstance {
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
    ) -> StoreResult<CommitOutcome<(StreamHeadEntry, StreamEventEntry)>> {
        let mut g = self.lock();
        let prepared = g.kernel.prepare_append_event(
            key,
            expected_seq,
            origin,
            input_hash,
            body_bytes,
            Vec::new(),
            event_kind,
            prev_hash,
            record_hash,
            attempt,
            occurred_ms,
            metrics_bytes,
            display_blocks,
            display_links,
            checkpoint_bytes,
        )?;
        g.commit_prepared(prepared)
    }

    async fn get_head(&self, key: &StreamKey) -> StoreResult<Option<StreamHeadEntry>> {
        self.lock().kernel.get_stream_head(key)
    }

    async fn read_events(
        &self,
        key: &StreamKey,
        after_seq: u64,
        limit: usize,
    ) -> StoreResult<Vec<StreamEventEntry>> {
        self.lock().kernel.read_events(key, after_seq, limit)
    }

    async fn advance_usage_checkpoint(
        &self,
        key: &StreamKey,
        expected_checkpoint_seq: u64,
        new_checkpoint_seq: u64,
        summary_bytes: &[u8],
    ) -> StoreResult<CommitOutcome<StreamHeadEntry>> {
        let mut g = self.lock();
        let prepared = g.kernel.prepare_usage_checkpoint(
            key,
            expected_checkpoint_seq,
            new_checkpoint_seq,
            summary_bytes,
        )?;
        g.commit_prepared(prepared)
    }

    async fn read_display_block(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        block_id: &str,
    ) -> StoreResult<Option<DisplayBlockEntry>> {
        self.lock()
            .kernel
            .read_display_block(owner, session_id, block_id)
    }

    async fn read_display_link(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        kind: DisplayLinkKind,
        link_key: &str,
    ) -> StoreResult<Option<DisplayLinkEntry>> {
        self.lock()
            .kernel
            .read_display_link(owner, session_id, kind, link_key)
    }

    async fn append_segmented_event(
        &self,
        event: SegmentedEvent<'_>,
    ) -> StoreResult<CommitOutcome<(StreamHeadEntry, StreamEventEntry)>> {
        let fields = event.details.for_stream(event.key.kind, event.input_hash)?;
        let mut g = self.lock();
        let prepared = g.kernel.prepare_append_event(
            event.key,
            event.expected_seq,
            event.origin,
            event.input_hash,
            event.envelope_bytes,
            event.extra_blobs,
            fields.event_kind,
            fields.prev_hash,
            fields.record_hash,
            fields.attempt,
            event.occurred_ms,
            None,
            fields.blocks,
            fields.links,
            fields.checkpoint,
        )?;
        g.commit_prepared(prepared)
    }

    async fn list_display_blocks(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayBlockEntry>> {
        self.lock().kernel.list_display_blocks(owner, session_id)
    }

    async fn list_display_links(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayLinkEntry>> {
        self.lock().kernel.list_display_links(owner, session_id)
    }
}
