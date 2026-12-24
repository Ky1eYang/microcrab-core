//! Pure two-phase Sans-I/O runtime state kernel shared by `Memory` and `File` backends.
//!
//! Commit protocol (strict 5-step ordering):
//! 1. `prepare_*(&self, ...)` validates scope, fences, revisions, and idempotency
//!    against immutable state without mutating memory.
//! 2. Emits `PreparedCommit { value, replayed, row_writes, content_ops, deltas }`.
//! 3. Caller executes `content_ops` and persists `deltas` (e.g. WAL under `needs_recovery`).
//! 4. Caller confirms durable commit succeeded (clearing `needs_recovery`).
//! 5. Caller publishes memory state via `apply(&mut self, delta)` for each delta.

use super::types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Lightweight session authority mirror used by runtime port checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRuntimeRecord {
    pub scope: SessionScope,
    pub state: SessionStateKind,
}

/// Content-layer side effect emitted during phase 1 (`prepare_*`) and executed in phase 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentOp {
    Put {
        domain: ContentDomain,
        bytes: Vec<u8>,
    },
    VerifyExisting {
        domain: ContentDomain,
        digest: Digest32,
        expected_len: u64,
    },
}

/// Output of a read-only `prepare_*` validation pass.
#[derive(Debug, Clone)]
pub struct PreparedCommit<T, D = RuntimeDelta> {
    pub value: T,
    pub replayed: bool,
    pub row_writes: WriteCounts,
    pub content_ops: Vec<ContentOp>,
    pub deltas: Vec<D>,
}

impl<T, D> PreparedCommit<T, D> {
    pub fn replayed(value: T) -> Self {
        Self {
            value,
            replayed: true,
            row_writes: WriteCounts::zero(),
            content_ops: Vec::new(),
            deltas: Vec::new(),
        }
    }

    pub fn map_deltas<U>(self, f: impl FnMut(D) -> U) -> PreparedCommit<T, U> {
        PreparedCommit {
            value: self.value,
            replayed: self.replayed,
            row_writes: self.row_writes,
            content_ops: self.content_ops,
            deltas: self.deltas.into_iter().map(f).collect(),
        }
    }
}

/// Compact O(1) runtime delta record applied deterministically after durable commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeDelta {
    SessionScopeUpserted {
        scope: SessionScope,
        state: SessionStateKind,
    },
    PurgeSession {
        owner: String,
        sid: String,
    },
    HistoryNode(HistoryNodeEntry),
    RedoLink {
        key: String,
        prev: Option<Digest32>,
    },
    JournalHead(JournalHeadEntry),
    JournalCommit(JournalCommitWitness),
    Evidence(EvidenceSlotRef),
    MutationState(MutationStateEntry),
    MutationBarrier(MutationBarrierEntry),
    FileVersion(FileVersionEntry),
    InboxHead(InboxHeadEntry),
    InboxMessage(InboxMessageEntry),
    StreamHead(StreamHeadEntry),
    StreamEvent {
        key: String,
        origin_key: String,
        event: StreamEventEntry,
    },
    DisplayBlock(DisplayBlockEntry),
    DisplayLink(DisplayLinkEntry),
}

#[derive(Debug, Clone, Default)]
struct RuntimeInboxIndex {
    max_seq: u64,
    keys: Vec<String>,
}

/// Canonical serializable key for a stream head / prefix.
pub fn stream_key_str(k: &StreamKey) -> String {
    format!("{}\0{}\0{:?}\0{}", k.owner, k.session_id, k.kind, k.ledger)
}

pub fn session_pair_key(owner: &str, sid: &str) -> String {
    format!("{owner}\0{sid}")
}

/// Deterministic in-memory runtime tables backed by JSON-serializable `String`-keyed `BTreeMap`s.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeStateKernel {
    #[serde(default)]
    pub sessions: BTreeMap<String, SessionRuntimeRecord>,
    pub history_nodes: BTreeMap<String, HistoryNodeEntry>,
    pub redo_links: BTreeMap<String, Option<Digest32>>,
    pub journal_heads: BTreeMap<String, JournalHeadEntry>,
    pub journal_commits: BTreeMap<String, JournalCommitWitness>,
    pub evidence: BTreeMap<String, EvidenceSlotRef>,
    pub mutation_states: BTreeMap<String, MutationStateEntry>,
    pub mutation_barriers: BTreeMap<String, MutationBarrierEntry>,
    pub file_versions: BTreeMap<String, FileVersionEntry>,
    pub inbox_heads: BTreeMap<String, InboxHeadEntry>,
    pub inbox_messages: BTreeMap<String, InboxMessageEntry>,
    pub streams: BTreeMap<String, StreamHeadEntry>,
    pub stream_events: BTreeMap<String, StreamEventEntry>,
    pub stream_origins: BTreeMap<String, u64>,
    pub display_blocks: BTreeMap<String, DisplayBlockEntry>,
    pub display_links: BTreeMap<String, DisplayLinkEntry>,
    #[serde(skip)]
    journal_commit_by_op: HashMap<(String, String, String, u64), String>,
    #[serde(skip)]
    inbox_index: HashMap<String, RuntimeInboxIndex>,
}

impl RuntimeStateKernel {
    /// Rebuild transient secondary indexes after snapshot + WAL deserialization.
    pub fn rebuild_indexes(&mut self) {
        self.journal_commit_by_op.clear();
        for w in self.journal_commits.values() {
            if let Some(op_id) = &w.op_id {
                self.journal_commit_by_op.insert(
                    (
                        w.owner.clone(),
                        w.session_id.clone(),
                        op_id.clone(),
                        w.step,
                    ),
                    w.commit_id.clone(),
                );
            }
        }
        self.inbox_index.clear();
        let mut by_session: HashMap<String, Vec<(u64, u64, String)>> = HashMap::new();
        for (key, msg) in &self.inbox_messages {
            let sk = session_pair_key(&msg.owner, &msg.session_id);
            by_session
                .entry(sk)
                .or_default()
                .push((msg.ordinal, msg.receipt_seq, key.clone()));
        }
        for (sk, mut rows) in by_session {
            rows.sort_unstable_by_key(|(ord, _, _)| *ord);
            let max_seq = rows.iter().map(|(_, seq, _)| *seq).max().unwrap_or(0);
            let keys = rows.into_iter().map(|(_, _, key)| key).collect();
            self.inbox_index
                .insert(sk, RuntimeInboxIndex { max_seq, keys });
        }
    }

    pub fn check_live(
        &self,
        owner: &str,
        session_id: &str,
        allow_creating: bool,
    ) -> StoreResult<&SessionRuntimeRecord> {
        let Some(sess) = self.sessions.get(session_id) else {
            return Err(StoreError::NotFound(format!("session {session_id} not found")));
        };
        if sess.scope.owner != owner {
            return Err(StoreError::DeniedScope(format!(
                "owner mismatch on session {session_id}"
            )));
        }
        match sess.state {
            SessionStateKind::Ready => Ok(sess),
            SessionStateKind::Creating if allow_creating => Ok(sess),
            SessionStateKind::Creating => Err(StoreError::Pending(format!(
                "session {session_id} still creating"
            ))),
            SessionStateKind::Retiring | SessionStateKind::Retired => {
                Err(StoreError::SessionRetired("session retiring or retired".into()))
            }
        }
    }

    /// Apply one committed `RuntimeDelta` deterministically to in-memory state and indexes.
    pub fn apply(&mut self, delta: RuntimeDelta) {
        match delta {
            RuntimeDelta::SessionScopeUpserted { scope, state } => {
                self.sessions
                    .insert(scope.session_id.clone(), SessionRuntimeRecord { scope, state });
            }
            RuntimeDelta::PurgeSession { owner, sid } => {
                let key = session_pair_key(&owner, &sid);
                let prefix = format!("{key}\0");
                if let Some(sess) = self.sessions.get_mut(&sid)
                    && sess.scope.owner == owner
                {
                    sess.state = SessionStateKind::Retired;
                    sess.scope.project_id = None;
                }
                self.journal_heads.remove(&key);
                self.mutation_states.remove(&key);
                self.inbox_heads.remove(&key);
                self.inbox_index.remove(&key);
                self.journal_commit_by_op
                    .retain(|(o, s, _, _), _| !(o == &owner && s == &sid));
                macro_rules! unlink {
                    ($($name:ident),+) => {
                        $(self.$name.retain(|k, _| !k.starts_with(&prefix));)+
                    }
                }
                unlink!(
                    history_nodes,
                    redo_links,
                    journal_commits,
                    evidence,
                    mutation_barriers,
                    file_versions,
                    inbox_messages,
                    streams,
                    stream_events,
                    stream_origins,
                    display_blocks,
                    display_links
                );
            }
            RuntimeDelta::HistoryNode(n) => {
                let k = format!("{}\0{}\0{}", n.owner, n.session_id, n.node.to_hex());
                self.history_nodes.insert(k, n);
            }
            RuntimeDelta::RedoLink { key, prev } => {
                self.redo_links.insert(key, prev);
            }
            RuntimeDelta::JournalHead(h) => {
                self.journal_heads
                    .insert(session_pair_key(&h.owner, &h.session_id), h);
            }
            RuntimeDelta::JournalCommit(w) => {
                if let Some(op_id) = &w.op_id {
                    self.journal_commit_by_op.insert(
                        (
                            w.owner.clone(),
                            w.session_id.clone(),
                            op_id.clone(),
                            w.step,
                        ),
                        w.commit_id.clone(),
                    );
                }
                let k = format!("{}\0{}\0{}", w.owner, w.session_id, w.commit_id);
                self.journal_commits.insert(k, w);
            }
            RuntimeDelta::Evidence(e) => {
                let k = format!(
                    "{}\0{}\0{:?}\0{}\0{}",
                    e.owner, e.session_id, e.source_kind, e.source_id, e.slot
                );
                self.evidence.insert(k, e);
            }
            RuntimeDelta::MutationState(m) => {
                self.mutation_states
                    .insert(session_pair_key(&m.owner, &m.session_id), m);
            }
            RuntimeDelta::MutationBarrier(b) => {
                let k = format!("{}\0{}\0{:020}", b.owner, b.session_id, b.seq);
                self.mutation_barriers.insert(k, b);
            }
            RuntimeDelta::FileVersion(fv) => {
                let k = format!("{}\0{}\0{}", fv.owner, fv.session_id, fv.alias);
                self.file_versions.insert(k, fv);
            }
            RuntimeDelta::InboxHead(h) => {
                self.inbox_heads
                    .insert(session_pair_key(&h.owner, &h.session_id), h);
            }
            RuntimeDelta::InboxMessage(m) => {
                let sk = session_pair_key(&m.owner, &m.session_id);
                let mk = format!("{sk}\0{}", m.message_op);
                let is_new = !self.inbox_messages.contains_key(&mk);
                let receipt_seq = m.receipt_seq;
                let ordinal = m.ordinal;
                self.inbox_messages.insert(mk.clone(), m);
                if is_new {
                    let index = self.inbox_index.entry(sk).or_default();
                    index.max_seq = index.max_seq.max(receipt_seq);
                    if index
                        .keys
                        .last()
                        .is_some_and(|last| self.inbox_messages[last].ordinal > ordinal)
                    {
                        let pos = index.keys.partition_point(|existing| {
                            self.inbox_messages[existing].ordinal <= ordinal
                        });
                        index.keys.insert(pos, mk);
                    } else {
                        index.keys.push(mk);
                    }
                }
            }
            RuntimeDelta::StreamHead(h) => {
                self.streams.insert(stream_key_str(&h.key), h);
            }
            RuntimeDelta::StreamEvent {
                key,
                origin_key,
                event,
            } => {
                self.stream_origins.insert(origin_key, event.seq);
                self.stream_events.insert(key, event);
            }
            RuntimeDelta::DisplayBlock(b) => {
                let k = format!("{}\0{}\0{}", b.owner, b.session_id, b.block_id);
                self.display_blocks.insert(k, b);
            }
            RuntimeDelta::DisplayLink(l) => {
                let k = format!(
                    "{}\0{}\0{:?}\0{}",
                    l.owner, l.session_id, l.kind, l.link_key
                );
                if l.kind == DisplayLinkKind::SelectionIntent
                    && l.intent_bytes.is_none()
                    && l.target.is_none()
                {
                    self.display_links.remove(&k);
                } else {
                    self.display_links.insert(k, l);
                }
            }
        }
    }

    // ---- Session scope reads ----

    pub fn get_session_scope(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<(SessionScope, SessionStateKind)>> {
        let Some(sess) = self.sessions.get(session_id) else {
            return Ok(None);
        };
        if sess.scope.owner != owner.owner {
            return Ok(None);
        }
        Ok(Some((sess.scope.clone(), sess.state)))
    }

    pub fn list_session_descendants(
        &self,
        owner: &OwnerScope,
        root_session: &str,
    ) -> Vec<SessionScope> {
        let mut out: Vec<_> = self
            .sessions
            .values()
            .filter(|s| s.scope.owner == owner.owner && s.scope.root_session == root_session)
            .map(|s| s.scope.clone())
            .collect();
        out.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        out
    }

    // ---- Journal reads & two-phase prepares ----

    pub fn get_journal_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<JournalHeadEntry>> {
        Ok(self
            .journal_heads
            .get(&session_pair_key(&owner.owner, session_id))
            .cloned())
    }

    pub fn get_node(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        node: Digest32,
    ) -> StoreResult<Option<HistoryNodeEntry>> {
        Ok(self
            .history_nodes
            .get(&format!("{}\0{session_id}\0{}", owner.owner, node.to_hex()))
            .cloned())
    }

    pub fn get_commit_witness(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        commit_id: &str,
    ) -> StoreResult<Option<JournalCommitWitness>> {
        Ok(self
            .journal_commits
            .get(&format!("{}\0{session_id}\0{commit_id}", owner.owner))
            .cloned())
    }

    pub fn get_redo_stack(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        limit: usize,
    ) -> StoreResult<Vec<Digest32>> {
        let mut out = Vec::new();
        let mut cursor = self
            .journal_heads
            .get(&session_pair_key(&owner.owner, session_id))
            .and_then(|h| h.redo_top);
        while let Some(node) = cursor {
            if out.len() >= limit {
                break;
            }
            out.push(node);
            cursor = self
                .redo_links
                .get(&format!("{}\0{session_id}\0{}", owner.owner, node.to_hex()))
                .copied()
                .flatten();
        }
        Ok(out)
    }

    pub fn prepare_commit_history(
        &self,
        commit: HistoryCommit,
    ) -> StoreResult<PreparedCommit<(JournalHeadEntry, JournalCommitWitness)>> {
        commit.validate_input()?;
        self.check_live(&commit.owner, &commit.session_id, true)?;
        let hk = session_pair_key(&commit.owner, &commit.session_id);
        let wk = format!("{hk}\0{}", commit.commit_id);
        if let Some(existing) = self.journal_commits.get(&wk) {
            existing.verify_replay(&commit)?;
            let head = self
                .journal_heads
                .get(&hk)
                .cloned()
                .ok_or_else(|| StoreError::Corrupt("witness present without head".into()))?;
            return Ok(PreparedCommit::replayed((head, existing.clone())));
        }
        if let Some(op_id) = &commit.op_id {
            let op_step_key = (
                commit.owner.clone(),
                commit.session_id.clone(),
                op_id.clone(),
                commit.step,
            );
            if self.journal_commit_by_op.contains_key(&op_step_key) {
                return Err(StoreError::Conflict(
                    "op/step already committed under a different commit_id".into(),
                ));
            }
        }

        let prior_head = self.journal_heads.get(&hk);
        let before_rev = prior_head.map_or(0, |h| h.rev);
        let prior_selected = prior_head.and_then(|h| h.selected);
        if before_rev != commit.expected_rev || prior_selected != commit.expected_selected {
            return Err(StoreError::Conflict(format!(
                "head fence/ABA mismatch: expected rev {} / {:?}, actual rev {} / {:?}",
                commit.expected_rev, commit.expected_selected, before_rev, prior_selected
            )));
        }

        let mut row_writes = WriteCounts::zero();
        let mut content_ops = Vec::new();
        let mut deltas = Vec::new();
        let nk = format!("{hk}\0{}", commit.node.node.to_hex());
        if !self.history_nodes.contains_key(&nk) {
            if let Some(parent) = commit.node.parent_node {
                let pkey = format!("{hk}\0{}", parent.to_hex());
                if !self.history_nodes.contains_key(&pkey) {
                    return Err(StoreError::Conflict(
                        "parent history node missing in scope".into(),
                    ));
                }
            }
            if Digest32::of_bytes(&commit.payload_bytes) != commit.node.payload {
                return Err(StoreError::Corrupt(
                    "history node payload digest mismatch".into(),
                ));
            }
            let domain = ContentDomain::Session {
                owner: commit.owner.clone(),
                session_id: commit.session_id.clone(),
            };
            for segment in commit.segments {
                content_ops.push(ContentOp::Put {
                    domain: domain.clone(),
                    bytes: segment,
                });
            }
            content_ops.push(ContentOp::Put {
                domain,
                bytes: commit.payload_bytes,
            });
            deltas.push(RuntimeDelta::HistoryNode(commit.node.clone()));
            row_writes.rows_inserted += 1;
        }

        let cur_top = prior_head.and_then(|h| h.redo_top);
        let cur_depth = prior_head.map_or(0, |h| h.redo_depth);
        let (redo_top, redo_depth) = match commit.redo_update {
            RedoUpdate::Keep => (cur_top, cur_depth),
            RedoUpdate::Clear => (None, 0),
            RedoUpdate::Push(node) => {
                deltas.push(RuntimeDelta::RedoLink {
                    key: format!("{hk}\0{}", node.to_hex()),
                    prev: cur_top,
                });
                (Some(node), cur_depth + 1)
            }
            RedoUpdate::Pop => {
                if let Some(top) = cur_top {
                    let prev = self
                        .redo_links
                        .get(&format!("{hk}\0{}", top.to_hex()))
                        .copied()
                        .flatten();
                    (prev, cur_depth.saturating_sub(1))
                } else {
                    (None, 0)
                }
            }
        };

        let after_rev = before_rev + 1;
        let witness = JournalCommitWitness {
            owner: commit.owner.clone(),
            session_id: commit.session_id.clone(),
            commit_id: commit.commit_id.clone(),
            op_id: commit.op_id,
            step: commit.step,
            input_hash: commit.input_hash,
            before_rev,
            after_rev,
            prior: prior_selected,
            target: commit.node.node,
            action: commit.action,
            travel: commit.travel,
        };
        let next_head = JournalHeadEntry {
            owner: commit.owner,
            session_id: commit.session_id,
            rev: after_rev,
            selected: Some(commit.node.node),
            redo_top,
            redo_depth,
            witness: if witness.travel.is_some() {
                Some(commit.commit_id)
            } else {
                prior_head.and_then(|h| h.witness.clone())
            },
        };
        deltas.push(RuntimeDelta::JournalCommit(witness.clone()));
        deltas.push(RuntimeDelta::JournalHead(next_head.clone()));
        row_writes.rows_inserted += 1 + u64::from(prior_head.is_none());
        row_writes.rows_updated += u64::from(prior_head.is_some());
        Ok(PreparedCommit {
            value: (next_head, witness),
            replayed: false,
            row_writes,
            content_ops,
            deltas,
        })
    }

    pub fn prepare_put_evidence(
        &self,
        evidence: EvidenceSlotRef,
        bytes: &[u8],
    ) -> StoreResult<PreparedCommit<EvidenceSlotRef>> {
        self.check_live(&evidence.owner, &evidence.session_id, true)?;
        let key = format!(
            "{}\0{}\0{:?}\0{}\0{}",
            evidence.owner, evidence.session_id, evidence.source_kind, evidence.source_id, evidence.slot
        );
        let existing = self.evidence.get(&key).map(|e| (e.digest, e.length));
        if evidence.validate_put(bytes, existing)? {
            return Ok(PreparedCommit::replayed(evidence));
        }
        let domain = ContentDomain::Session {
            owner: evidence.owner.clone(),
            session_id: evidence.session_id.clone(),
        };
        Ok(PreparedCommit {
            value: evidence.clone(),
            replayed: false,
            row_writes: WriteCounts {
                rows_inserted: 1,
                ..WriteCounts::zero()
            },
            content_ops: vec![ContentOp::Put {
                domain,
                bytes: bytes.to_vec(),
            }],
            deltas: vec![RuntimeDelta::Evidence(evidence)],
        })
    }

    pub fn get_evidence(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        source_kind: EvidenceSourceKind,
        source_id: &str,
        slot: &str,
    ) -> StoreResult<Option<EvidenceSlotRef>> {
        let k = format!("{}\0{session_id}\0{source_kind:?}\0{source_id}\0{slot}", owner.owner);
        Ok(self.evidence.get(&k).cloned())
    }

    pub fn get_latest_travel_intent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<TravelIntent>> {
        let prefix = format!("{}\0{session_id}\0", owner.owner);
        let latest = self
            .journal_commits
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(_, w)| w.travel.is_some())
            .max_by_key(|(_, w)| w.after_rev)
            .and_then(|(_, w)| w.travel.clone());
        Ok(latest)
    }

    pub fn read_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        include_versions: bool,
    ) -> StoreResult<Option<RecoveryRead>> {
        let sk = session_pair_key(&owner.owner, session_id);
        let Some(state) = self.mutation_states.get(&sk).cloned() else {
            return Ok(None);
        };
        let prefix = format!("{sk}\0");
        let mut data = RecoveryRead {
            state,
            barriers: Vec::new(),
            versions: Vec::new(),
        };
        if include_versions {
            for (_, row) in self
                .file_versions
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                data.versions.push((row.alias.clone(), row.entry));
            }
        } else {
            for (_, row) in self
                .mutation_barriers
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                data.barriers.push((row.seq, row.barrier.clone()));
            }
        }
        Ok(Some(data))
    }

    pub fn prepare_write_recovery(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        update: RecoveryWrite,
    ) -> StoreResult<PreparedCommit<()>> {
        self.check_live(&owner.owner, session_id, true)?;
        let domain = ContentDomain::Session {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
        };
        let sk = session_pair_key(&owner.owner, session_id);
        let prior = self.mutation_states.get(&sk).cloned();
        let (delta, mut bodies) = prepare_recovery_write(
            &owner.owner,
            session_id,
            prior,
            update,
            Digest32::of_bytes(&[]),
        )?;
        if delta.state.rev == 0 && delta.state.version_rev == 1 {
            bodies.push(Vec::new());
        }
        let content_ops = bodies
            .into_iter()
            .map(|bytes| ContentOp::Put {
                domain: domain.clone(),
                bytes,
            })
            .collect();
        let mut deltas = Vec::with_capacity(1 + delta.versions.len() + delta.barriers.len());
        deltas.push(RuntimeDelta::MutationState(delta.state));
        deltas.extend(delta.versions.into_iter().map(RuntimeDelta::FileVersion));
        deltas.extend(delta.barriers.into_iter().map(RuntimeDelta::MutationBarrier));
        Ok(PreparedCommit {
            value: (),
            replayed: false,
            row_writes: WriteCounts {
                rows_updated: 1,
                rows_inserted: deltas.len().saturating_sub(1) as u64,
                ..WriteCounts::zero()
            },
            content_ops,
            deltas,
        })
    }

    // ---- Inbox reads & two-phase prepares ----

    pub fn prepare_init_agent(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: String,
    ) -> StoreResult<PreparedCommit<InboxHeadEntry>> {
        self.check_live(&owner.owner, session_id, true)?;
        let hk = session_pair_key(&owner.owner, session_id);
        if let Some(existing) = self.inbox_heads.get(&hk) {
            if existing.agent != agent {
                return Err(StoreError::Conflict("inbox bound to different agent".into()));
            }
            return Ok(PreparedCommit::replayed(existing.clone()));
        }
        let head = InboxHeadEntry {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
            agent,
            rev: 0,
            next_ordinal: 1,
        };
        Ok(PreparedCommit {
            value: head.clone(),
            replayed: false,
            row_writes: WriteCounts {
                rows_inserted: 1,
                ..WriteCounts::zero()
            },
            content_ops: Vec::new(),
            deltas: vec![RuntimeDelta::InboxHead(head)],
        })
    }

    pub fn get_inbox_head(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Option<InboxHeadEntry>> {
        Ok(self
            .inbox_heads
            .get(&session_pair_key(&owner.owner, session_id))
            .cloned())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_admit_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        message_op: String,
        input_hash: Digest32,
        carrier_bytes: &[u8],
        dialogue_bytes: Option<Vec<u8>>,
    ) -> StoreResult<PreparedCommit<(InboxHeadEntry, InboxMessageEntry)>> {
        validate_id("message_op", &message_op)?;
        self.check_live(&owner.owner, session_id, true)?;
        let hk = session_pair_key(&owner.owner, session_id);
        let mk = format!("{hk}\0{message_op}");
        if let Some(existing) = self.inbox_messages.get(&mk) {
            if existing.input_hash != input_hash || existing.agent != agent {
                return Err(StoreError::Conflict(
                    "message_op already bound to different input or agent".into(),
                ));
            }
            let head = self
                .inbox_heads
                .get(&hk)
                .cloned()
                .ok_or_else(|| StoreError::Corrupt("missing inbox head".into()))?;
            return Ok(PreparedCommit::replayed((head, existing.clone())));
        }
        let mut head = self
            .inbox_heads
            .get(&hk)
            .cloned()
            .ok_or_else(|| StoreError::NotFound("inbox head not initialized".into()))?;
        if head.agent != agent {
            return Err(StoreError::Conflict("inbox agent mismatch".into()));
        }
        let carrier = Digest32::of_bytes(carrier_bytes);
        let domain = ContentDomain::Session {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
        };
        let ordinal = head.next_ordinal;
        head.next_ordinal += 1;
        head.rev += 1;
        let receipt_seq = self
            .inbox_index
            .get(&hk)
            .map_or(0, |index| index.max_seq)
            .checked_add(1)
            .ok_or_else(|| StoreError::Conflict("inbox receipt_seq overflow".into()))?;
        let msg = InboxMessageEntry {
            owner: owner.owner.clone(),
            session_id: session_id.to_owned(),
            agent: agent.to_owned(),
            message_op,
            ordinal,
            receipt_seq,
            input_hash,
            status: InboxStatus::Queued,
            carrier: Some(carrier),
            dialogue_bytes,
        };
        Ok(PreparedCommit {
            value: (head.clone(), msg.clone()),
            replayed: false,
            row_writes: WriteCounts {
                rows_inserted: 1,
                rows_updated: 1,
                ..WriteCounts::zero()
            },
            content_ops: vec![ContentOp::Put {
                domain,
                bytes: carrier_bytes.to_vec(),
            }],
            deltas: vec![
                RuntimeDelta::InboxHead(head),
                RuntimeDelta::InboxMessage(msg),
            ],
        })
    }

    pub fn prepare_consume_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
        expected_rev: u64,
    ) -> StoreResult<PreparedCommit<(InboxHeadEntry, InboxMessageEntry)>> {
        self.check_live(&owner.owner, session_id, true)?;
        let hk = session_pair_key(&owner.owner, session_id);
        let mk = format!("{hk}\0{message_op}");
        let mut msg = self
            .inbox_messages
            .get(&mk)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(format!("message {message_op} not found")))?;
        let mut head = self
            .inbox_heads
            .get(&hk)
            .cloned()
            .ok_or_else(|| StoreError::Corrupt("missing inbox head".into()))?;
        if msg.status == InboxStatus::Consumed {
            return Ok(PreparedCommit::replayed((head, msg)));
        }
        if head.rev != expected_rev {
            return Err(StoreError::Conflict(format!(
                "stale inbox rev: expected {expected_rev}, actual {}",
                head.rev
            )));
        }
        msg.status = InboxStatus::Consumed;
        msg.carrier = None;
        head.rev += 1;
        Ok(PreparedCommit {
            value: (head.clone(), msg.clone()),
            replayed: false,
            row_writes: WriteCounts {
                rows_updated: 2,
                ..WriteCounts::zero()
            },
            content_ops: Vec::new(),
            deltas: vec![
                RuntimeDelta::InboxHead(head),
                RuntimeDelta::InboxMessage(msg),
            ],
        })
    }

    pub fn get_inbox_message(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        message_op: &str,
    ) -> StoreResult<Option<InboxMessageEntry>> {
        Ok(self
            .inbox_messages
            .get(&format!("{}\0{session_id}\0{message_op}", owner.owner))
            .cloned())
    }

    pub fn list_queued(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<InboxMessageEntry>> {
        let hk = session_pair_key(&owner.owner, session_id);
        let Some(index) = self.inbox_index.get(&hk) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for key in &index.keys {
            if let Some(msg) = self.inbox_messages.get(key)
                && msg.status == InboxStatus::Queued
            {
                out.push(msg.clone());
            }
        }
        Ok(out)
    }

    pub fn list_inbox_messages(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        agent: &str,
        limit: Option<usize>,
    ) -> StoreResult<Vec<InboxMessageEntry>> {
        let hk = session_pair_key(&owner.owner, session_id);
        let Some(index) = self.inbox_index.get(&hk) else {
            return Ok(Vec::new());
        };
        if self
            .inbox_heads
            .get(&hk)
            .is_some_and(|head| head.agent != agent)
        {
            return Ok(Vec::new());
        }
        index
            .keys
            .iter()
            .take(limit.unwrap_or(usize::MAX))
            .map(|key| {
                let row = self
                    .inbox_messages
                    .get(key)
                    .ok_or_else(|| StoreError::Corrupt("missing indexed inbox message".into()))?;
                if row.owner != owner.owner || row.session_id != session_id || row.agent != agent {
                    return Err(StoreError::Corrupt("indexed inbox scope mismatch".into()));
                }
                Ok(row.clone())
            })
            .collect()
    }

    pub fn prepare_apply_inbox_batch(
        &self,
        batch: InboxBatchCommit,
    ) -> StoreResult<PreparedCommit<()>> {
        let next_db_ordinal = batch
            .next_ordinal
            .checked_add(1)
            .ok_or_else(|| StoreError::InvalidInput("inbox next_ordinal overflow".into()))?;
        let mut seen_ops = HashSet::with_capacity(batch.rows.len());
        let mut seen_ords = HashSet::with_capacity(batch.rows.len());
        for row in &batch.rows {
            validate_id("message_op", &row.message_op)?;
            if row.ordinal == 0
                || row.ordinal > batch.next_ordinal
                || !seen_ops.insert(row.message_op.as_str())
                || !seen_ords.insert(row.ordinal)
            {
                return Err(StoreError::InvalidInput("invalid inbox batch receipt".into()));
            }
        }
        self.check_live(&batch.owner.owner, &batch.session_id, true)?;
        let hk = session_pair_key(&batch.owner.owner, &batch.session_id);
        let head = self.inbox_heads.get(&hk).cloned();
        if let Some(ref h) = head
            && h.agent != batch.agent
        {
            return Err(StoreError::DeniedScope("inbox agent mismatch".into()));
        }
        let prior_rev = head.as_ref().map_or(0, |h| h.rev);
        let prior_high_water = head
            .as_ref()
            .map_or(0, |h| h.next_ordinal.saturating_sub(1));
        let prefix = format!("{hk}\0");
        let db_count = self.inbox_index.get(&hk).map_or(0, |index| index.keys.len());
        let is_idempotent_retry = match batch.expected_rev {
            Some(exp) => {
                if exp != prior_rev {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                let expected_next = prior_rev
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Conflict("inbox revision overflow".into()))?;
                if batch.next_rev != expected_next {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                false
            }
            None if batch.next_rev == prior_rev => {
                if batch.next_ordinal != prior_high_water {
                    return Err(StoreError::Conflict("stale inbox ordinal".into()));
                }
                true
            }
            None => {
                let expected_next = prior_rev
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Conflict("inbox revision overflow".into()))?;
                if batch.next_rev != expected_next {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                false
            }
        };
        if batch.next_ordinal < prior_high_water {
            return Err(StoreError::Conflict(
                "communication ordinal cannot regress".into(),
            ));
        }
        let mut matched_existing = 0usize;
        let mut to_insert = Vec::new();
        let mut to_consume = Vec::new();
        for row in &batch.rows {
            let mk = format!("{prefix}{}", row.message_op);
            if let Some(prev) = self.inbox_messages.get(&mk) {
                matched_existing += 1;
                if prev.agent != batch.agent
                    || prev.ordinal != row.ordinal
                    || prev.input_hash != row.input_hash
                    || prev.dialogue_bytes != row.dialogue_bytes
                {
                    return Err(StoreError::Conflict(
                        "communication receipt cannot be replaced".into(),
                    ));
                }
                if prev.status == InboxStatus::Consumed && row.status == InboxStatus::Queued {
                    return Err(StoreError::Conflict(
                        "stale inbox cannot revert consumed message".into(),
                    ));
                }
                if prev.status == InboxStatus::Queued && row.status == InboxStatus::Consumed {
                    if is_idempotent_retry {
                        return Err(StoreError::Conflict("stale inbox rev".into()));
                    }
                    to_consume.push(prev.clone());
                }
            } else {
                if is_idempotent_retry {
                    return Err(StoreError::Conflict("stale inbox rev".into()));
                }
                if !batch.complete && row.status == InboxStatus::Consumed {
                    return Err(StoreError::Conflict(
                        "cannot consume missing communication receipt".into(),
                    ));
                }
                if row.ordinal <= prior_high_water {
                    return Err(StoreError::Conflict(
                        "new communication receipt must advance the arrival ordinal".into(),
                    ));
                }
                if row.status == InboxStatus::Queued && row.carrier_bytes.is_none() {
                    return Err(StoreError::InvalidInput(
                        "queued inbox message requires carrier payload".into(),
                    ));
                }
                to_insert.push(row);
            }
        }
        if batch.complete && matched_existing != db_count {
            return Err(StoreError::Conflict(
                "communication receipt cannot be forgotten".into(),
            ));
        }
        if !is_idempotent_retry && to_insert.is_empty() && batch.next_ordinal > prior_high_water {
            return Err(StoreError::Conflict(
                "communication ordinal cannot advance without a new receipt".into(),
            ));
        }
        let has_change =
            !to_insert.is_empty() || !to_consume.is_empty() || (head.is_none() && batch.complete);
        if is_idempotent_retry || !has_change {
            return Ok(PreparedCommit::replayed(()));
        }

        let domain = ContentDomain::Session {
            owner: batch.owner.owner.clone(),
            session_id: batch.session_id.clone(),
        };
        let mut content_ops = Vec::new();
        let mut deltas = Vec::with_capacity(1 + to_insert.len() + to_consume.len());
        deltas.push(RuntimeDelta::InboxHead(InboxHeadEntry {
            owner: batch.owner.owner.clone(),
            session_id: batch.session_id.clone(),
            agent: batch.agent.clone(),
            rev: batch.next_rev,
            next_ordinal: next_db_ordinal,
        }));
        let mut row_writes = WriteCounts {
            rows_inserted: u64::from(head.is_none()),
            rows_updated: u64::from(head.is_some()) + to_consume.len() as u64,
            ..WriteCounts::zero()
        };
        for mut prev in to_consume {
            prev.status = InboxStatus::Consumed;
            prev.carrier = None;
            deltas.push(RuntimeDelta::InboxMessage(prev));
        }
        let mut next_receipt_seq = if to_insert.is_empty() {
            0
        } else {
            to_insert.sort_by_key(|r| r.ordinal);
            self.inbox_index.get(&hk).map_or(0, |index| index.max_seq)
        };
        for row in to_insert {
            next_receipt_seq = next_receipt_seq
                .checked_add(1)
                .ok_or_else(|| StoreError::Conflict("inbox receipt_seq overflow".into()))?;
            let carrier = match (&row.status, row.carrier_bytes.as_deref()) {
                (InboxStatus::Queued, Some(bytes)) => {
                    content_ops.push(ContentOp::Put {
                        domain: domain.clone(),
                        bytes: bytes.to_vec(),
                    });
                    Some(Digest32::of_bytes(bytes))
                }
                _ => None,
            };
            deltas.push(RuntimeDelta::InboxMessage(InboxMessageEntry {
                owner: batch.owner.owner.clone(),
                session_id: batch.session_id.clone(),
                agent: batch.agent.clone(),
                message_op: row.message_op.clone(),
                ordinal: row.ordinal,
                receipt_seq: next_receipt_seq,
                input_hash: row.input_hash,
                status: row.status,
                carrier,
                dialogue_bytes: row.dialogue_bytes.clone(),
            }));
            row_writes.rows_inserted += 1;
        }
        Ok(PreparedCommit {
            value: (),
            replayed: false,
            row_writes,
            content_ops,
            deltas,
        })
    }

    // ---- Stream / Display / Usage reads & two-phase prepares ----

    #[allow(clippy::too_many_arguments)]
    pub fn prepare_append_event(
        &self,
        key: StreamKey,
        expected_seq: u64,
        origin: String,
        input_hash: Digest32,
        body_bytes: &[u8],
        extra_blobs: Vec<Vec<u8>>,
        event_kind: String,
        prev_hash: Option<Digest32>,
        record_hash: Option<Digest32>,
        attempt: Option<String>,
        occurred_ms: u64,
        metrics_bytes: Option<Vec<u8>>,
        display_blocks: Vec<DisplayBlockEntry>,
        display_links: Vec<DisplayLinkEntry>,
        checkpoint_bytes: Option<Vec<u8>>,
    ) -> StoreResult<PreparedCommit<(StreamHeadEntry, StreamEventEntry)>> {
        key.validate()?;
        validate_id("origin", &origin)?;
        self.check_live(&key.owner, &key.session_id, true)?;
        key.validate_display(attempt.as_deref(), &display_blocks, &display_links)?;
        let sk = stream_key_str(&key);
        let origin_key = format!("{sk}\0{origin}");
        if let Some(&existing_seq) = self.stream_origins.get(&origin_key) {
            let ek = format!("{sk}\0{existing_seq:020}");
            let existing = self
                .stream_events
                .get(&ek)
                .cloned()
                .ok_or_else(|| StoreError::Corrupt("origin references missing event".into()))?;
            if existing.input_hash != input_hash || existing.event_kind != event_kind {
                return Err(StoreError::Conflict(
                    "stream origin already bound to different input/event_kind".into(),
                ));
            }
            let head = self
                .streams
                .get(&sk)
                .cloned()
                .ok_or_else(|| StoreError::Corrupt("event present without stream head".into()))?;
            return Ok(PreparedCommit::replayed((head, existing)));
        }
        let prior_head = self.streams.get(&sk);
        let cur_seq = prior_head.map_or(0, |h| h.seq);
        if cur_seq != expected_seq {
            return Err(StoreError::Conflict(format!(
                "stale stream seq: expected {expected_seq}, actual {cur_seq}"
            )));
        }
        let domain = ContentDomain::Session {
            owner: key.owner.clone(),
            session_id: key.session_id.clone(),
        };
        let mut content_ops = Vec::with_capacity(extra_blobs.len() + 2);
        for blob in extra_blobs {
            content_ops.push(ContentOp::Put {
                domain: domain.clone(),
                bytes: blob,
            });
        }
        let body = Digest32::of_bytes(body_bytes);
        content_ops.push(ContentOp::Put {
            domain: domain.clone(),
            bytes: body_bytes.to_vec(),
        });
        let checkpoint = match checkpoint_bytes {
            Some(bytes) => {
                let dig = Digest32::of_bytes(&bytes);
                content_ops.push(ContentOp::Put { domain, bytes });
                Some(dig)
            }
            None => prior_head.and_then(|h| h.checkpoint),
        };
        let next_seq = cur_seq + 1;
        let event = StreamEventEntry {
            key: key.clone(),
            seq: next_seq,
            origin,
            input_hash,
            body,
            event_kind,
            prev_hash,
            record_hash,
            epoch: None,
            turn_no: None,
            round_no: None,
            call_id: None,
            request_hash: None,
            attempt,
            occurred_ms,
            metrics_bytes,
        };
        let next_head = StreamHeadEntry {
            key: key.clone(),
            seq: next_seq,
            chain: record_hash.or_else(|| prior_head.and_then(|h| h.chain)),
            checkpoint_seq: if checkpoint.is_some() && key.kind == StreamKind::Display {
                Some(next_seq)
            } else {
                prior_head.and_then(|h| h.checkpoint_seq)
            },
            checkpoint,
            dashboard_through: prior_head.and_then(|h| h.dashboard_through),
        };
        let mut row_writes = WriteCounts {
            rows_inserted: 1 + u64::from(prior_head.is_none()),
            rows_updated: u64::from(prior_head.is_some()),
            ..WriteCounts::zero()
        };
        let mut deltas = vec![
            RuntimeDelta::StreamHead(next_head.clone()),
            RuntimeDelta::StreamEvent {
                key: format!("{sk}\0{next_seq:020}"),
                origin_key,
                event: event.clone(),
            },
        ];
        if key.kind == StreamKind::Display {
            for block in display_blocks {
                let bkey = format!("{}\0{}\0{}", key.owner, key.session_id, block.block_id);
                if self.display_blocks.contains_key(&bkey) {
                    row_writes.rows_updated += 1;
                } else {
                    row_writes.rows_inserted += 1;
                }
                deltas.push(RuntimeDelta::DisplayBlock(block));
            }
            for link in display_links {
                let lkey = format!(
                    "{}\0{}\0{:?}\0{}",
                    key.owner, key.session_id, link.kind, link.link_key
                );
                if link.kind == DisplayLinkKind::SelectionIntent
                    && link.intent_bytes.is_none()
                    && link.target.is_none()
                {
                    if self.display_links.contains_key(&lkey) {
                        row_writes.rows_deleted += 1;
                    }
                    deltas.push(RuntimeDelta::DisplayLink(link));
                    continue;
                }
                if self.display_links.contains_key(&lkey) {
                    row_writes.rows_updated += 1;
                } else {
                    row_writes.rows_inserted += 1;
                }
                deltas.push(RuntimeDelta::DisplayLink(link));
            }
        }
        Ok(PreparedCommit {
            value: (next_head, event),
            replayed: false,
            row_writes,
            content_ops,
            deltas,
        })
    }

    pub fn prepare_usage_checkpoint(
        &self,
        key: &StreamKey,
        expected_checkpoint_seq: u64,
        new_checkpoint_seq: u64,
        summary_bytes: &[u8],
    ) -> StoreResult<PreparedCommit<StreamHeadEntry>> {
        key.validate()?;
        if key.kind != StreamKind::Usage {
            return Err(StoreError::InvalidInput(
                "usage checkpoint applies only to usage streams".into(),
            ));
        }
        self.check_live(&key.owner, &key.session_id, true)?;
        let sk = stream_key_str(key);
        let mut head = self
            .streams
            .get(&sk)
            .cloned()
            .ok_or_else(|| StoreError::NotFound("usage stream not found".into()))?;
        if let Some(replay) = head.check_usage_checkpoint(
            expected_checkpoint_seq,
            new_checkpoint_seq,
            summary_bytes,
        )? {
            return Ok(PreparedCommit::replayed(replay.value));
        }
        let domain = ContentDomain::Session {
            owner: key.owner.clone(),
            session_id: key.session_id.clone(),
        };
        head.checkpoint_seq = Some(new_checkpoint_seq);
        head.checkpoint = Some(Digest32::of_bytes(summary_bytes));
        Ok(PreparedCommit {
            value: head.clone(),
            replayed: false,
            row_writes: WriteCounts {
                rows_updated: 1,
                ..WriteCounts::zero()
            },
            content_ops: vec![ContentOp::Put {
                domain,
                bytes: summary_bytes.to_vec(),
            }],
            deltas: vec![RuntimeDelta::StreamHead(head)],
        })
    }

    pub fn get_stream_head(&self, key: &StreamKey) -> StoreResult<Option<StreamHeadEntry>> {
        key.validate()?;
        Ok(self.streams.get(&stream_key_str(key)).cloned())
    }

    pub fn read_events(
        &self,
        key: &StreamKey,
        after_seq: u64,
        limit: usize,
    ) -> StoreResult<Vec<StreamEventEntry>> {
        key.validate()?;
        let sk = stream_key_str(key);
        let prefix = format!("{sk}\0");
        let start = format!("{prefix}{:020}", after_seq.saturating_add(1));
        Ok(self
            .stream_events
            .range(start..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .take(limit)
            .map(|(_, e)| e.clone())
            .collect())
    }

    pub fn read_display_block(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        block_id: &str,
    ) -> StoreResult<Option<DisplayBlockEntry>> {
        Ok(self
            .display_blocks
            .get(&format!("{}\0{session_id}\0{block_id}", owner.owner))
            .cloned())
    }

    pub fn read_display_link(
        &self,
        owner: &OwnerScope,
        session_id: &str,
        kind: DisplayLinkKind,
        link_key: &str,
    ) -> StoreResult<Option<DisplayLinkEntry>> {
        Ok(self
            .display_links
            .get(&format!("{}\0{session_id}\0{kind:?}\0{link_key}", owner.owner))
            .cloned())
    }

    pub fn list_display_blocks(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayBlockEntry>> {
        let prefix = format!("{}\0{session_id}\0", owner.owner);
        Ok(self
            .display_blocks
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect())
    }

    pub fn list_display_links(
        &self,
        owner: &OwnerScope,
        session_id: &str,
    ) -> StoreResult<Vec<DisplayLinkEntry>> {
        let prefix = format!("{}\0{session_id}\0", owner.owner);
        Ok(self
            .display_links
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect())
    }
}
