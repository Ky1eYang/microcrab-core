//! Pure two-phase Sans-I/O runtime state kernel shared by `Memory` and `File` backends.
//!
//! Commit protocol (strict 5-step ordering):
//! 1. `prepare_*(&self, ...)` validates scope, fences, revisions, and idempotency
//!    against immutable state without mutating memory.
//! 2. Emits `PreparedCommit { value, replayed, row_writes, content_ops, deltas }`.
//! 3. Caller executes `content_ops` and persists `deltas` (e.g. WAL under `needs_recovery`).
//! 4. Caller confirms durable commit succeeded (clearing `needs_recovery`).
//! 5. Caller publishes memory state via `apply(&mut self, delta)` for each delta.

mod inbox;
mod journal;
mod stream;

use super::types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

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

fn session_pair_key(owner: &str, sid: &str) -> String {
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
                    (w.owner.clone(), w.session_id.clone(), op_id.clone(), w.step),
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
            return Err(StoreError::NotFound(format!(
                "session {session_id} not found"
            )));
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
            SessionStateKind::Retiring | SessionStateKind::Retired => Err(
                StoreError::SessionRetired("session retiring or retired".into()),
            ),
        }
    }

    /// Apply one committed `RuntimeDelta` deterministically to in-memory state and indexes.
    pub fn apply(&mut self, delta: RuntimeDelta) {
        match delta {
            RuntimeDelta::SessionScopeUpserted { scope, state } => {
                self.sessions.insert(
                    scope.session_id.clone(),
                    SessionRuntimeRecord { scope, state },
                );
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
                        (w.owner.clone(), w.session_id.clone(), op_id.clone(), w.step),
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
}
