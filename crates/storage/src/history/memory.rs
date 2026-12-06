//! In-process content-addressed backend; serialized operations never suspend.
use super::{
    CreatorEnvelope, History, HistoryNode, JournalCursor, RestorePoint, RestoreTarget, Travel,
    TravelCommit, canonical_bytes, valid_hash,
};
use microcrab_session::Error;
use microcrab_session::runtime::journal::{
    AgentMutationRecord, EvidenceRef, MAX_EVIDENCE_BLOB_BYTES, MutationLedger, valid_sha256,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Mutex,
};

#[derive(Default)]
pub struct MemoryJournal {
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    head: Option<JournalCursor>,
    records: HashMap<String, HistoryNode>,
    mutations_by_node: HashMap<String, Vec<AgentMutationRecord>>,
    redo: Vec<String>,
    last_travel: Option<TravelCommit>,
    inbox: Option<super::communication::StoredInbox>,
    file_versions: Option<super::file_versions::FileVersions>,
    mutation_ledger: Option<MutationLedger>,
    evidence: HashMap<String, Vec<u8>>,
    reserved_evidence: u64,
}
impl MemoryJournal {
    pub(super) fn last_travel(&self) -> Result<Option<TravelCommit>, Error> {
        Ok(self
            .state
            .lock()
            .map_err(|_| conflict())?
            .last_travel
            .clone())
    }

    pub(super) fn commit_travel(&self, witness: TravelCommit) -> Result<JournalCursor, Error> {
        witness.validate(&witness.target.session_id)?;
        self.state.lock().map_err(|_| conflict())?.move_head(
            witness.expected.clone(),
            witness.target.clone(),
            witness.travel.clone(),
            Some(witness),
        )
    }

    pub(super) fn navigation_target(
        &self,
        expected: JournalCursor,
        via: Travel,
    ) -> Result<Option<String>, Error> {
        let state = self.state.lock().map_err(|_| conflict())?;
        state.check(&Some(expected.clone()))?;
        let node = |id: &str| {
            let node = state
                .records
                .get(id)
                .ok_or_else(|| Error::protocol("checkpoint navigation node is missing"))?;
            if node.checkpoint.session_id != expected.session_id {
                return Err(conflict());
            }
            Ok((node.parent.clone(), node.checkpoint.navigation_boundary))
        };
        if via == Travel::Undo {
            return super::undo_boundary(&expected.checkpoint_id, node);
        }
        let Some(id) = state.redo.last().cloned() else {
            return Ok(None);
        };
        node(&id)?;
        Ok(Some(id))
    }

    pub(super) async fn file_versions(
        &self,
    ) -> Result<Option<super::file_versions::FileVersions>, Error> {
        Ok(self
            .state
            .lock()
            .map_err(|_| conflict())?
            .file_versions
            .clone())
    }
    pub(super) async fn store_file_versions(
        &self,
        session: &str,
        next: super::file_versions::FileVersions,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| conflict())?;
        if next.check_successor(session, state.file_versions.as_ref())? {
            state.file_versions = Some(next);
        }
        Ok(())
    }
    pub(super) async fn read_inbox(
        &self,
    ) -> Result<Option<super::communication::StoredInbox>, Error> {
        Ok(self.state.lock().map_err(|_| conflict())?.inbox.clone())
    }
    pub(super) async fn store_inbox(
        &self,
        inbox: super::communication::StoredInbox,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| conflict())?;
        if inbox.check_next(state.inbox.as_ref())? {
            state.inbox = Some(inbox);
        }
        Ok(())
    }
    pub(super) async fn commit_with_mutations(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<JournalCursor, Error> {
        checkpoint.validate()?;
        for mutation in &mutations {
            mutation.validate()?;
        }
        let mut state = self.state.lock().map_err(|_| conflict())?;
        state.check(&expected)?;
        if let Some(head) = &expected {
            if head.session_id != checkpoint.session_id {
                return Err(conflict());
            }
            if mutations.is_empty()
                && canonical_bytes(&state.point(&head.checkpoint_id)?.checkpoint)?
                    == canonical_bytes(&checkpoint)?
            {
                return Ok(head.clone());
            }
        }
        let node = HistoryNode::new(expected.map(|head| head.checkpoint_id), checkpoint);
        let id = node.id()?;
        let cursor = node.cursor(id.clone());
        state.records.insert(id.clone(), node);
        if !mutations.is_empty() {
            state.mutations_by_node.insert(id, mutations);
        }
        state.redo.clear();
        state.head = Some(cursor.clone());
        Ok(cursor)
    }
    pub(super) async fn mutation_ledger(&self) -> Result<Option<MutationLedger>, Error> {
        Ok(self
            .state
            .lock()
            .map_err(|_| conflict())?
            .mutation_ledger
            .clone())
    }
    pub(super) async fn store_mutation_ledger(
        &self,
        session: &str,
        next: MutationLedger,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| conflict())?;
        if next.check_successor(session, state.mutation_ledger.as_ref())? {
            state.mutation_ledger = Some(next);
        }
        Ok(())
    }
    pub(super) async fn reserve_evidence(&self, bytes: u64) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| conflict())?;
        let used: u64 = state.evidence.values().map(|v| v.len() as u64).sum();
        let _ = used
            .saturating_add(state.reserved_evidence)
            .checked_add(bytes)
            .ok_or_else(|| Error::Limit("mutation evidence quota exceeded".into()))?;
        state.reserved_evidence = state.reserved_evidence.saturating_add(bytes);
        Ok(())
    }
    pub(super) async fn put_evidence(&self, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        if data.len() > MAX_EVIDENCE_BLOB_BYTES {
            return Err(Error::Limit("mutation evidence blob exceeds byte limit".into()));
        }
        let digest = format!("{:x}", Sha256::digest(&data));
        let length = data.len() as u64;
        let mut state = self.state.lock().map_err(|_| conflict())?;
        if let Some(existing) = state.evidence.get(&digest) {
            if existing != &data {
                return Err(Error::protocol("immutable mutation evidence collision"));
            }
            return Ok(EvidenceRef { sha256: digest, length });
        }
        state.evidence.insert(digest.clone(), data);
        state.reserved_evidence = state.reserved_evidence.saturating_sub(length);
        Ok(EvidenceRef { sha256: digest, length })
    }
    pub(super) async fn get_evidence(&self, sha256: &str) -> Result<Vec<u8>, Error> {
        valid_hash(sha256)?;
        let state = self.state.lock().map_err(|_| conflict())?;
        let bytes = state
            .evidence
            .get(sha256)
            .cloned()
            .ok_or_else(|| Error::config("mutation evidence blob not found"))?;
        if format!("{:x}", Sha256::digest(&bytes)) != sha256 {
            return Err(Error::protocol("mutation evidence sha256 mismatch"));
        }
        Ok(bytes)
    }
    pub(super) async fn verify_evidence(&self, refs: &[EvidenceRef]) -> Result<(), Error> {
        let state = self.state.lock().map_err(|_| conflict())?;
        for reference in refs {
            reference.validate()?;
            let bytes = state
                .evidence
                .get(&reference.sha256)
                .ok_or_else(|| Error::config("mutation evidence blob missing"))?;
            if bytes.len() as u64 != reference.length
                || format!("{:x}", Sha256::digest(bytes)) != reference.sha256
            {
                return Err(Error::protocol("mutation evidence verification mismatch"));
            }
        }
        Ok(())
    }
    pub(super) async fn collect_mutations(
        &self,
        descendant_id: &str,
        ancestor_id: &str,
        session: &str,
        barriers: &BTreeSet<String>,
    ) -> Result<(Vec<AgentMutationRecord>, bool), Error> {
        valid_hash(descendant_id)?;
        valid_hash(ancestor_id)?;
        if descendant_id == ancestor_id {
            return Ok((Vec::new(), false));
        }
        let state = self.state.lock().map_err(|_| conflict())?;
        let mut chunks = Vec::new();
        let mut crosses_barrier = false;
        let mut current = descendant_id.to_owned();
        let mut seen = std::collections::HashSet::from([current.clone()]);
        for _ in 0..4096 {
            if barriers.contains(&current) {
                crosses_barrier = true;
            }
            let node = state.records.get(&current).ok_or_else(missing)?;
            if node.checkpoint.session_id != session {
                return Err(conflict());
            }
            if let Some(mutations) = state.mutations_by_node.get(&current) {
                for mutation in mutations {
                    mutation.validate()?;
                }
                chunks.push(mutations.clone());
            }
            let Some(parent) = node.parent.as_ref() else {
                return Err(Error::config(
                    "history mutation target is not an ancestor of the selected head",
                ));
            };
            if parent == ancestor_id {
                let mut ordered = Vec::new();
                for chunk in chunks.into_iter().rev() {
                    ordered.extend(chunk);
                }
                return Ok((ordered, crosses_barrier));
            }
            if !seen.insert(parent.clone()) || !valid_sha256(parent) {
                return Err(Error::protocol("journal mutation collection contains a cycle"));
            }
            current = parent.clone();
        }
        Err(Error::Limit(
            "journal mutation collection node budget exceeded".into(),
        ))
    }
    pub(super) async fn crosses_barrier(
        &self,
        descendant_id: &str,
        ancestor_id: &str,
        session: &str,
        barriers: &BTreeSet<String>,
    ) -> Result<bool, Error> {
        if barriers.is_empty() || descendant_id == ancestor_id {
            return Ok(false);
        }
        valid_hash(descendant_id)?;
        valid_hash(ancestor_id)?;
        let state = self.state.lock().map_err(|_| conflict())?;
        let mut current = descendant_id.to_owned();
        let mut seen = std::collections::HashSet::from([current.clone()]);
        for _ in 0..4096 {
            if barriers.contains(&current) {
                return Ok(true);
            }
            let node = state.records.get(&current).ok_or_else(missing)?;
            if node.checkpoint.session_id != session {
                return Err(conflict());
            }
            let Some(parent) = node.parent.as_ref() else {
                return Ok(false);
            };
            if parent == ancestor_id {
                return Ok(false);
            }
            if !seen.insert(parent.clone()) || !valid_sha256(parent) {
                return Err(Error::protocol("journal barrier inspection contains a cycle"));
            }
            current = parent.clone();
        }
        Err(Error::Limit(
            "journal barrier inspection node budget exceeded".into(),
        ))
    }
    pub fn new() -> Self {
        Self::default()
    }
}
fn conflict() -> Error {
    Error::Protocol("journal cursor conflict".into())
}
fn missing() -> Error {
    Error::config("journal target does not exist")
}
impl State {
    fn check(&self, expected: &Option<JournalCursor>) -> Result<(), Error> {
        if &self.head != expected {
            return Err(conflict());
        }
        Ok(())
    }
    fn point(&self, id: &str) -> Result<RestorePoint, Error> {
        let node = self.records.get(id).ok_or_else(missing)?;
        node.validate(id)?;
        Ok(RestorePoint {
            parent: node.parent.clone(),
            cursor: node.cursor(id.into()),
            checkpoint: node.checkpoint.clone(),
        })
    }
    fn target(&self, via: &Travel) -> Result<String, Error> {
        match via {
            Travel::Undo => self
                .records
                .get(&self.head.as_ref().ok_or_else(missing)?.checkpoint_id)
                .and_then(|node| node.parent.clone())
                .ok_or_else(missing),
            Travel::Redo => self.redo.last().cloned().ok_or_else(missing),
            Travel::To { checkpoint_id } | Travel::UndoTo { checkpoint_id } => {
                self.point(checkpoint_id)?;
                Ok(checkpoint_id.clone())
            }
        }
    }
}
impl History for MemoryJournal {
    async fn commit(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
    ) -> Result<JournalCursor, Error> {
        checkpoint.validate()?;
        let mut state = self.state.lock().map_err(|_| conflict())?;
        state.check(&expected)?;
        if let Some(head) = &expected {
            if head.session_id != checkpoint.session_id {
                return Err(conflict());
            }
            if canonical_bytes(&state.point(&head.checkpoint_id)?.checkpoint)?
                == canonical_bytes(&checkpoint)?
            {
                return Ok(head.clone());
            }
        }
        let node = HistoryNode::new(expected.map(|head| head.checkpoint_id), checkpoint);
        let id = node.id()?;
        let cursor = node.cursor(id.clone());
        state.records.insert(id, node);
        state.redo.clear();
        state.head = Some(cursor.clone());
        Ok(cursor)
    }
    async fn restore(&self, target: RestoreTarget) -> Result<RestorePoint, Error> {
        let state = self.state.lock().map_err(|_| conflict())?;
        let id = match target {
            RestoreTarget::Head => state
                .head
                .as_ref()
                .ok_or_else(missing)?
                .checkpoint_id
                .clone(),
            RestoreTarget::Checkpoint { checkpoint_id } => checkpoint_id,
        };
        state.point(&id)
    }
    async fn travel(&self, expected: JournalCursor, via: Travel) -> Result<RestorePoint, Error> {
        let state = self.state.lock().map_err(|_| conflict())?;
        state.check(&Some(expected))?;
        state.point(&state.target(&via)?)
    }
    async fn move_head(
        &self,
        expected: JournalCursor,
        target: JournalCursor,
        via: Travel,
    ) -> Result<JournalCursor, Error> {
        self.state
            .lock()
            .map_err(|_| conflict())?
            .move_head(expected, target, via, None)
    }
}

impl State {
    fn move_head(
        &mut self,
        expected: JournalCursor,
        target: JournalCursor,
        via: Travel,
        witness: Option<TravelCommit>,
    ) -> Result<JournalCursor, Error> {
        self.check(&Some(expected.clone()))?;
        if self.point(&self.target(&via)?)?.cursor != target {
            return Err(conflict());
        }
        match via {
            Travel::Undo | Travel::UndoTo { .. } => self.redo.push(expected.checkpoint_id),
            Travel::Redo => {
                self.redo.pop();
            }
            Travel::To { .. } => self.redo.clear(),
        }
        self.head = Some(target.clone());
        if let Some(witness) = witness {
            self.last_travel = Some(witness);
        }
        Ok(target)
    }
}
