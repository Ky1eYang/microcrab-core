//! Shared in-process latest recovery value, without file or history semantics.
use std::sync::{Arc, Mutex};

use super::{
    AgentMutationRecord, EvidenceRef, Journal, MAX_EVIDENCE_BLOB_BYTES, MutationLedger,
    NavigationBoundary, Recover, valid_sha256,
};
use crate::Error;
use sha2::{Digest, Sha256};

type EvidenceStore =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, Vec<u8>>>;

#[derive(Clone, Default)]
pub struct MemoryJournal {
    latest: Arc<Mutex<Option<Recover>>>,
    file_versions: Arc<Mutex<std::collections::BTreeMap<String, super::FileVersions>>>,
    mutation_ledgers: Arc<Mutex<std::collections::BTreeMap<String, MutationLedger>>>,
    evidence: Arc<Mutex<EvidenceStore>>,
    evidence_reserved: Arc<Mutex<std::collections::BTreeMap<String, u64>>>,
    inboxes: Arc<
        Mutex<
            std::collections::BTreeMap<
                crate::state::communication::AgentId,
                crate::state::communication::inbox::DurableInbox,
            >,
        >,
    >,
}

impl MemoryJournal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn latest(&self) -> Option<Recover> {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn store(&self, recover: Recover) -> Result<(), Error> {
        recover.validate()?;
        *self.latest.lock().unwrap_or_else(|e| e.into_inner()) = Some(recover);
        Ok(())
    }
}

#[async_trait::async_trait]
impl Journal for MemoryJournal {
    fn supports_file_versions(&self) -> bool {
        true
    }
    async fn load_file_versions(
        &self,
        session: &str,
    ) -> Result<Option<super::FileVersions>, Error> {
        Ok(self
            .file_versions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session)
            .cloned())
    }
    async fn commit_file_versions(
        &self,
        session: &str,
        next: super::FileVersions,
    ) -> Result<(), Error> {
        let mut ledgers = self.file_versions.lock().unwrap_or_else(|e| e.into_inner());
        if next.check_successor(session, ledgers.get(session))? {
            ledgers.insert(session.into(), next);
        }
        Ok(())
    }
    fn supports_communication(&self) -> bool {
        true
    }
    async fn commit_communication(
        &self,
        agent_id: &crate::state::communication::AgentId,
        inbox: crate::state::communication::inbox::DurableInbox,
    ) -> Result<(), Error> {
        inbox.validate()?;
        let mut inboxes = self
            .inboxes
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !inbox.check_successor(inboxes.get(agent_id))? {
            return Ok(());
        }
        inboxes.insert(agent_id.clone(), inbox);
        Ok(())
    }
    fn supports_communication_delta(&self) -> bool {
        true
    }
    async fn commit_communication_delta(
        &self,
        agent_id: &crate::state::communication::AgentId,
        delta: crate::state::communication::inbox::InboxDelta,
    ) -> Result<(), Error> {
        let mut inboxes = self
            .inboxes
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (next, changed) = delta.apply_to(inboxes.get(agent_id))?;
        if changed {
            inboxes.insert(agent_id.clone(), next);
        }
        Ok(())
    }
    async fn load_communication_op(
        &self,
        agent_id: &crate::state::communication::AgentId,
        operation_id: &str,
    ) -> Result<Option<crate::state::communication::inbox::OperationReceipt>, Error> {
        Ok(self
            .inboxes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(agent_id)
            .and_then(|inbox| inbox.operation(operation_id).cloned()))
    }
    async fn load_communication(
        &self,
        agent_id: &crate::state::communication::AgentId,
    ) -> Result<Option<crate::state::communication::inbox::DurableInbox>, Error> {
        Ok(self
            .inboxes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(agent_id)
            .cloned())
    }
    fn supports_mutations(&self) -> bool {
        true
    }
    async fn load_mutation_ledger(&self, session: &str) -> Result<Option<MutationLedger>, Error> {
        let ledger = self
            .mutation_ledgers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session)
            .cloned();
        if let Some(ledger) = &ledger {
            ledger.validate(session)?;
        }
        Ok(ledger)
    }
    async fn commit_mutation_ledger(
        &self,
        session: &str,
        ledger: MutationLedger,
    ) -> Result<(), Error> {
        let mut ledgers = self
            .mutation_ledgers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if ledger.check_successor(session, ledgers.get(session))? {
            ledgers.insert(session.into(), ledger);
        }
        Ok(())
    }
    async fn reserve_evidence(&self, session: &str, bytes: u64) -> Result<(), Error> {
        let evidence = self.evidence.lock().unwrap_or_else(|e| e.into_inner());
        let used: u64 = evidence
            .get(session)
            .map(|map| map.values().map(|v| v.len() as u64).sum())
            .unwrap_or(0);
        let mut reserved = self
            .evidence_reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = reserved.get(session).copied().unwrap_or(0);
        let _ = used
            .saturating_add(current)
            .checked_add(bytes)
            .ok_or_else(|| {
                crate::budget::reject(
                    crate::budget::LimitKind::CacheBytes,
                    "mutation evidence quota exceeded",
                )
            })?;
        reserved.insert(session.to_owned(), current.saturating_add(bytes));
        Ok(())
    }
    async fn put_evidence(&self, session: &str, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        crate::budget::check(
            crate::budget::LimitKind::CacheBytes,
            data.len(),
            MAX_EVIDENCE_BLOB_BYTES,
        )?;
        let digest = format!("{:x}", Sha256::digest(&data));
        let length = data.len() as u64;
        let mut evidence = self.evidence.lock().unwrap_or_else(|e| e.into_inner());
        let session_map = evidence.entry(session.to_owned()).or_default();
        if let Some(existing) = session_map.get(&digest) {
            if existing != &data {
                return Err(Error::protocol("immutable mutation evidence collision"));
            }
            return Ok(EvidenceRef {
                sha256: digest,
                length,
            });
        }
        session_map.insert(digest.clone(), data);
        let mut reserved = self
            .evidence_reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = reserved.get_mut(session) {
            *slot = slot.saturating_sub(length);
        }
        Ok(EvidenceRef {
            sha256: digest,
            length,
        })
    }
    async fn get_evidence(&self, session: &str, sha256: &str) -> Result<Vec<u8>, Error> {
        if !valid_sha256(sha256) {
            return Err(Error::config("invalid evidence sha256"));
        }
        let evidence = self.evidence.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = evidence
            .get(session)
            .and_then(|map| map.get(sha256))
            .cloned()
            .ok_or_else(|| Error::config("mutation evidence blob not found"))?;
        if format!("{:x}", Sha256::digest(&bytes)) != sha256 {
            return Err(Error::protocol("mutation evidence sha256 mismatch"));
        }
        Ok(bytes)
    }
    async fn verify_evidence(&self, session: &str, refs: &[EvidenceRef]) -> Result<(), Error> {
        if refs.is_empty() {
            return Ok(());
        }
        let evidence = self.evidence.lock().unwrap_or_else(|e| e.into_inner());
        let session_map = evidence
            .get(session)
            .ok_or_else(|| Error::config("mutation evidence store is empty"))?;
        for reference in refs {
            reference.validate()?;
            let bytes = session_map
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
    async fn commit(&self, recover: Recover) -> Result<(), Error> {
        self.store(recover)
    }
    async fn commit_with_mutations(
        &self,
        recover: Recover,
        _boundary: Option<NavigationBoundary>,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<(), Error> {
        for mutation in &mutations {
            mutation.validate()?;
        }
        self.store(recover)
    }

    async fn has_selected_history(&self) -> bool {
        self.latest().is_some()
    }

    async fn recovered(&self, recover: Recover) -> Result<(), Error> {
        self.store(recover)
    }
}
