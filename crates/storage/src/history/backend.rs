//! `HistoryBackend` adapter over `AppStorage`'s `JournalPort` + `ContentPort`.
//!
//! Invariants:
//! - Ordinary commits write 1 `history_nodes` row, 1 `journal_commits` witness and
//!   1 `journal_heads` update (`O(1)` in `H` and `Q`), with NO periodic full baseline
//!   rewrite on the hot path.
//! - Undo/Redo uses the persistent linked redo stack inside `contents` (~70 bytes/push).

mod delta;
mod frozen;
mod recovery;
#[cfg(test)]
mod tests;
use crate::ir::map_store_error;
use crate::ir::RuntimeStoragePort;
use std::sync::Arc;
use microcrab_session::Error;
use microcrab_session::runtime::journal::AgentMutationRecord;
use crate::history::{
    CreatorEnvelope, JournalCursor, RestorePoint, RestoreTarget, Travel,
    TravelCommit,
};
use crate::ir::{
    ContentDomain, Digest32, HistoryCommit, HistoryNodeEntry, HistoryNodeKind, OwnerScope,
    RedoUpdate, TravelIntent,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

#[derive(Serialize, Deserialize)]
struct StoredNodeHeader {
    session_id: String,
    epoch: u64,
    parent_hex: Option<String>,
    request_head: Option<String>,
    navigation_boundary: Option<microcrab_session::NavigationBoundary>,
}

/// Canonical content-addressed carrier body shared between `inbox_messages.carrier`
/// and history frame `PendingRef` references. Excludes per-message `operation_id`
/// and `ordinal` so identical messages share one `contents` object everywhere.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct CarrierPayload(
    Box<serde_json::value::RawValue>,
    String,
    Option<microcrab_session::state::communication::Correspondent>,
    Option<microcrab_session::state::communication::ExternalSpeaker>,
);

impl CarrierPayload {
    pub(super) fn from_carrier(
        carrier: &microcrab_session::state::communication::inbox::AcceptedCarrier,
    ) -> Self {
        // Match DurableInbox's canonical input digest. Using RawValue preserves
        // exact struct field order without depending on serde_json map ordering.
        Self(
            serde_json::value::to_raw_value(&carrier.source)
                .expect("UserSource serialization cannot fail"),
            carrier.body.clone(),
            carrier.correspondent.clone(),
            carrier.speaker.clone(),
        )
    }

    pub(super) fn into_carrier(
        self,
        operation_id: String,
        ordinal: u64,
    ) -> microcrab_session::state::communication::inbox::AcceptedCarrier {
        let mut raw = String::from(r#"{"operation_id":"#);
        raw.push_str(&serde_json::to_string(&operation_id).expect("string serialize"));
        raw.push_str(r#","ordinal":"#);
        raw.push_str(&ordinal.to_string());
        raw.push_str(r#","body":"#);
        raw.push_str(&serde_json::to_string(&self.1).expect("string serialize"));
        raw.push_str(r#","source":"#);
        raw.push_str(self.0.get());
        if let Some(c) = &self.2 {
            raw.push_str(r#","correspondent":"#);
            raw.push_str(&serde_json::to_string(c).expect("correspondent serialize"));
        }
        if let Some(s) = &self.3 {
            raw.push_str(r#","speaker":"#);
            raw.push_str(&serde_json::to_string(s).expect("speaker serialize"));
        }
        raw.push('}');
        serde_json::from_str(&raw).expect("validated carrier payload must decode")
    }
}

/// Decode an `OperationReceipt` from an authoritative `InboxMessageEntry` and
/// reject any mismatch in agent, operation id, ordinal, digest, or dialogue witness.
fn decode_and_verify_receipt(
    row: &crate::ir::InboxMessageEntry,
    agent_id: &str,
) -> Result<microcrab_session::state::communication::inbox::OperationReceipt, Error> {
    use microcrab_session::state::communication::inbox::{DeliveryStatus, OperationReceipt};
    use crate::ir::InboxStatus;
    if row.agent != agent_id {
        return Err(Error::config("communication sidecar identity mismatch"));
    }
    let raw = row
        .dialogue_bytes
        .as_deref()
        .ok_or_else(|| Error::audit("missing inbox receipt metadata"))?;
    let mut receipt: OperationReceipt = serde_json::from_slice(raw)?;
    if receipt.receipt.operation_id != row.message_op || receipt.receipt.ordinal != row.ordinal {
        return Err(Error::audit("corrupted inbox receipt identity"));
    }
    if Digest32::from_hex(&receipt.digest).ok() != Some(row.input_hash) {
        return Err(Error::audit("corrupted inbox receipt digest"));
    }
    receipt.receipt.status = match row.status {
        InboxStatus::Queued => DeliveryStatus::Queued,
        InboxStatus::Consumed => DeliveryStatus::Consumed,
    };
    Ok(receipt)
}

pub struct RuntimeJournalBackend {
    storage: Arc<dyn RuntimeStoragePort>,
    owner: String,
    session_id: String,
    cached: Mutex<Option<delta::CachedHead>>,
    admissions: Mutex<Option<frozen::AdmissionIndex>>,
    recovery_cache: recovery::RecoveryCache,
    reserved_evidence: std::sync::atomic::AtomicU64,
    last_travel: Mutex<Option<TravelCommit>>,
}

impl RuntimeJournalBackend {
    pub fn new(
        storage: Arc<dyn RuntimeStoragePort>,
        owner: impl Into<String>,
        session_id: impl Into<String>,
    ) -> Self {
        Self {
            storage,
            owner: owner.into(),
            session_id: session_id.into(),
            cached: Mutex::new(None),
            admissions: Mutex::new(None),
            recovery_cache: Default::default(),
            reserved_evidence: Default::default(),
            last_travel: Mutex::new(None),
        }
    }

    fn owner_scope(&self) -> Result<OwnerScope, Error> {
        OwnerScope::new(&self.owner).map_err(map_store_error)
    }

    fn domain(&self) -> ContentDomain {
        ContentDomain::Session {
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
        }
    }

    fn parse_digest(hex: &str) -> Result<Digest32, Error> {
        Digest32::from_hex(hex).map_err(|_| Error::protocol("invalid checkpoint hash digest"))
    }

    pub(super) async fn current_head(&self) -> Result<(u64, Option<Digest32>), Error> {
        let scope = self.owner_scope()?;
        let head = crate::ir::JournalPort::get_head(
            self.storage.as_ref(),
            &scope,
            &self.session_id,
        )
        .await
        .map_err(map_store_error)?;
        Ok(match head {
            Some(h) => (h.rev, h.selected),
            None => (0, None),
        })
    }
}

pub async fn inspect_request_heads(
    storage: Arc<dyn RuntimeStoragePort>,
    owner: &str,
    session_id: &str,
    head_hex: &str,
) -> Result<Vec<(String, Option<String>)>, Error> {
    let journal = RuntimeJournalBackend::new(storage, owner, session_id);
    let head = RuntimeJournalBackend::parse_digest(head_hex)?;
    walk_request_heads(head, |digest| journal.ancestry_link(digest)).await
}

pub async fn load_history_point(
    storage: Arc<dyn RuntimeStoragePort>,
    owner: &str,
    session_id: &str,
    node: Digest32,
) -> Result<RestorePoint, Error> {
    RuntimeJournalBackend::new(storage, owner, session_id)
        .load_point(node)
        .await
}

pub async fn read_inbox_bytes(
    storage: Arc<dyn RuntimeStoragePort>,
    owner: &str,
    session_id: &str,
    agent_id: &str,
) -> Result<Option<Vec<u8>>, Error> {
    RuntimeJournalBackend::new(storage, owner, session_id)
        .read_inbox_bytes(agent_id)
        .await
}

/// A partial ancestry can hide a selected request or admit a sibling. Return
/// success only after reaching an authenticated root, even across epoch resets.
async fn walk_request_heads<F>(
    head: Digest32,
    mut read: impl FnMut(Digest32) -> F,
) -> Result<Vec<(String, Option<String>)>, Error>
where
    F: std::future::Future<Output = Result<(Option<Digest32>, Option<Digest32>), Error>>,
{
    let mut current = Some(head);
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(cur) = current {
        if !seen.insert(cur) {
            return Err(Error::audit("cyclic checkpoint ancestry"));
        }
        let (parent, request_head) = read(cur).await?;
        out.push((cur.to_hex(), request_head.map(|digest| digest.to_hex())));
        current = parent;
    }
    Ok(out)
}

impl RuntimeJournalBackend {
    pub async fn load_file_versions(&self)->Result<Option<microcrab_session::runtime::journal::FileVersions>,Error>{self.read_versions().await}
    pub async fn store_file_versions(&self,session:&str,next:microcrab_session::runtime::journal::FileVersions)->Result<(),Error>{self.persist_versions(session,next).await}
    pub async fn load_mutation_ledger(&self)->Result<Option<microcrab_session::runtime::journal::MutationLedger>,Error>{self.read_ledger().await}
    pub async fn store_mutation_ledger(&self,session:&str,next:microcrab_session::runtime::journal::MutationLedger)->Result<(),Error>{self.persist_ledger(session,next).await}
    pub async fn reserve_evidence(&self,bytes:u64)->Result<(),Error>{
        use std::sync::atomic::Ordering;
        self.reserved_evidence.try_update(Ordering::Relaxed,Ordering::Relaxed,|v|v.checked_add(bytes))
            .map_err(|_|Error::Limit("mutation evidence quota exceeded".into()))?;
        Ok(())
    }
    pub async fn put_evidence(&self,data:Vec<u8>)->Result<microcrab_session::runtime::journal::EvidenceRef,Error>{self.save_evidence(data).await}
    pub async fn get_evidence(&self,sha256:&str)->Result<Vec<u8>,Error>{self.read_evidence(sha256).await}
    pub async fn verify_evidence(&self,refs:&[microcrab_session::runtime::journal::EvidenceRef])->Result<(),Error>{
        for reference in refs{
            reference.validate()?;
            if self.read_evidence(&reference.sha256).await?.len() as u64!=reference.length{return Err(Error::audit("declared evidence length mismatch"));}
        }
        Ok(())
    }

    pub async fn close(&self) -> Result<(), Error> {
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn commit(&self, expected: Option<JournalCursor>, checkpoint: CreatorEnvelope) -> Result<JournalCursor, Error> {
        Box::pin(self.publish(expected, checkpoint, Vec::new())).await
    }

    pub async fn commit_with_mutations(&self, expected: Option<JournalCursor>, checkpoint: CreatorEnvelope, mutations: Vec<AgentMutationRecord>) -> Result<JournalCursor, Error> {
        Box::pin(self.publish(expected, checkpoint, mutations)).await
    }

    pub async fn collect_mutations(&self, descendant: &str, ancestor: &str, session: &str, barriers: &std::collections::BTreeSet<String>) -> Result<(Vec<AgentMutationRecord>, bool), Error> {
        self.walk_mutations(descendant, ancestor, session, barriers).await
    }

    pub async fn crosses_barrier(&self, descendant: &str, ancestor: &str, session: &str, barriers: &std::collections::BTreeSet<String>) -> Result<bool, Error> {
        Ok(self.walk_mutations(descendant, ancestor, session, barriers).await?.1)
    }

    pub async fn restore(&self, target: RestoreTarget) -> Result<RestorePoint, Error> {
        Box::pin(self.restore_inner(target)).await
    }

    async fn restore_inner(&self, target: RestoreTarget) -> Result<RestorePoint, Error> {
        let node_digest = match target {
            RestoreTarget::Head => {
                let (_, selected) = self.current_head().await?;
                selected.ok_or_else(|| Error::protocol("journal has no committed head"))?
            }
            RestoreTarget::Checkpoint { checkpoint_id } => Self::parse_digest(&checkpoint_id)?,
        };
        self.load_point(node_digest).await
    }

    pub async fn travel(
        &self,
        expected: JournalCursor,
        direction: Travel,
    ) -> Result<RestorePoint, Error> {
        // Preparation is read-only. Session recovery publishes exactly once via
        // move_head or commit_travel after validating the proposed checkpoint.
        if expected.session_id != self.session_id
            || self.current_head().await?.1 != Some(Self::parse_digest(&expected.checkpoint_id)?)
        {
            return Err(Error::protocol("journal head moved before travel"));
        }
        let target_hex = self
            .navigation_target(expected, direction)
            .await?
            .ok_or_else(|| Error::protocol("no navigation target available"))?;
        let target_digest = Self::parse_digest(&target_hex)?;
        self.load_point(target_digest).await
    }

    pub async fn move_head(
        &self,
        expected: JournalCursor,
        target: JournalCursor,
        via: Travel,
    ) -> Result<JournalCursor, Error> {
        Box::pin(self.move_head_inner(expected, target, via)).await
    }

    async fn move_head_inner(
        &self,
        expected: JournalCursor,
        target: JournalCursor,
        via: Travel,
    ) -> Result<JournalCursor, Error> {
        let scope = self.owner_scope()?;
        let expected_digest = Self::parse_digest(&expected.checkpoint_id)?;
        let target_digest = Self::parse_digest(&target.checkpoint_id)?;
        let (expected_rev, current_selected) = self.current_head().await?;
        if current_selected != Some(expected_digest) {
            return Err(Error::protocol("journal head moved before travel"));
        }
        let target_node = self
            .storage
            .get_node(&scope, &self.session_id, target_digest)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::protocol("travel target node not found"))?;
        let payload_bytes = self
            .storage
            .get_bytes(&self.domain(), target_node.payload)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::audit("travel target payload missing"))?;
        let (redo_update, action) = match &via {
            Travel::Undo | Travel::UndoTo { .. } => (RedoUpdate::Push(expected_digest), "undo"),
            Travel::Redo => (RedoUpdate::Pop, "redo"),
            Travel::To { .. } => (RedoUpdate::Clear, "travel_to"),
        };
        let step = expected_rev;
        let commit_id = format!("move:{expected_rev}:{}:{}", action, target_digest.to_hex());
        let commit = HistoryCommit {
            segments: Vec::new(),
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
            commit_id,
            op_id: None,
            step,
            input_hash: target_digest,
            expected_rev,
            expected_selected: Some(expected_digest),
            node: target_node,
            payload_bytes,
            action: action.into(),
            travel: None,
            redo_update,
        };
        self.storage
            .commit_history(commit)
            .await
            .map_err(map_store_error)?;
        Ok(target)
    }

    pub async fn last_travel(&self) -> Result<Option<TravelCommit>, Error> {
        let scope = self.owner_scope()?;
        if let Some(intent) = self
            .storage
            .get_latest_travel_intent(&scope, &self.session_id)
            .await
            .map_err(map_store_error)?
            && let Ok(witness) = serde_json::from_str::<TravelCommit>(&intent.direction)
        {
            return Ok(Some(witness));
        }
        Ok(self.last_travel.lock().await.clone())
    }

    pub async fn commit_travel(&self, witness: TravelCommit) -> Result<JournalCursor, Error> {
        Box::pin(self.commit_travel_inner(witness)).await
    }

    async fn commit_travel_inner(&self, witness: TravelCommit) -> Result<JournalCursor, Error> {
        let scope = self.owner_scope()?;
        let expected_digest = Self::parse_digest(&witness.expected.checkpoint_id)?;
        let target_digest = Self::parse_digest(&witness.target.checkpoint_id)?;
        let commit_id = format!("travel:{}", witness.operation_id);
        // Observe committed travel witness by operation identity before checking
        // the current head, so a lost-ACK retry stays idempotent after later moves.
        if let Some(existing) = self
            .storage
            .get_commit_witness(&scope, &self.session_id, &commit_id)
            .await
            .map_err(map_store_error)?
        {
            if existing.op_id.as_deref() != Some(&witness.operation_id.to_string())
                || existing.target != target_digest
                || existing.prior != Some(expected_digest)
            {
                return Err(Error::protocol("travel operation id already names a different commit"));
            }
            let stored_intent = existing
                .travel
                .as_ref()
                .ok_or_else(|| Error::audit("travel witness missing stored direction"))?;
            let stored_witness: TravelCommit = serde_json::from_str(&stored_intent.direction)
                .map_err(|_| Error::audit("travel witness direction invalid"))?;
            if stored_witness != witness {
                return Err(Error::protocol("travel operation id already names a different commit"));
            }
            *self.last_travel.lock().await = Some(stored_witness.clone());
            return Ok(stored_witness.target);
        }
        let (expected_rev, current_selected) = self.current_head().await?;
        if current_selected != Some(expected_digest) {
            return Err(Error::protocol("journal head moved before travel"));
        }
        let target_node = self
            .storage
            .get_node(&scope, &self.session_id, target_digest)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::protocol("travel target node not found"))?;
        let payload_bytes = self
            .storage
            .get_bytes(&self.domain(), target_node.payload)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::audit("travel target payload missing"))?;
        let (redo_update, action) = match &witness.travel {
            Travel::Undo | Travel::UndoTo { .. } => (RedoUpdate::Push(expected_digest), "undo"),
            Travel::Redo => (RedoUpdate::Pop, "redo"),
            Travel::To { .. } => (RedoUpdate::Clear, "travel_to"),
        };
        let encoded = serde_json::to_string(&witness)?;
        let step = 0;
        let commit = HistoryCommit {
            segments: Vec::new(),
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
            commit_id,
            op_id: Some(witness.operation_id.to_string()),
            step,
            input_hash: target_digest,
            expected_rev,
            expected_selected: Some(expected_digest),
            node: target_node,
            payload_bytes,
            action: action.into(),
            travel: Some(TravelIntent {
                direction: encoded,
                target_node: target_digest,
            }),
            redo_update,
        };
        self.storage
            .commit_history(commit)
            .await
            .map_err(map_store_error)?;
        *self.last_travel.lock().await = Some(witness.clone());
        Ok(witness.target)
    }

    pub(super) async fn inbox_head_rev(&self, agent_id: &str) -> Result<Option<(u64, u64)>, Error> {
        use crate::ir::InboxPort;
        let scope = self.owner_scope()?;
        let head = InboxPort::get_head(self.storage.as_ref(), &scope, &self.session_id)
            .await
            .map_err(map_store_error)?;
        let Some(head) = head else {
            return Ok(None);
        };
        if head.agent != agent_id {
            return Err(Error::config("communication sidecar identity mismatch"));
        }
        let next_ordinal = head
            .next_ordinal
            .checked_sub(1)
            .ok_or_else(|| Error::audit("invalid inbox next_ordinal"))?;
        Ok(Some((head.rev, next_ordinal)))
    }

    pub(super) async fn load_inbox_op(
        &self,
        agent_id: &str,
        operation_id: &str,
    ) -> Result<Option<Vec<u8>>, Error> {
        use crate::ir::InboxPort;
        let scope = self.owner_scope()?;
        let Some(row) = InboxPort::get_message(
            self.storage.as_ref(),
            &scope,
            &self.session_id,
            operation_id,
        )
        .await
        .map_err(map_store_error)?
        else {
            return Ok(None);
        };
        if row.message_op != operation_id {
            return Err(Error::audit("corrupted inbox receipt operation identity"));
        }
        let receipt = decode_and_verify_receipt(&row, agent_id)?;
        Ok(Some(serde_json::to_vec(&receipt)?))
    }

    pub(super) async fn apply_inbox_batch(
        &self,
        batch: &crate::history::InboxBatch,
    ) -> Result<(), Error> {
        use microcrab_session::state::communication::inbox::{DeliveryStatus, OperationReceipt};
        use crate::ir::InboxStatus;
        if batch.session_id != self.session_id {
            return Err(Error::config("communication inbox identity mismatch"));
        }
        let scope = self.owner_scope()?;
        let mut rows = Vec::with_capacity(batch.changes.len());
        for change in &batch.changes {
            let receipt = &change.receipt;
            let input_hash = Digest32::from_hex(&receipt.digest)
                .map_err(|_| Error::config("invalid inbox receipt digest"))?;
            let (status, carrier_bytes) = match receipt.receipt.status {
                DeliveryStatus::Queued => {
                    let carrier = change
                        .carrier
                        .as_ref()
                        .ok_or_else(|| Error::config("queued receipt missing carrier payload"))?;
                    if carrier.operation_id != receipt.receipt.operation_id
                        || carrier.ordinal != receipt.receipt.ordinal
                    {
                        return Err(Error::config("carrier receipt identity mismatch"));
                    }
                    let bytes = serde_json::to_vec(&CarrierPayload::from_carrier(carrier))?;
                    if Digest32::of_bytes(&bytes) != input_hash {
                        return Err(Error::config("carrier receipt digest mismatch"));
                    }
                    (InboxStatus::Queued, Some(bytes))
                }
                DeliveryStatus::Consumed => (InboxStatus::Consumed, None),
            };
            let mut admission: OperationReceipt = receipt.clone();
            admission.receipt.status = DeliveryStatus::Queued;
            let dialogue_bytes = Some(serde_json::to_vec(&admission)?);
            rows.push(crate::ir::InboxBatchRow {
                message_op: receipt.receipt.operation_id.clone(),
                ordinal: receipt.receipt.ordinal,
                input_hash,
                status,
                carrier_bytes,
                dialogue_bytes,
            });
        }
        let commit = crate::ir::InboxBatchCommit {
            owner: scope,
            session_id: self.session_id.clone(),
            agent: batch.agent_id.as_str().to_owned(),
            expected_rev: batch.expected_revision,
            next_rev: batch.next_revision,
            next_ordinal: batch.next_ordinal,
            complete: batch.complete,
            rows,
        };
        let mut index = self.admissions.lock().await;
        let extension = frozen::AdmissionIndex::prepare(index.as_ref(), batch)?;
        self.storage
            .apply_inbox_batch(commit)
            .await
            .map_err(|err| match err {
                crate::ir::StoreError::Conflict(_) => Error::StateObservationConflict,
                other => map_store_error(other),
            })?;
        frozen::AdmissionIndex::publish(&mut index, extension, batch.complete || batch.expected_revision == Some(0));
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn store_inbox_bytes(&self, agent_id: &str, bytes: Vec<u8>) -> Result<(), Error> {
        use microcrab_session::state::communication::AgentId;
        use microcrab_session::state::communication::inbox::{
            AcceptedCarrier, DeliveryStatus, DurableInbox,
        };
        use crate::history::{InboxBatch, InboxReceiptChange};
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawStoredInbox {
            session_id: String,
            agent_id: AgentId,
            inbox: DurableInbox,
        }
        let stored: RawStoredInbox = serde_json::from_slice(&bytes)
            .map_err(|_| Error::config("invalid inbox payload"))?;
        if stored.session_id != self.session_id || stored.agent_id.as_str() != agent_id {
            return Err(Error::config("communication inbox identity mismatch"));
        }
        stored.inbox.validate()?;
        let pending_by_op: std::collections::HashMap<&str, &AcceptedCarrier> = stored
            .inbox
            .pending
            .iter()
            .map(|c| (c.operation_id.as_str(), c))
            .collect();
        let changes = stored
            .inbox
            .receipts
            .into_iter()
            .map(|receipt| {
                let carrier = if receipt.receipt.status == DeliveryStatus::Queued {
                    pending_by_op
                        .get(receipt.receipt.operation_id.as_str())
                        .copied()
                        .cloned()
                } else {
                    None
                };
                InboxReceiptChange { receipt, carrier }
            })
            .collect();
        let batch = InboxBatch {
            session_id: stored.session_id,
            agent_id: stored.agent_id,
            expected_revision: None,
            next_revision: stored.inbox.revision,
            next_ordinal: stored.inbox.next_ordinal,
            complete: true,
            changes,
        };
        self.apply_inbox_batch(&batch).await
    }

    pub async fn read_inbox_bytes(&self, agent_id: &str) -> Result<Option<Vec<u8>>, Error> {
        let Some(inbox) = self.read_live_inbox(agent_id).await? else {
            return Ok(None);
        };
        let stored = serde_json::json!({
            "session_id": self.session_id,
            "agent_id": agent_id,
            "inbox": inbox,
        });
        Ok(Some(serde_json::to_vec(&stored)?))
    }

    pub async fn navigation_target(
        &self,
        expected: JournalCursor,
        via: Travel,
    ) -> Result<Option<String>, Error> {
        let scope = self.owner_scope()?;
        match via {
            Travel::Undo => {
                use microcrab_session::NavigationBoundary;
                let expected_d = Self::parse_digest(&expected.checkpoint_id)?;
                let (parent, boundary) = self.navigation_link(expected_d).await?;
                let Some(mut cur) = parent else {
                    return Ok(None);
                };
                let skip_internal = matches!(
                    boundary,
                    Some(NavigationBoundary::EpochInitial | NavigationBoundary::InterTurn)
                );
                let mut seen = std::collections::HashSet::from([expected_d]);
                for _ in 0..1024 {
                    if !seen.insert(cur) {
                        return Err(Error::protocol("checkpoint navigation ancestry cycle"));
                    }
                    let (parent, boundary) = self.navigation_link(cur).await?;
                    if !skip_internal || boundary != Some(NavigationBoundary::Internal) {
                        return Ok(Some(cur.to_hex()));
                    }
                    let Some(parent) = parent else {
                        return Ok(None);
                    };
                    cur = parent;
                }
                Err(Error::Limit("checkpoint navigation ancestry budget".into()))
            }
            Travel::UndoTo { checkpoint_id } | Travel::To { checkpoint_id } => {
                Ok(Some(checkpoint_id))
            }
            Travel::Redo => {
                let stack = self
                    .storage
                    .get_redo_stack(&scope, &self.session_id, 1)
                    .await
                    .map_err(map_store_error)?;
                Ok(stack.into_iter().next().map(|d| d.to_hex()))
            }
        }
    }
}
