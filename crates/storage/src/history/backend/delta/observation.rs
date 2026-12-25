//! Inspect one selected checkpoint without restoring its Context or thawing a
//! frozen queue. The caller fences the selected and sidecar heads around a
//! combined projection. No writer, Session activation, or repair is performed.
use super::{
    CreatorEnvelope, Digest32, Error, Frame, OperationReceipt, RuntimeJournalBackend,
    RuntimeStoragePort, patch,
};
use crate::history::communication::reconcile_receipt;
use microcrab_session::state::communication::{
    AgentId, SessionInteraction,
    inbox::{DeliveryStatus, OrderedInboxWitness, extend_admission_digest},
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

pub struct SelectedInbox {
    agent_id: AgentId,
    backend: RuntimeJournalBackend,
    persistent_root: bool,
    high_water: u64,
    frozen: Option<OrderedInboxWitness>,
    consumed: HashMap<String, OperationReceipt>,
}

/// Read the immutable communication identity and exact, bounded external Turn
/// evidence. Legacy Sessions with no communication identity return None.
pub async fn read_selected_inbox(
    storage: Arc<dyn RuntimeStoragePort>,
    owner: &str,
    session_id: &str,
    node: Digest32,
) -> Result<Option<SelectedInbox>, Error> {
    let backend = RuntimeJournalBackend::new(storage, owner, session_id);
    let (row, frame) = backend.frame(node).await?;
    let shell: CreatorEnvelope = serde_json::from_str(&frame.metadata.shell)?;
    let state = &shell.recover.state;
    if row.owner != owner
        || row.session_id != session_id
        || shell.session_id != session_id
        || state.epoch_id != row.epoch
    {
        return Err(Error::audit("checkpoint scope or epoch mismatch"));
    }
    let admissions = state.external_consumption_witness()?;
    let Some(communication) = &state.communication else {
        if frame.frozen_inbox.is_some() || frame.receipt_len != 0 {
            return Err(Error::audit("checkpoint inbox has no communication state"));
        }
        return Ok(None);
    };
    if !communication.inbox.receipts.is_empty() || !communication.inbox.pending.is_empty() {
        return Err(Error::audit(
            "checkpoint metadata duplicates extracted inbox data",
        ));
    }
    let identity = &communication.identity;
    let high_water = communication.inbox.next_ordinal;
    let frozen = frame
        .frozen_inbox
        .as_ref()
        .map(|f| f.witness(identity.agent_id.as_str()))
        .transpose()?;
    let mut consumed = HashMap::new();
    if let Some(seal) = frozen {
        if frame.receipt_len != 0
            || !frame.receipts.is_empty()
            || !frame.pending_upserts.is_empty()
            || !frame.pending_removed.is_empty()
            || frame.pending_order.is_some()
            || seal.admissions as u64 > high_water
            || admissions.len() > seal.consumed
        {
            return Err(Error::audit("inconsistent frozen inbox metadata"));
        }
        for admission in admissions {
            if consumed
                .insert(admission.receipt.operation_id.clone(), admission.clone())
                .is_some()
            {
                return Err(Error::audit("duplicate dialogue consumption witness"));
            }
        }
    } else if frame.receipt_len != 0 {
        // Independent explicit imports may be non-FIFO. They carry their own
        // receipts in immutable deltas, not in the live Inbox table.
        let rows = explicit_receipts(&backend, row.parent_node, frame).await?;
        for receipt in rows {
            receipt.validate_metadata()?;
            if receipt.receipt.ordinal > high_water {
                return Err(Error::audit(
                    "explicit inbox receipt exceeds checkpoint bounds",
                ));
            }
            if receipt.receipt.status == DeliveryStatus::Consumed
                && consumed
                    .insert(receipt.receipt.operation_id.clone(), receipt)
                    .is_some()
            {
                return Err(Error::audit("duplicate explicit consumption witness"));
            }
        }
        if admissions
            .iter()
            .any(|row| consumed.get(&row.receipt.operation_id) != Some(row))
        {
            return Err(Error::audit(
                "explicit dialogue consumption witness mismatch",
            ));
        }
    } else if !admissions.is_empty() || !frame.receipts.is_empty() {
        return Err(Error::audit("checkpoint has a dialogue without a receipt"));
    }
    Ok(Some(SelectedInbox {
        agent_id: identity.agent_id.clone(),
        backend,
        persistent_root: identity.interaction == SessionInteraction::Persistent
            && identity.depth == 0
            && identity.parent_session_id.is_none()
            && identity.parent_agent_id.is_none()
            && state.parent_relationship.is_none(),
        high_water,
        frozen,
        consumed,
    }))
}

impl SelectedInbox {
    pub fn agent_id(&self) -> &AgentId {
        &self.agent_id
    }

    pub fn is_persistent_root(&self) -> bool {
        self.persistent_root
    }

    /// Resolve an operation without disclosing whether its caller is authorized.
    /// Rows lacking a credential witness still occupy the key. Their status is
    /// the sidecar status when the selected prefix cannot prove exact consumption.
    /// Authenticate with OperationReceipt::authenticated_external_operation before
    /// using a result for an external projection.
    pub async fn read_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<OperationReceipt>, Error> {
        self.reconcile(
            self.backend
                .load_inbox_op(&self.agent_id, operation_id)
                .await?,
        )
    }

    pub async fn read_dialogue(&self, alias: &str) -> Result<Option<OperationReceipt>, Error> {
        self.reconcile(self.backend.load_inbox_alias(&self.agent_id, alias).await?)
    }

    fn reconcile(
        &self,
        stored: Option<(OperationReceipt, u64)>,
    ) -> Result<Option<OperationReceipt>, Error> {
        let Some((mut receipt, seq)) = stored else {
            return Ok(None);
        };
        let selected = self.consumed.get(&receipt.receipt.operation_id);
        if let Some(seal) = self.frozen {
            if (seq <= seal.admissions as u64) != (receipt.receipt.ordinal <= self.high_water)
                || (selected.is_some() && seq > seal.consumed as u64)
            {
                return Err(Error::audit("frozen inbox receipt bounds mismatch"));
            }
            // A sequence alone cannot prove this operation was consumed. Before
            // the sidecar ACK an external Turn retains the exact admitted row.
            // A singleton prefix also has its own verifiable admission digest.
            if seq <= seal.consumed as u64
                && receipt.receipt.status == DeliveryStatus::Queued
                && selected.is_none()
            {
                if seal.admissions == 1 {
                    if extend_admission_digest([0; 32], &receipt)? != seal.digest {
                        return Err(Error::audit("frozen inbox admission digest mismatch"));
                    }
                    receipt.receipt.status = DeliveryStatus::Consumed;
                } else if receipt.has_external_admission() {
                    return Err(Error::audit(
                        "missing exact frozen inbox consumption witness",
                    ));
                }
                // A historical receipt without a credential proof is never
                // visible externally. Keep it occupied without promoting its
                // status from a sequence number alone.
            }
        }
        reconcile_receipt(&mut receipt, selected)?;
        Ok(Some(receipt))
    }
}

async fn explicit_receipts(
    backend: &RuntimeJournalBackend,
    mut parent: Option<Digest32>,
    mut frame: Frame,
) -> Result<Vec<OperationReceipt>, Error> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    loop {
        if frame.frozen_inbox.is_some() || frame.receipt_len == 0 {
            break;
        }
        chain.push((frame.receipt_len, frame.receipts));
        if frame.reset {
            break;
        }
        let node = parent.ok_or_else(|| Error::audit("missing checkpoint predecessor"))?;
        if !seen.insert(node) {
            return Err(Error::audit("cyclic history"));
        }
        let (row, previous) = backend.frame(node).await?;
        parent = row.parent_node;
        frame = previous;
    }
    let mut rows = Vec::new();
    for (len, delta) in chain.into_iter().rev() {
        patch(&mut rows, len, delta)?;
    }
    Ok(rows)
}
