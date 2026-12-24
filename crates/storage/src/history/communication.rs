//! Mutable communication receipts are independent from immutable conversation travel.
use super::*;
use microcrab_session::state::communication::{
    AgentId,
    inbox::{AcceptedCarrier, DeliveryStatus, DurableInbox, OperationReceipt},
};
use serde::{Deserialize, Serialize};

/// One immutable receipt admission or queued->consumed transition in an atomic batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxReceiptChange {
    pub receipt: OperationReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<AcceptedCarrier>,
}

/// Typed atomic inbox batch transmitted across `HistoryBackend`.
///
/// When `complete` is `false`, `changes` is an incremental delta applied on top
/// of `expected_revision`. When `complete` is `true`, `changes` covers the full
/// validated receipt set and the adapter validates completeness + successor rules
/// against durable state in one transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxBatch {
    pub session_id: String,
    pub agent_id: AgentId,
    pub expected_revision: Option<u64>,
    pub next_revision: u64,
    pub next_ordinal: u64,
    pub complete: bool,
    pub changes: Vec<InboxReceiptChange>,
}

impl InboxBatch {
    pub(super) fn from_diff(
        previous: Option<&StoredInbox>,
        next: &StoredInbox,
    ) -> Result<Option<Self>, Error> {
        if let Some(prev) = previous {
            if prev.session_id == next.session_id && prev.agent_id == next.agent_id {
                if !next.check_next(Some(prev))? {
                    return Ok(None);
                }
                let prev_by_op: std::collections::HashMap<&str, &OperationReceipt> = prev
                    .inbox
                    .receipts
                    .iter()
                    .map(|row| (row.receipt.operation_id.as_str(), row))
                    .collect();
                let pending_by_op: std::collections::HashMap<&str, &AcceptedCarrier> = next
                    .inbox
                    .pending
                    .iter()
                    .map(|row| (row.operation_id.as_str(), row))
                    .collect();
                let mut changes = Vec::new();
                for receipt in &next.inbox.receipts {
                    let op = receipt.receipt.operation_id.as_str();
                    let unchanged = prev_by_op
                        .get(op)
                        .is_some_and(|prior| prior.receipt.status == receipt.receipt.status);
                    if unchanged {
                        continue;
                    }
                    let carrier = if receipt.receipt.status == DeliveryStatus::Queued {
                        pending_by_op.get(op).copied().cloned()
                    } else {
                        None
                    };
                    changes.push(InboxReceiptChange {
                        receipt: receipt.clone(),
                        carrier,
                    });
                }
                return Ok(Some(Self {
                    session_id: next.session_id.clone(),
                    agent_id: next.agent_id.clone(),
                    expected_revision: Some(prev.inbox.revision),
                    next_revision: next.inbox.revision,
                    next_ordinal: next.inbox.next_ordinal,
                    complete: false,
                    changes,
                }));
            }
        }
        let pending_by_op: std::collections::HashMap<&str, &AcceptedCarrier> = next
            .inbox
            .pending
            .iter()
            .map(|row| (row.operation_id.as_str(), row))
            .collect();
        let changes = next
            .inbox
            .receipts
            .iter()
            .map(|receipt| {
                let carrier = if receipt.receipt.status == DeliveryStatus::Queued {
                    pending_by_op
                        .get(receipt.receipt.operation_id.as_str())
                        .copied()
                        .cloned()
                } else {
                    None
                };
                InboxReceiptChange {
                    receipt: receipt.clone(),
                    carrier,
                }
            })
            .collect();
        Ok(Some(Self {
            session_id: next.session_id.clone(),
            agent_id: next.agent_id.clone(),
            expected_revision: None,
            next_revision: next.inbox.revision,
            next_ordinal: next.inbox.next_ordinal,
            complete: true,
            changes,
        }))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StoredInbox {
    pub session_id: String,
    pub agent_id: AgentId,
    pub inbox: DurableInbox,
}
impl StoredInbox {
    pub fn validate(&self, session_id: &str, agent_id: &AgentId) -> Result<(), Error> {
        if self.session_id != session_id || &self.agent_id != agent_id {
            return Err(Error::config("communication sidecar identity mismatch"));
        }
        self.inbox.validate()
    }
    pub fn check_next(&self, previous: Option<&Self>) -> Result<bool, Error> {
        self.validate(&self.session_id, &self.agent_id)?;
        if let Some(prior) = previous {
            prior.validate(&self.session_id, &self.agent_id)?;
        }
        self.inbox
            .check_successor(previous.map(|prior| &prior.inbox))
    }
}

/// Project an inbox read against the selected checkpoint without opening a
/// writer. Carrier consumption can reach the checkpoint before the inbox ACK.
/// Only the exact admission may advance, and the stored revision stays intact.
pub fn inspect_inbox_bytes(bytes: &[u8], selected: &CreatorEnvelope) -> Result<DurableInbox, Error> {
    let communication = selected
        .recover
        .state
        .communication
        .as_ref()
        .ok_or_else(|| Error::config("selected checkpoint has no communication identity"))?;
    reconcile_inspected(
        serde_json::from_slice(bytes)?,
        &selected.session_id,
        &communication.identity.agent_id,
        Some(&selected.recover),
    )
}

fn reconcile_inspected(
    mut stored: StoredInbox,
    session_id: &str,
    agent_id: &AgentId,
    recover: Option<&Recover>,
) -> Result<DurableInbox, Error> {
    stored.validate(session_id, agent_id)?;
    if let Some(communication) = recover.and_then(|value| value.state.communication.as_ref()) {
        if &communication.identity.agent_id != agent_id {
            return Err(Error::config(
                "selected Recover communication identity mismatch",
            ));
        }
        let by_op: std::collections::HashMap<String, usize> = stored
            .inbox
            .receipts
            .iter()
            .enumerate()
            .map(|(index, row)| (row.receipt.operation_id.clone(), index))
            .collect();
        for selected in &communication.inbox.receipts {
            if selected.receipt.status
                == microcrab_session::state::communication::inbox::DeliveryStatus::Consumed
                && let Some(&idx) = by_op.get(selected.receipt.operation_id.as_str())
            {
                let receipt = &mut stored.inbox.receipts[idx];
                if !receipt.same_admission(selected) {
                    return Err(Error::config(
                        "durable carrier consumption witness mismatch",
                    ));
                }
                receipt.receipt.status = selected.receipt.status.clone();
            }
        }
        let queued_ops: std::collections::HashSet<&str> = stored
            .inbox
            .receipts
            .iter()
            .filter(|row| {
                row.receipt.status
                    == microcrab_session::state::communication::inbox::DeliveryStatus::Queued
            })
            .map(|row| row.receipt.operation_id.as_str())
            .collect();
        stored
            .inbox
            .pending
            .retain(|entry| queued_ops.contains(entry.operation_id.as_str()));
    }
    stored.inbox.validate()?;
    Ok(stored.inbox)
}
impl CreatorJournal {
    pub(super) async fn store_inbox(
        &self,
        agent_id: &AgentId,
        inbox: DurableInbox,
    ) -> Result<(), Error> {
        let stored = StoredInbox {
            session_id: self.session_id.clone(),
            agent_id: agent_id.clone(),
            inbox,
        };
        stored.validate(&self.session_id, agent_id)?;
        let previous = self.inbox_cache.lock().await.clone();
        let batch = match InboxBatch::from_diff(previous.as_ref(), &stored) {
            Ok(None) => {
                // Never return cache-only success without confirming the durable
                // head has not moved ahead of the cached revision.
                if let Some((dur_rev, dur_ord)) =
                    self.backend.inbox_head_rev(agent_id.as_str()).await?
                    && (dur_rev != stored.inbox.revision
                        || dur_ord != stored.inbox.next_ordinal)
                {
                    *self.inbox_cache.lock().await = None;
                    return Err(Error::StateObservationConflict);
                }
                return Ok(());
            }
            Ok(Some(batch)) => batch,
            Err(diff_err) => {
                // A stale local cache can reject an exact retry of the current
                // durable revision before reaching the backend. Perform a read-only
                // observation so cached and fresh handles always agree.
                if let Ok(Some(bytes)) = self.backend.read_inbox_bytes(agent_id.as_str()).await
                    && let Ok(observed) = serde_json::from_slice::<StoredInbox>(&bytes)
                    && observed.session_id == stored.session_id
                    && observed.agent_id == stored.agent_id
                    && observed.inbox == stored.inbox
                {
                    *self.inbox_cache.lock().await = Some(observed);
                    return Ok(());
                }
                *self.inbox_cache.lock().await = None;
                return Err(diff_err);
            }
        };
        let res = self.backend.apply_inbox_batch(&batch).await;
        match res {
            Ok(()) => {
                *self.inbox_cache.lock().await = Some(stored);
                Ok(())
            }
            Err(err) => {
                // Strictly read-only observation on conflict so a stale predecessor
                // submitting the exact current committed outcome succeeds identically
                // to a fresh handle. Never accepts an older historical revision.
                if !batch.complete
                    && let Ok(Some(bytes)) = self.backend.read_inbox_bytes(agent_id.as_str()).await
                    && let Ok(observed) = serde_json::from_slice::<StoredInbox>(&bytes)
                    && observed.session_id == stored.session_id
                    && observed.agent_id == stored.agent_id
                    && observed.inbox == stored.inbox
                {
                    *self.inbox_cache.lock().await = Some(observed);
                    return Ok(());
                }
                *self.inbox_cache.lock().await = None;
                Err(err)
            }
        }
    }
    pub(super) async fn store_inbox_delta(
        &self,
        agent_id: &AgentId,
        delta: microcrab_session::state::communication::inbox::InboxDelta,
    ) -> Result<(), Error> {
        delta.validate()?;
        let batch = InboxBatch {
            session_id: self.session_id.clone(),
            agent_id: agent_id.clone(),
            expected_revision: Some(delta.expected_revision),
            next_revision: delta.next_revision,
            next_ordinal: delta.next_ordinal,
            complete: false,
            changes: delta
                .changes
                .into_iter()
                .map(|c| InboxReceiptChange {
                    receipt: c.receipt,
                    carrier: c.carrier,
                })
                .collect(),
        };
        let res = self.backend.apply_inbox_batch(&batch).await;
        // Invalidate local full-snapshot cache so subsequent full-snapshot
        // callers never observe a stale pre-delta revision.
        *self.inbox_cache.lock().await = None;
        res
    }

    pub(super) async fn read_inbox_op(
        &self,
        agent_id: &AgentId,
        operation_id: &str,
    ) -> Result<Option<OperationReceipt>, Error> {
        if operation_id.is_empty()
            || operation_id.len() > 128
            || operation_id.chars().any(|character| character.is_control())
        {
            return Err(Error::config(
                "carrier operation id must contain 1..128 non-control bytes",
            ));
        }
        let Some(bytes) = self.backend.load_inbox_op(agent_id.as_str(), operation_id).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    pub(super) async fn read_inbox(
        &self,
        agent_id: &AgentId,
    ) -> Result<Option<DurableInbox>, Error> {
        let stored = self
            .backend
            .read_inbox_bytes(agent_id.as_str())
            .await?
            .map(|b| serde_json::from_slice::<StoredInbox>(&b))
            .transpose()?;
        let validated = stored
            .map(|stored| {
                stored.validate(&self.session_id, agent_id)?;
                Ok::<_, Error>(stored)
            })
            .transpose()?;
        *self.inbox_cache.lock().await = validated.clone();
        Ok(validated.map(|stored| stored.inbox))
    }
}

#[cfg(test)]
mod tests;
