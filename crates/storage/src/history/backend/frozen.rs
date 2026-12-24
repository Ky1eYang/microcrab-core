//! Frozen checkpoints refer to immutable, scoped inbox admissions. Live delivery
//! may clear the carrier pointer. The input digest still names the original
//! content until the entire Session (including its history) is purged.
use super::{RuntimeJournalBackend, CarrierPayload, Error, decode_and_verify_receipt, map_store_error};
use microcrab_session::state::communication::inbox::{
    DeliveryStatus, DurableInbox, OrderedInboxWitness, extend_admission_digest,
};
use crate::{
    history::InboxBatch,
    ir::{Digest32, InboxHeadEntry, InboxMessageEntry, InboxPort, InboxStatus},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenInbox {
    agent: String,
    admissions: usize,
    consumed: usize,
    digest: Digest32,
}

// A cache of prefix hashes, never payloads or live inbox snapshots. Older
// prefixes remain usable while an admission races an earlier history capture.
#[derive(Default)]
pub(super) struct AdmissionIndex {
    agent: String,
    revision: u64,
    high_water: u64,
    roots: Vec<Digest32>,
    // A complete import or cold live read can contain already-consumed rows
    // that were never stored as queued here. Do not promise their old bodies.
    required_consumed: usize,
}

impl AdmissionIndex {
    // Compute only new roots before submitting the CAS. Never approve a prefix
    // from a failed or cancelled write. A discontinuity causes a cold refresh.
    pub(super) fn prepare(
        current: Option<&Self>,
        batch: &InboxBatch,
    ) -> Result<Option<Self>, Error> {
        let agent = batch.agent_id.as_str();
        let mut next = Self {
            agent: agent.to_owned(),
            revision: batch.next_revision,
            high_water: batch.next_ordinal,
            ..Self::default()
        };
        let (mut ordinal, mut root) = if batch.complete || batch.expected_revision == Some(0) {
            (0, [0; 32])
        } else if let Some(index) = current
            && index.agent == agent
            && batch.expected_revision == Some(index.revision)
        {
            (
                index.high_water,
                index.roots.last().map_or([0; 32], |d| d.0),
            )
        } else {
            return Ok(None);
        };
        for change in &batch.changes {
            let row = &change.receipt;
            if !batch.complete && row.receipt.status == DeliveryStatus::Consumed {
                continue;
            }
            if row.receipt.ordinal <= ordinal {
                // The complete API also accepts reordered rows, and a delta
                // may mention a previously admitted key. Refresh from storage.
                return Ok(None);
            }
            ordinal = row.receipt.ordinal;
            root = extend_admission_digest(root, row)?;
            next.roots.push(Digest32(root));
            if row.receipt.status == DeliveryStatus::Consumed {
                next.required_consumed = next.roots.len();
            }
        }
        Ok(Some(next))
    }

    pub(super) fn publish(current: &mut Option<Self>, next: Option<Self>, replace: bool) {
        match (current.as_mut(), next) {
            (Some(index), Some(next)) if !replace => {
                index.roots.extend(next.roots);
                index.revision = next.revision;
                index.high_water = next.high_water;
            }
            (_, next) => *current = next,
        }
    }

    fn matches(&self, agent: &str, seal: OrderedInboxWitness) -> bool {
        self.agent == agent
            && seal.consumed >= self.required_consumed.min(seal.admissions)
            && seal.admissions > 0
            && self.roots.get(seal.admissions - 1) == Some(&Digest32(seal.digest))
    }
}

impl RuntimeJournalBackend {
    pub(super) async fn freeze_inbox(
        &self,
        agent: &str,
        inbox: &DurableInbox,
        previous: Option<&FrozenInbox>,
    ) -> Result<Option<FrozenInbox>, Error> {
        if inbox.receipts.is_empty() {
            return Ok(None);
        }
        let seal = inbox.ordered_witness()?;
        {
            let cached = self.admissions.lock().await;
            if cached.as_ref().is_some_and(|i| i.agent != agent) {
                return Err(Error::config("communication sidecar identity mismatch"));
            }
            if seal.is_none() && cached.is_some() {
                return Ok(None);
            }
        }
        let Some(seal) = seal else {
            // Explicit imports remain subject to the same sidecar scope check.
            let scope = self.owner_scope()?;
            if let Some(head) =
                InboxPort::get_head(self.storage.as_ref(), &scope, &self.session_id)
                    .await
                    .map_err(map_store_error)?
                && (head.owner != self.owner
                    || head.session_id != self.session_id
                    || head.agent != agent)
            {
                return Err(Error::config("communication sidecar identity mismatch"));
            }
            return Ok(None);
        };
        let frozen = FrozenInbox {
            agent: agent.to_owned(),
            admissions: seal.admissions,
            consumed: seal.consumed,
            digest: Digest32(seal.digest),
        };
        // A restored parent proves all bodies for its queued suffix. A live
        // acknowledgement since then must not change the representation of
        // that same checkpoint or force a re-publication of the whole queue.
        if previous.is_some_and(|p| {
            p.agent == agent
                && p.admissions == frozen.admissions
                && p.digest == frozen.digest
                && p.consumed <= frozen.consumed
        }) {
            return Ok(Some(frozen));
        }
        let needs_refresh = self
            .admissions
            .lock()
            .await
            .as_ref()
            .is_none_or(|index| index.roots.len() < seal.admissions);
        if needs_refresh {
            self.read_live_inbox(agent).await?;
        }
        let index = self.admissions.lock().await;
        if index.as_ref().is_some_and(|i| i.agent != agent) {
            return Err(Error::config("communication sidecar identity mismatch"));
        }
        // Independent imported checkpoints retain their own exact data.
        Ok(index
            .as_ref()
            .is_some_and(|i| i.matches(agent, seal))
            .then_some(frozen))
    }

    pub(super) async fn read_admissions(
        &self,
        agent: &str,
    ) -> Result<Option<(InboxHeadEntry, Vec<InboxMessageEntry>)>, Error> {
        let scope = self.owner_scope()?;
        let backend = self.storage.as_ref();
        for _ in 0..8 {
            let before = InboxPort::get_head(backend, &scope, &self.session_id)
                .await
                .map_err(map_store_error)?;
            let rows = backend
                .list_inbox_messages(&scope, &self.session_id, agent, None)
                .await
                .map_err(map_store_error)?;
            let after = InboxPort::get_head(backend, &scope, &self.session_id)
                .await
                .map_err(map_store_error)?;
            if before != after {
                continue;
            }
            let Some(head) = after else {
                return if rows.is_empty() {
                    Ok(None)
                } else {
                    Err(Error::audit("missing inbox head for existing messages"))
                };
            };
            if head.owner != self.owner || head.session_id != self.session_id || head.agent != agent
            {
                return Err(Error::config("communication sidecar identity mismatch"));
            }
            return Ok(Some((head, rows)));
        }
        Err(Error::protocol("inbox changed concurrently during read"))
    }

    pub(super) async fn read_live_inbox(&self, agent: &str) -> Result<Option<DurableInbox>, Error> {
        let mut cache = self.admissions.lock().await;
        let Some((head, rows)) = self.read_admissions(agent).await? else {
            *cache = None;
            return Ok(None);
        };
        let high_water = head
            .next_ordinal
            .checked_sub(1)
            .ok_or_else(|| Error::audit("invalid inbox next_ordinal"))?;
        let (inbox, index) = self
            .hydrate_admissions(agent, rows, head.rev, high_water, None)
            .await?;
        *cache = Some(index);
        Ok(Some(inbox))
    }

    pub(super) async fn thaw_inbox(
        &self,
        agent: &str,
        shell: &DurableInbox,
        frozen: &FrozenInbox,
    ) -> Result<DurableInbox, Error> {
        if agent != frozen.agent || frozen.admissions == 0 || frozen.consumed > frozen.admissions {
            return Err(Error::audit("invalid frozen inbox identity or bounds"));
        }
        // Only the selected checkpoint needs hydration. New admissions may
        // follow this prefix. No current delivery status defines its past.
        let rows = self
            .storage
            .list_inbox_messages(
                &self.owner_scope()?,
                &self.session_id,
                agent,
                Some(frozen.admissions),
            )
            .await
            .map_err(map_store_error)?;
        if rows.len() != frozen.admissions {
            return Err(Error::audit("incomplete frozen inbox admissions"));
        }
        let (inbox, index) = self
            .hydrate_admissions(
                agent,
                rows,
                shell.revision,
                shell.next_ordinal,
                Some(frozen.consumed),
            )
            .await?;
        if index.roots.last() != Some(&frozen.digest) {
            return Err(Error::audit("frozen inbox admission digest mismatch"));
        }
        Ok(inbox)
    }

    pub(super) async fn hydrate_admissions(
        &self,
        agent: &str,
        rows: Vec<InboxMessageEntry>,
        revision: u64,
        high_water: u64,
        frozen_consumed: Option<usize>,
    ) -> Result<(DurableInbox, AdmissionIndex), Error> {
        let mut index = AdmissionIndex {
            agent: agent.to_owned(),
            revision,
            high_water,
            roots: Vec::with_capacity(rows.len()),
            required_consumed: 0,
        };
        let mut receipts = Vec::with_capacity(rows.len());
        let mut pending = Vec::new();
        let mut payloads = HashMap::<Digest32, CarrierPayload>::new();
        let mut ordinal = 0;
        let mut root = [0; 32];
        for (i, row) in rows.into_iter().enumerate() {
            if row.owner != self.owner
                || row.session_id != self.session_id
                || row.receipt_seq != i as u64 + 1
                || row.ordinal <= ordinal
                || row.ordinal > high_water
                || (row.status == InboxStatus::Queued && row.carrier != Some(row.input_hash))
                || (row.status == InboxStatus::Consumed && row.carrier.is_some())
            {
                return Err(Error::audit("corrupt ordered inbox admission"));
            }
            ordinal = row.ordinal;
            let mut receipt = decode_and_verify_receipt(&row, agent)?;
            root = extend_admission_digest(root, &receipt)?;
            index.roots.push(Digest32(root));
            if row.status == InboxStatus::Consumed {
                index.required_consumed = i + 1;
            }
            if let Some(n) = frozen_consumed {
                receipt.receipt.status = if i < n {
                    DeliveryStatus::Consumed
                } else {
                    DeliveryStatus::Queued
                };
            }
            if receipt.receipt.status == DeliveryStatus::Queued {
                let digest = row.input_hash;
                let payload = if let Some(cached) = payloads.get(&digest) {
                    cached.clone()
                } else {
                    let bytes = self
                        .storage
                        .get_bytes(&self.domain(), digest)
                        .await
                        .map_err(map_store_error)?
                        .ok_or_else(|| Error::audit("missing queued inbox carrier"))?;
                    if Digest32::of_bytes(&bytes) != digest {
                        return Err(Error::audit("corrupt queued inbox carrier"));
                    }
                    let decoded: CarrierPayload = serde_json::from_slice(&bytes)?;
                    payloads.insert(digest, decoded.clone());
                    decoded
                };
                pending.push(payload.into_carrier(row.message_op, row.ordinal));
            }
            receipts.push(receipt);
        }
        let inbox = DurableInbox {
            revision,
            next_ordinal: high_water,
            receipts: receipts.into(),
            pending: pending.into(),
        };
        inbox.validate()?;
        Ok((inbox, index))
    }
}
