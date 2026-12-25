//! A checkpoint records the changed suffix. The immutable parent covers the
//! retained prefix. Mutations share the same transaction as the head pointer.
use super::frozen::FrozenInbox;
use super::*;
use crate::bodies::{self, Segments};
use microcrab_session::context::{ContentItem, HistoricalTools, SnapshotCallIds, SnapshotItems};
use microcrab_session::state::communication::inbox::{
    AcceptedCarrier, DurableInbox, OperationReceipt,
};
use std::collections::{BTreeSet, HashSet};

mod metadata;
mod observation;
use metadata::Metadata;
pub use observation::{SelectedInbox, read_selected_inbox};
#[cfg(test)]
mod tests;

#[derive(Default)]
struct Prefix {
    items: SnapshotItems,
    calls: SnapshotCallIds,
    retired: SnapshotCallIds,
    catalogs: HistoricalTools,
    inbox: DurableInbox,
    frozen_inbox: Option<FrozenInbox>,
}

pub(super) struct CachedHead {
    node: Digest32,
    prefix: Prefix,
    metadata: Metadata,
    replay_nodes: u64,
    replay_bytes: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingRef {
    operation_id: String,
    ordinal: u64,
    payload: Digest32,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ItemRef {
    Raw(Digest32),
    Segmented(Digest32),
}

impl ItemRef {
    fn store(item: &ContentItem, segments: &mut Segments) -> Result<Self, Error> {
        let raw = serde_json::to_vec(item)?;
        Ok(match bodies::split(&raw, segments)? {
            Some(envelope) => Self::Segmented(segments.insert(envelope)?),
            None => Self::Raw(segments.insert(raw)?),
        })
    }

    pub(super) async fn read(
        self,
        storage: &dyn crate::ir::ContentPort,
        domain: &ContentDomain,
    ) -> Result<ContentItem, Error> {
        let digest = match self {
            Self::Raw(digest) | Self::Segmented(digest) => digest,
        };
        let bytes = storage
            .get_bytes(domain, digest)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::audit("missing checkpoint item"))?;
        if Digest32::of_bytes(&bytes) != digest {
            return Err(Error::audit("corrupt checkpoint item"));
        }
        let raw = match self {
            Self::Raw(_) => bytes,
            Self::Segmented(_) => bodies::hydrate(storage, domain, &bytes).await?,
        };
        Ok(serde_json::from_slice(&raw)?)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Frame {
    metadata: Metadata,
    keep: usize,
    items: Vec<ItemRef>,
    calls: Vec<String>,
    retired: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    catalogs: Option<Vec<(u64, Digest32)>>,
    reset: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frozen_inbox: Option<FrozenInbox>,
    receipts: Vec<(usize, OperationReceipt)>,
    receipt_len: usize,
    pending_upserts: Vec<PendingRef>,
    pending_removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_order: Option<Vec<String>>,
    mutations: Vec<AgentMutationRecord>,
}

fn call_additions(old: &SnapshotCallIds, new: &SnapshotCallIds) -> Option<Vec<String>> {
    new.additions_since(old).or_else(|| {
        old.is_subset(new)
            .then(|| new.difference(old).cloned().collect())
    })
}

fn apply_call_additions(calls: &mut SnapshotCallIds, delta: Vec<String>) -> Result<(), Error> {
    if delta.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(Error::audit(
            "unordered or duplicate checkpoint call identities",
        ));
    }
    for id in delta {
        if !calls.insert(id) {
            return Err(Error::audit("checkpoint repeats a retained call identity"));
        }
    }
    Ok(())
}

fn item_delta<'a>(
    old: &'a SnapshotItems,
    new: &'a SnapshotItems,
) -> Result<(usize, &'a [ContentItem]), Error> {
    let (base, prior, next) = new
        .shared_tails(old)
        .unwrap_or_else(|| (0, old.as_slice(), new.as_slice()));
    let mut retained = 0;
    for (a, b) in prior.iter().zip(next) {
        // JSON object equality ignores key order. Frozen provider metadata may
        // contain ordered objects, so the exact encoded bytes must also match.
        if a != b || serde_json::to_vec(a)? != serde_json::to_vec(b)? {
            break;
        }
        retained += 1;
    }
    Ok((base + retained, &next[retained..]))
}

fn changes<T: PartialEq + Clone>(old: &[T], new: &[T]) -> Vec<(usize, T)> {
    if new.len() >= old.len() && new[..old.len()] == *old {
        return new[old.len()..]
            .iter()
            .enumerate()
            .map(|(off, v)| (old.len() + off, v.clone()))
            .collect();
    }
    new.iter()
        .enumerate()
        .filter(|(i, v)| old.get(*i) != Some(*v))
        .map(|(i, v)| (i, v.clone()))
        .collect()
}

fn pending_delta(
    old: &[AcceptedCarrier],
    new: &[AcceptedCarrier],
) -> (Vec<AcceptedCarrier>, Vec<String>, Option<Vec<String>>) {
    // Common O(1)-alloc fast path: single carrier appended to the tail.
    if new.len() == old.len() + 1 && new[..old.len()] == *old {
        return (vec![new[old.len()].clone()], Vec::new(), None);
    }
    if new.len() == old.len() && new == old {
        return (Vec::new(), Vec::new(), None);
    }
    // Common O(Q)-time, O(1)-alloc fast path: single carrier consumed (e.g. head pop).
    if old.len() == new.len() + 1 {
        let mut mismatch = None;
        let mut oi = 0;
        let mut ni = 0;
        let mut ok = true;
        while oi < old.len() && ni < new.len() {
            if old[oi] == new[ni] {
                oi += 1;
                ni += 1;
            } else if mismatch.is_none() {
                mismatch = Some(oi);
                oi += 1;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            let idx = mismatch.unwrap_or(old.len() - 1);
            return (Vec::new(), vec![old[idx].operation_id.clone()], None);
        }
    }
    let old_map: std::collections::HashMap<&str, &AcceptedCarrier> =
        old.iter().map(|c| (c.operation_id.as_str(), c)).collect();
    let new_ids: HashSet<&str> = new.iter().map(|c| c.operation_id.as_str()).collect();
    let upserts: Vec<AcceptedCarrier> = new
        .iter()
        .filter(|c| old_map.get(c.operation_id.as_str()) != Some(c))
        .cloned()
        .collect();
    let removed: Vec<String> = old
        .iter()
        .filter(|c| !new_ids.contains(c.operation_id.as_str()))
        .map(|c| c.operation_id.clone())
        .collect();
    // Simulate natural order (remove deleted, replace in place, append new).
    // Only persist an explicit order vector when an entry actually reorders.
    let removed_set: HashSet<&str> = removed.iter().map(String::as_str).collect();
    let mut predicted: Vec<&str> = old
        .iter()
        .map(|c| c.operation_id.as_str())
        .filter(|id| !removed_set.contains(*id))
        .collect();
    let mut present: HashSet<&str> = predicted.iter().copied().collect();
    for item in &upserts {
        if present.insert(item.operation_id.as_str()) {
            predicted.push(item.operation_id.as_str());
        }
    }
    let natural = predicted.len() == new.len()
        && predicted
            .iter()
            .zip(new.iter())
            .all(|(a, b)| *a == b.operation_id.as_str());
    let order = (!natural).then(|| new.iter().map(|c| c.operation_id.clone()).collect());
    (upserts, removed, order)
}

fn apply_pending_delta(
    rows: &mut Vec<AcceptedCarrier>,
    upserts: Vec<AcceptedCarrier>,
    removed: Vec<String>,
    order: Option<Vec<String>>,
) -> Result<(), Error> {
    let mut changed = HashSet::with_capacity(removed.len() + upserts.len());
    for id in removed
        .iter()
        .chain(upserts.iter().map(|item| &item.operation_id))
    {
        if !changed.insert(id) {
            return Err(Error::audit("duplicate checkpoint carrier operation"));
        }
    }
    if !removed.is_empty() {
        let before = rows.len();
        let remove_set: HashSet<String> = removed.into_iter().collect();
        rows.retain(|c| !remove_set.contains(&c.operation_id));
        if before - rows.len() != remove_set.len() {
            return Err(Error::audit("checkpoint removed an absent carrier"));
        }
    }
    if !upserts.is_empty() {
        let mut index: std::collections::HashMap<String, usize> = rows
            .iter()
            .enumerate()
            .map(|(i, c)| (c.operation_id.clone(), i))
            .collect();
        for item in upserts {
            if let Some(&pos) = index.get(&item.operation_id) {
                rows[pos] = item;
            } else {
                index.insert(item.operation_id.clone(), rows.len());
                rows.push(item);
            }
        }
    }
    if let Some(order) = order {
        let mut by_id: std::collections::HashMap<String, AcceptedCarrier> = rows
            .drain(..)
            .map(|c| (c.operation_id.clone(), c))
            .collect();
        rows.reserve(order.len());
        for id in order {
            let entry = by_id
                .remove(&id)
                .ok_or_else(|| Error::audit("missing pending carrier referenced by checkpoint"))?;
            rows.push(entry);
        }
        if !by_id.is_empty() {
            return Err(Error::audit("unreferenced pending carrier in checkpoint"));
        }
    }
    Ok(())
}

fn patch<T>(rows: &mut Vec<T>, len: usize, delta: Vec<(usize, T)>) -> Result<(), Error> {
    if delta.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err(Error::audit(
            "unordered or duplicate checkpoint row position",
        ));
    }
    rows.truncate(len);
    for (i, v) in delta {
        if i == rows.len() {
            rows.push(v)
        } else if let Some(slot) = rows.get_mut(i) {
            *slot = v
        } else {
            return Err(Error::audit("invalid checkpoint row position"));
        }
    }
    if rows.len() != len {
        return Err(Error::audit("incomplete checkpoint rows"));
    }
    Ok(())
}

impl Prefix {
    fn extract(checkpoint: &mut CreatorEnvelope) -> Self {
        let ctx = &mut checkpoint.recover.context;
        let inbox = checkpoint
            .recover
            .state
            .communication
            .as_mut()
            .map(|comm| {
                let mut inbox = std::mem::take(&mut comm.inbox);
                comm.inbox.revision = inbox.revision;
                comm.inbox.next_ordinal = inbox.next_ordinal;
                std::mem::take(&mut inbox)
            })
            .unwrap_or_default();
        Self {
            items: std::mem::take(&mut ctx.items),
            calls: std::mem::take(&mut ctx.used_call_ids),
            retired: std::mem::take(&mut ctx.retired_call_ids),
            catalogs: std::mem::take(&mut ctx.historical_tools),
            inbox,
            frozen_inbox: None,
        }
    }

    pub(super) async fn restore(
        &self,
        backend: &RuntimeJournalBackend,
        mut value: CreatorEnvelope,
    ) -> Result<CreatorEnvelope, Error> {
        let ctx = &mut value.recover.context;
        if !ctx.items.is_empty()
            || !ctx.used_call_ids.is_empty()
            || !ctx.retired_call_ids.is_empty()
            || !ctx.historical_tools.is_empty()
        {
            return Err(Error::audit(
                "checkpoint metadata duplicates extracted Context data",
            ));
        }
        // The frame loader verified each item against its content-addressed digest
        // before constructing this Prefix. Preserve that trusted restore provenance
        // without copying the complete history again.
        ctx.items = self.items.verified_restore_clone();
        ctx.used_call_ids.clone_from(&self.calls);
        ctx.retired_call_ids.clone_from(&self.retired);
        ctx.historical_tools.clone_from(&self.catalogs);
        if let Some(comm) = value.recover.state.communication.as_mut() {
            if !comm.inbox.pending.is_empty() || !comm.inbox.receipts.is_empty() {
                return Err(Error::audit(
                    "checkpoint metadata duplicates extracted inbox data",
                ));
            }
            if let Some(frozen) = &self.frozen_inbox {
                comm.inbox = backend
                    .thaw_inbox(comm.identity.agent_id.as_str(), &comm.inbox, frozen)
                    .await?;
            } else {
                comm.inbox.pending.clone_from(&self.inbox.pending);
                comm.inbox.receipts.clone_from(&self.inbox.receipts);
            }
        } else if self.frozen_inbox.is_some()
            || !self.inbox.pending.is_empty()
            || !self.inbox.receipts.is_empty()
        {
            return Err(Error::audit("checkpoint inbox has no communication state"));
        }
        value.validate()?;
        Ok(value)
    }
}

/// An observation or close flush may reuse an existing navigation boundary
/// only when all other metadata and every extracted fact are unchanged.
fn unchanged_metadata(
    prior: &[u8],
    current: &[u8],
    checkpoint: &mut CreatorEnvelope,
) -> Result<bool, Error> {
    if prior == current {
        return Ok(true);
    }
    if checkpoint.navigation_boundary != Some(microcrab_session::NavigationBoundary::Internal) {
        return Ok(false);
    }
    #[derive(Deserialize)]
    struct Boundary {
        navigation_boundary: Option<microcrab_session::NavigationBoundary>,
    }
    let boundary: Boundary = serde_json::from_slice(prior)?;
    let requested = std::mem::replace(
        &mut checkpoint.navigation_boundary,
        boundary.navigation_boundary,
    );
    let candidate = serde_json::to_vec(checkpoint);
    checkpoint.navigation_boundary = requested;
    Ok(candidate? == prior)
}

impl RuntimeJournalBackend {
    /// Verify the same immutable frame as restore without reconstructing Context
    /// items or dereferencing the frame's unrelated metadata bodies.
    pub(super) async fn navigation_link(
        &self,
        node: Digest32,
    ) -> Result<
        (
            Option<Digest32>,
            Option<microcrab_session::NavigationBoundary>,
        ),
        Error,
    > {
        #[derive(Deserialize)]
        struct NavHeader {
            navigation_boundary: Option<microcrab_session::NavigationBoundary>,
        }
        let (row, frame) = self.frame(node).await?;
        let header: NavHeader = serde_json::from_str(&frame.metadata.shell)?;
        Ok((row.parent_node, header.navigation_boundary))
    }

    pub(super) async fn ancestry_link(
        &self,
        node: Digest32,
    ) -> Result<(Option<Digest32>, Option<Digest32>), Error> {
        #[derive(Deserialize)]
        struct Attribution {
            session_id: String,
            request_head: Option<String>,
        }
        let (row, frame) = self.frame(node).await?;
        let attribution: Attribution = serde_json::from_str(&frame.metadata.shell)?;
        let request = attribution
            .request_head
            .as_deref()
            .map(Self::parse_digest)
            .transpose()?;
        if row.owner != self.owner
            || row.session_id != self.session_id
            || attribution.session_id != self.session_id
            || request != row.request_head
        {
            return Err(Error::audit("checkpoint attribution mismatch"));
        }
        Ok((row.parent_node, request))
    }

    pub(super) async fn frame(&self, node: Digest32) -> Result<(HistoryNodeEntry, Frame), Error> {
        let row = self
            .storage
            .get_node(&self.owner_scope()?, &self.session_id, node)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::protocol("missing history node"))?;
        let bytes = self
            .storage
            .get_bytes(&self.domain(), row.payload)
            .await
            .map_err(map_store_error)?
            .ok_or_else(|| Error::audit("missing checkpoint delta"))?;
        if row.node != node
            || row.payload != Digest32::of_bytes(&bytes)
            || node != Digest32::of_bytes(&serde_json::to_vec(&(row.parent_node, row.payload))?)
        {
            return Err(Error::audit("checkpoint identity mismatch"));
        }
        let frame = serde_json::from_slice(&bytes)?;
        Ok((row, frame))
    }

    pub(crate) async fn load_point(&self, node: Digest32) -> Result<RestorePoint, Error> {
        Box::pin(self.load_point_inner(node)).await
    }

    async fn load_point_inner(&self, node: Digest32) -> Result<RestorePoint, Error> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut current = node;
        let mut cached = self.cached.lock().await;
        while cached.as_ref().is_none_or(|c| c.node != current) {
            if !seen.insert(current) {
                return Err(Error::audit("cyclic history"));
            }
            let (row, frame) = self.frame(current).await?;
            let parent = row.parent_node;
            let reset = frame.reset;
            chain.push((row, frame));
            if reset {
                break;
            }
            current = parent.ok_or_else(|| Error::audit("missing checkpoint predecessor"))?;
        }
        let mut carrier_cache = std::collections::HashMap::<Digest32, CarrierPayload>::new();
        let mut target_row: Option<HistoryNodeEntry> = None;
        for (row, frame) in chain.into_iter().rev() {
            let mut prefix = if frame.reset {
                Prefix::default()
            } else {
                cached
                    .take()
                    .ok_or_else(|| Error::audit("missing restore baseline"))?
                    .prefix
            };
            if frame.keep > prefix.items.len() {
                return Err(Error::audit("checkpoint prefix out of bounds"));
            }
            prefix.items.truncate(frame.keep);
            for item in frame.items {
                prefix
                    .items
                    .push(item.read(self.storage.as_ref(), &self.domain()).await?);
            }
            // A sealed prefix supersedes any explicit rows. A subsequent
            // independent snapshot starts its explicit delta at empty.
            if frame.frozen_inbox.is_some() {
                if frame.receipt_len != 0
                    || !frame.receipts.is_empty()
                    || !frame.pending_upserts.is_empty()
                    || !frame.pending_removed.is_empty()
                    || frame.pending_order.is_some()
                {
                    return Err(Error::audit("checkpoint has two inbox representations"));
                }
                prefix.inbox = DurableInbox::default();
            }
            prefix.frozen_inbox = frame.frozen_inbox;
            let mut hydrated_upserts = Vec::with_capacity(frame.pending_upserts.len());
            for pref in frame.pending_upserts {
                let payload = if let Some(hit) = carrier_cache.get(&pref.payload) {
                    hit.clone()
                } else {
                    let bytes = self
                        .storage
                        .get_bytes(&self.domain(), pref.payload)
                        .await
                        .map_err(map_store_error)?
                        .ok_or_else(|| Error::audit("missing checkpoint carrier payload"))?;
                    if Digest32::of_bytes(&bytes) != pref.payload {
                        return Err(Error::audit("corrupt checkpoint carrier payload"));
                    }
                    let decoded: CarrierPayload = serde_json::from_slice(&bytes)?;
                    carrier_cache.insert(pref.payload, decoded.clone());
                    decoded
                };
                hydrated_upserts.push(payload.into_carrier(pref.operation_id, pref.ordinal));
            }
            apply_call_additions(&mut prefix.calls, frame.calls)?;
            apply_call_additions(&mut prefix.retired, frame.retired)?;
            if let Some(catalogs) = frame.catalogs {
                if catalogs.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
                    return Err(Error::audit("unordered or duplicate checkpoint tool epoch"));
                }
                let mut tools = HistoricalTools::default();
                for (epoch, digest) in catalogs {
                    let body = self
                        .storage
                        .get_bytes(&self.domain(), digest)
                        .await
                        .map_err(map_store_error)?
                        .ok_or_else(|| Error::audit("missing checkpoint tool catalog"))?;
                    if Digest32::of_bytes(&body) != digest {
                        return Err(Error::audit("corrupt checkpoint tool catalog"));
                    }
                    tools.insert(epoch, serde_json::from_slice(&body)?);
                }
                prefix.catalogs = tools;
            }
            patch(
                &mut prefix.inbox.receipts,
                frame.receipt_len,
                frame.receipts,
            )?;
            apply_pending_delta(
                &mut prefix.inbox.pending,
                hydrated_upserts,
                frame.pending_removed,
                frame.pending_order,
            )?;
            target_row = Some(row.clone());
            *cached = Some(CachedHead {
                node: row.node,
                prefix,
                metadata: frame.metadata,
                replay_nodes: row.replay_nodes,
                replay_bytes: row.replay_bytes,
            });
        }
        let head = cached
            .as_mut()
            .ok_or_else(|| Error::audit("missing checkpoint"))?;
        let envelope = head
            .metadata
            .decode(self.storage.as_ref(), &self.domain())
            .await?;
        let checkpoint = head.prefix.restore(self, envelope).await?;
        let row = match target_row {
            Some(r) if r.node == node => r,
            _ => self
                .storage
                .get_node(&self.owner_scope()?, &self.session_id, node)
                .await
                .map_err(map_store_error)?
                .ok_or_else(|| Error::audit("missing selected history node"))?,
        };
        if checkpoint.session_id != self.session_id
            || checkpoint.recover.state.epoch_id != row.epoch
        {
            return Err(Error::audit("checkpoint scope or epoch mismatch"));
        }
        Ok(RestorePoint {
            parent: row.parent_node.map(|id| id.to_hex()),
            cursor: JournalCursor {
                session_id: self.session_id.clone(),
                checkpoint_id: node.to_hex(),
                epoch: row.epoch,
            },
            checkpoint,
        })
    }

    pub async fn commit_with_mutations(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<JournalCursor, Error> {
        Box::pin(self.publish_inner(expected, checkpoint, mutations)).await
    }

    async fn publish_inner(
        &self,
        expected: Option<JournalCursor>,
        mut checkpoint: CreatorEnvelope,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<JournalCursor, Error> {
        checkpoint.validate()?;
        for item in &mutations {
            item.validate()?;
        }
        if checkpoint.session_id != self.session_id
            || expected
                .as_ref()
                .is_some_and(|c| c.session_id != self.session_id)
        {
            return Err(Error::protocol("checkpoint scope mismatch"));
        }
        let parent = expected
            .as_ref()
            .map(|c| Self::parse_digest(&c.checkpoint_id))
            .transpose()?;
        let (rev, selected) = self.current_head().await?;
        if selected != parent {
            return Err(Error::protocol("journal head conflict before commit"));
        }
        if let Some(d) = parent
            && self
                .cached
                .lock()
                .await
                .as_ref()
                .is_none_or(|h| h.node != d)
        {
            self.load_point(d).await?;
        }
        let mut cached = self.cached.lock().await;
        let prior = cached.as_ref().filter(|c| Some(c.node) == parent);
        let mut prefix = Prefix::extract(&mut checkpoint);
        let mut same_explicit_inbox = false;
        if let Some(comm) = &checkpoint.recover.state.communication {
            prefix.frozen_inbox = self
                .freeze_inbox(
                    comm.identity.agent_id.as_str(),
                    &prefix.inbox,
                    prior.and_then(|c| c.prefix.frozen_inbox.as_ref()),
                )
                .await?;
            if prefix.frozen_inbox.is_some() {
                // An imported checkpoint may subsequently acquire a matching
                // live sidecar. Its representation alone is not a state change.
                same_explicit_inbox = prior.is_some_and(|c| {
                    c.prefix.frozen_inbox.is_none()
                        && c.prefix.inbox.receipts == prefix.inbox.receipts
                        && c.prefix.inbox.pending == prefix.inbox.pending
                });
                // Release the real Session's COW vectors before admitting the
                // next message. The journal caches only the immutable witness.
                prefix.inbox = DurableInbox::default();
            }
        }
        let epoch = checkpoint.recover.state.epoch_id;
        let additions = prior
            .filter(|_| expected.as_ref().is_some_and(|c| c.epoch == epoch))
            .and_then(|c| {
                Some((
                    call_additions(&c.prefix.calls, &prefix.calls)?,
                    call_additions(&c.prefix.retired, &prefix.retired)?,
                ))
            });
        let reset = additions.is_none();
        let (calls, retired) = additions.unwrap_or_else(|| {
            (
                prefix.calls.iter().cloned().collect(),
                prefix.retired.iter().cloned().collect(),
            )
        });
        let empty = Prefix::default();
        let old = prior.filter(|_| !reset).map_or(&empty, |c| &c.prefix);
        let (keep, suffix) = item_delta(&old.items, &prefix.items)?;
        let mut segments = Segments::default();
        let metadata = Metadata::detach(
            &mut checkpoint,
            prior.filter(|_| !reset).map(|p| &p.metadata),
            &mut segments,
        )?;
        let items = suffix
            .iter()
            .map(|item| ItemRef::store(item, &mut segments))
            .collect::<Result<_, _>>()?;
        let catalogs = if old.catalogs.same_capture(&prefix.catalogs)
            || serde_json::to_vec(&old.catalogs)? == serde_json::to_vec(&prefix.catalogs)?
        {
            None
        } else {
            let mut catalog_refs = Vec::with_capacity(prefix.catalogs.len());
            for (epoch, tools) in prefix.catalogs.iter() {
                let raw = serde_json::to_vec(tools)?;
                let retained = prior
                    .and_then(|c| c.prefix.catalogs.get(epoch))
                    .map(serde_json::to_vec)
                    .transpose()?
                    .is_some_and(|previous| previous == raw);
                let digest = if retained {
                    Digest32::of_bytes(&raw)
                } else {
                    segments.insert(raw)?
                };
                catalog_refs.push((*epoch, digest));
            }
            Some(catalog_refs)
        };
        let old_inbox = if prefix.frozen_inbox.is_some() {
            &empty.inbox
        } else {
            &old.inbox
        };
        let (pending_carriers, pending_removed, pending_order) =
            pending_delta(&old_inbox.pending, &prefix.inbox.pending);
        let mut pending_upserts = Vec::with_capacity(pending_carriers.len());
        for carrier in &pending_carriers {
            let raw = serde_json::to_vec(&CarrierPayload::from_carrier(carrier))?;
            let digest = segments.insert(raw)?;
            pending_upserts.push(PendingRef {
                operation_id: carrier.operation_id.clone(),
                ordinal: carrier.ordinal,
                payload: digest,
            });
        }
        let segments = segments.into_bytes();
        let seg_bytes: u64 = segments.iter().map(|b| b.len() as u64).sum();
        let pending_unchanged =
            pending_upserts.is_empty() && pending_removed.is_empty() && pending_order.is_none();
        let frame = Frame {
            metadata,
            keep,
            reset,
            items,
            calls,
            retired,
            catalogs,
            frozen_inbox: prefix.frozen_inbox.clone(),
            receipts: changes(&old_inbox.receipts, &prefix.inbox.receipts),
            receipt_len: prefix.inbox.receipts.len(),
            pending_upserts,
            pending_removed,
            pending_order,
            mutations,
        };
        if !reset
            && keep == old.items.len()
            && frame.items.is_empty()
            && frame.calls.is_empty()
            && frame.retired.is_empty()
            && frame.catalogs.is_none()
            && frame.receipts.is_empty()
            && pending_unchanged
            && (same_explicit_inbox
                || (frame.frozen_inbox == old.frozen_inbox
                    && frame.receipt_len == old.inbox.receipts.len()))
            && frame.mutations.is_empty()
            && let (Some(previous), Some(cursor)) = (prior, expected.as_ref())
            && previous.metadata.refs == frame.metadata.refs
            && unchanged_metadata(
                previous.metadata.shell.as_bytes(),
                frame.metadata.shell.as_bytes(),
                &mut checkpoint,
            )?
        {
            return Ok(cursor.clone());
        }
        let payload_bytes = serde_json::to_vec(&frame)?;
        let payload = Digest32::of_bytes(&payload_bytes);
        let node = Digest32::of_bytes(&serde_json::to_vec(&(parent, payload))?);
        let node_bytes = (payload_bytes.len() as u64).saturating_add(seg_bytes);
        let (replay_nodes, replay_bytes) = if reset {
            (1u64, node_bytes)
        } else {
            let p = prior.unwrap();
            (
                p.replay_nodes.saturating_add(1),
                p.replay_bytes.saturating_add(node_bytes),
            )
        };
        let header = StoredNodeHeader {
            session_id: self.session_id.clone(),
            epoch,
            parent_hex: parent.map(|id| id.to_hex()),
            request_head: checkpoint.request_head.clone(),
            navigation_boundary: checkpoint.navigation_boundary,
        };
        let entry = HistoryNodeEntry {
            owner: self.owner.clone(),
            session_id: self.session_id.clone(),
            node,
            parent_node: parent,
            epoch,
            request_head: checkpoint
                .request_head
                .as_deref()
                .map(Self::parse_digest)
                .transpose()?,
            kind: if reset {
                HistoryNodeKind::EpochBaseline
            } else {
                HistoryNodeKind::SessionPatch
            },
            payload,
            header_bytes: serde_json::to_vec(&header)?,
            replay_nodes,
            replay_bytes,
        };
        self.storage
            .commit_history(HistoryCommit {
                owner: self.owner.clone(),
                session_id: self.session_id.clone(),
                commit_id: format!("commit:{rev}:{}", node.to_hex()),
                op_id: None,
                step: rev,
                input_hash: node,
                expected_rev: rev,
                expected_selected: selected,
                node: entry,
                payload_bytes,
                segments,
                action: "commit".into(),
                travel: None,
                redo_update: RedoUpdate::Clear,
            })
            .await
            .map_err(map_store_error)?;
        *cached = Some(CachedHead {
            node,
            prefix,
            metadata: frame.metadata,
            replay_nodes,
            replay_bytes,
        });
        Ok(JournalCursor {
            session_id: self.session_id.clone(),
            checkpoint_id: node.to_hex(),
            epoch,
        })
    }

    pub async fn collect_mutations(
        &self,
        descendant: &str,
        ancestor: &str,
        session: &str,
        barriers: &BTreeSet<String>,
    ) -> Result<(Vec<AgentMutationRecord>, bool), Error> {
        if session != self.session_id {
            return Err(Error::protocol("mutation scope mismatch"));
        }
        let mut current = Self::parse_digest(descendant)?;
        let end = Self::parse_digest(ancestor)?;
        let mut seen = HashSet::new();
        let mut crossed = false;
        let mut groups = Vec::new();
        while current != end {
            if !seen.insert(current) {
                return Err(Error::audit("mutation ancestry cycle"));
            }
            crossed |= barriers.contains(&current.to_hex());
            let (row, frame) = self.frame(current).await?;
            for item in &frame.mutations {
                item.validate()?;
            }
            groups.push(frame.mutations);
            current = row
                .parent_node
                .ok_or_else(|| Error::protocol("mutation target is not an ancestor"))?;
        }
        Ok((groups.into_iter().rev().flatten().collect(), crossed))
    }
}
