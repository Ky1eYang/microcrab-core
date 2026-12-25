//! An in-process certificate for the FIFO subset of valid inbox snapshots.
//! Deserialization and unrestricted Vec access always discard the certificate.
use super::{
    AcceptedCarrier, DeliveryStatus, DurableInbox, InboxChange, InboxDelta, OperationReceipt,
    ReceiptIndex,
};
use crate::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Weak};

/// Commitment to all admissions in increasing ordinal order. The first
/// `consumed` receipts are consumed and the remaining rows exactly match pending.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrderedInboxWitness {
    pub admissions: usize,
    pub consumed: usize,
    pub digest: [u8; 32],
}

/// Extend an ordered admission commitment starting with an all-zero digest.
/// Delivery status can change after a checkpoint. All other receipt fields,
/// including the authenticated dialogue binding, are immutable.
pub fn extend_admission_digest(
    prior: [u8; 32],
    receipt: &OperationReceipt,
) -> Result<[u8; 32], Error> {
    let mut normalized = receipt.clone();
    normalized.receipt.status = DeliveryStatus::Queued;
    let mut digest = Sha256::new();
    digest.update(b"microcrab/ordered-inbox-admission/v1\0");
    digest.update(prior);
    digest.update(serde_json::to_vec(&normalized)?);
    Ok(digest.finalize().into())
}

/// An unrestricted mutation detaches only the affected vector. Paired
/// certificates prevent a caller from splicing two individually certified
/// vectors with matching lengths from different inboxes.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InboxRows<T> {
    rows: Arc<Vec<T>>,
    #[serde(skip)]
    certificate: Option<Arc<Certificate>>,
}

impl<T> Default for InboxRows<T> {
    fn default() -> Self {
        Vec::new().into()
    }
}
impl<T> From<Vec<T>> for InboxRows<T> {
    fn from(rows: Vec<T>) -> Self {
        Self {
            rows: Arc::new(rows),
            certificate: None,
        }
    }
}
impl<T> FromIterator<T> for InboxRows<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Vec::from_iter(iter).into()
    }
}
impl<T: Clone> InboxRows<T> {
    pub fn into_vec(self) -> Vec<T> {
        Arc::unwrap_or_clone(self.rows)
    }
}
impl<T> std::ops::Deref for InboxRows<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}
impl<T: Clone> std::ops::DerefMut for InboxRows<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.certificate = None;
        Arc::make_mut(&mut self.rows)
    }
}
impl<T: Clone> IntoIterator for InboxRows<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}
impl<'a, T> IntoIterator for &'a InboxRows<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl<'a, T: Clone> IntoIterator for &'a mut InboxRows<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}
impl<T: std::fmt::Debug> std::fmt::Debug for InboxRows<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.rows, f)
    }
}
impl<T: PartialEq> PartialEq for InboxRows<T> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.rows, &other.rows) || self.rows == other.rows
    }
}
impl<T: Eq> Eq for InboxRows<T> {}

struct Certificate {
    witness: OrderedInboxWitness,
    next_ordinal: u64,
    consumed: Arc<ConsumedPrefix>,
}

// Unchanged by an enqueue. A weak link lets the next successful checkpoint
// remember only newly consumed receipts without retaining older snapshots.
struct ConsumedPrefix {
    len: usize,
    prior: Weak<ConsumedPrefix>,
}

impl DurableInbox {
    fn certificate(&self) -> Option<&Arc<Certificate>> {
        let pending = self.pending.certificate.as_ref()?;
        let receipts = self.receipts.certificate.as_ref()?;
        (Arc::ptr_eq(pending, receipts) && receipts.next_ordinal == self.next_ordinal)
            .then_some(receipts)
    }

    pub(crate) fn has_ordered_certificate(&self) -> bool {
        self.certificate().is_some()
    }

    fn certify(&mut self, certificate: Arc<Certificate>) {
        self.pending.certificate = Some(certificate.clone());
        self.receipts.certificate = Some(certificate);
    }

    /// A valid snapshot with out-of-order receipts, non-prefix consumption or
    /// a reordered pending set needs the explicit snapshot representation.
    /// Untrusted rows always undergo the complete carrier and receipt checks.
    pub fn ordered_witness(&self) -> Result<Option<OrderedInboxWitness>, Error> {
        if let Some(certificate) = self.certificate() {
            return Ok(Some(certificate.witness));
        }
        self.validate()?;
        let mut witness = OrderedInboxWitness::default();
        let mut ordinal = 0;
        let mut pending = self.pending.iter();
        for row in &self.receipts {
            if row.receipt.ordinal <= ordinal {
                return Ok(None);
            }
            ordinal = row.receipt.ordinal;
            match row.receipt.status {
                DeliveryStatus::Consumed if witness.consumed == witness.admissions => {
                    witness.consumed += 1;
                }
                DeliveryStatus::Consumed => return Ok(None),
                DeliveryStatus::Queued => {
                    // validate() already checked the canonical body digest,
                    // ordinal, identity and source for this exact operation.
                    if pending.next().is_none_or(|carrier| {
                        carrier.operation_id != row.receipt.operation_id
                            || carrier.ordinal != ordinal
                    }) {
                        return Ok(None);
                    }
                }
            }
            witness.admissions += 1;
            witness.digest = extend_admission_digest(witness.digest, row)?;
        }
        Ok(pending.next().is_none().then_some(witness))
    }

    /// Re-enter the incremental path only after validating a loaded snapshot.
    pub(crate) fn certify_restored_order(&mut self) -> Result<(), Error> {
        if self.certificate().is_none()
            && let Some(witness) = self.ordered_witness()?
        {
            self.certify(Arc::new(Certificate {
                witness,
                next_ordinal: self.next_ordinal,
                consumed: Arc::new(ConsumedPrefix {
                    len: witness.consumed,
                    prior: Weak::new(),
                }),
            }));
        }
        Ok(())
    }

    /// The Session owns the receipt index under the admission fence. Do all
    /// fallible validation and hashing before committing its one-row delta.
    pub(crate) fn prepare_admission(
        &self,
        index: &ReceiptIndex,
        carrier: AcceptedCarrier,
        receipt: OperationReceipt,
        next_revision: u64,
    ) -> Result<(PreparedAdmission, InboxDelta), Error> {
        let next_ordinal = carrier.ordinal;
        if next_ordinal <= self.next_ordinal
            || index.positions.len() != self.receipts.len()
            || index.get(&carrier.operation_id).is_some()
            || receipt.dialogue.as_ref().is_some_and(|dialogue| {
                index.aliases.contains(&dialogue.canonical_id.as_fields().0)
            })
        {
            return Err(Error::StateObservationConflict);
        }
        let delta = InboxDelta {
            expected_revision: self.revision,
            next_revision,
            next_ordinal,
            changes: vec![InboxChange {
                receipt: receipt.clone(),
                carrier: Some(carrier.clone()),
            }],
        };
        delta.validate()?;
        let prior = self.certificate().cloned();
        let next = if let Some(prior) = &prior {
            let mut witness = prior.witness;
            witness.admissions += 1;
            witness.digest = extend_admission_digest(witness.digest, &receipt)?;
            Some(Arc::new(Certificate {
                witness,
                next_ordinal,
                consumed: prior.consumed.clone(),
            }))
        } else {
            None
        };
        Ok((
            PreparedAdmission {
                carrier,
                receipt,
                next_revision,
                prior,
                next,
            },
            delta,
        ))
    }

    /// All selected positions and operation IDs have been checked together
    /// under the communication fence. Only a contiguous prefix extends a proof.
    pub(crate) fn consume_positions(&mut self, positions: &[usize], ids: &HashSet<&str>) {
        let mut count = 0;
        let prior = self.certificate().cloned();
        let mut prefix = prior.is_some();
        for &pos in positions {
            if self.receipts[pos].receipt.status == DeliveryStatus::Queued {
                prefix &= prior
                    .as_ref()
                    .is_some_and(|c| pos == c.witness.consumed + count);
                count += 1;
            }
        }
        if count == 0 {
            return;
        }
        for &pos in positions {
            self.receipts[pos].receipt.status = DeliveryStatus::Consumed;
        }
        if let Some(prior) = prior.filter(|_| prefix) {
            self.pending.drain(..count);
            let mut witness = prior.witness;
            witness.consumed += count;
            self.certify(Arc::new(Certificate {
                witness,
                next_ordinal: self.next_ordinal,
                consumed: Arc::new(ConsumedPrefix {
                    len: witness.consumed,
                    prior: Arc::downgrade(&prior.consumed),
                }),
            }));
        } else {
            self.pending
                .retain(|c| !ids.contains(c.operation_id.as_str()));
        }
    }
}

pub(crate) struct PreparedAdmission {
    carrier: AcceptedCarrier,
    receipt: OperationReceipt,
    next_revision: u64,
    prior: Option<Arc<Certificate>>,
    next: Option<Arc<Certificate>>,
}

impl PreparedAdmission {
    /// Publish precisely the validated admission, only after the Journal ACK.
    pub(crate) fn publish(self, inbox: &mut DurableInbox) {
        let matched = self
            .prior
            .as_ref()
            .zip(inbox.certificate())
            .is_some_and(|(prior, live)| Arc::ptr_eq(prior, live));
        inbox.revision = self.next_revision;
        inbox.next_ordinal = self.carrier.ordinal;
        inbox.pending.push(self.carrier);
        inbox.receipts.push(self.receipt);
        if matched && let Some(next) = self.next {
            inbox.certify(next);
        }
    }
}

/// Consumption is irreversible, even when history selects an earlier branch.
/// Skip previously observed rows only for the same certified consumed prefix.
#[derive(Default)]
pub(crate) struct DurableConsumption {
    pub(crate) rows: BTreeMap<String, OperationReceipt>,
    prefix: Option<Arc<ConsumedPrefix>>,
}

impl DurableConsumption {
    pub(crate) fn remember(&mut self, inbox: &DurableInbox) -> Result<(), Error> {
        let current = inbox.certificate().map(|c| &c.consumed);
        let end = current.map_or(inbox.receipts.len(), |prefix| prefix.len);
        let start = match (self.prefix.as_ref(), current) {
            (Some(previous), Some(prefix)) if Arc::ptr_eq(previous, prefix) => return Ok(()),
            (Some(previous), Some(prefix)) if prefix.prior.ptr_eq(&Arc::downgrade(previous)) => {
                previous.len
            }
            _ => 0,
        };
        for row in &inbox.receipts[start..end] {
            if row.receipt.status != DeliveryStatus::Consumed {
                continue;
            }
            if let Some(prior) = self.rows.get(&row.receipt.operation_id) {
                if !prior.same_admission(row) {
                    return Err(Error::config(
                        "durable carrier consumption witness mismatch",
                    ));
                }
            } else {
                self.rows
                    .insert(row.receipt.operation_id.clone(), row.clone());
            }
        }
        self.prefix = current.cloned();
        Ok(())
    }
}
