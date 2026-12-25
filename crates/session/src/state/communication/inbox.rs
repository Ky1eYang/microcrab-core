//! Durable accepted carrier and idempotency receipts. No authentication secrets.
use super::{Correspondent, ExternalSpeaker};
use crate::Error;
use microcrab_generate_transport::UserSource;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod dialogue;
mod input;
mod ordered;
use dialogue::DialogueAdmission;
pub use dialogue::{ExternalCredentialIncarnation, ExternalDialogueReceipt};
pub use input::{ExternalInputBinding, ExternalOperation, ExternalOperationMode};
pub(crate) use ordered::DurableConsumption;
pub use ordered::{InboxRows, OrderedInboxWitness, extend_admission_digest};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Queued,
    Consumed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedReceipt {
    pub operation_id: String,
    pub ordinal: u64,
    pub status: DeliveryStatus,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationReceipt {
    pub receipt: QueuedReceipt,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dialogue: Option<DialogueAdmission>,
}
impl OperationReceipt {
    pub(crate) fn new(
        index: &ReceiptIndex,
        carrier: &AcceptedCarrier,
        digest: String,
        incarnation: Option<&ExternalCredentialIncarnation>,
        binding: Option<&ExternalInputBinding>,
    ) -> Result<Self, Error> {
        let receipt = QueuedReceipt {
            operation_id: carrier.operation_id.clone(),
            ordinal: carrier.ordinal,
            status: DeliveryStatus::Queued,
        };
        let dialogue = match (incarnation, binding) {
            (Some(proof), binding) => Some(DialogueAdmission::allocate(
                index,
                carrier,
                proof,
                binding.map(|input| (input, &receipt, digest.as_str())),
                uuid::Uuid::new_v4,
            )?),
            (None, None) => None,
            (None, Some(_)) => {
                return Err(Error::config("external input requires a proven admission"));
            }
        };
        Ok(Self {
            receipt,
            digest,
            dialogue,
        })
    }

    /// Validate retained evidence independently of a body. A keyed observation
    /// must enforce the same metadata invariants as a full inbox restore.
    pub fn validate_metadata(&self) -> Result<(), Error> {
        validate_operation(&self.receipt.operation_id)?;
        if let Some(dialogue) = &self.dialogue {
            dialogue.validate(&self.receipt.operation_id)?;
        }
        if self.receipt.ordinal == 0
            || self.digest.len() != 64
            || !self.digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(Error::config("invalid durable inbox receipt"));
        }
        Ok(())
    }

    /// An exact consumption witness may advance status, but no admission facts.
    pub fn same_admission(&self, other: &Self) -> bool {
        self.receipt.operation_id == other.receipt.operation_id
            && self.receipt.ordinal == other.receipt.ordinal
            && self.digest == other.digest
            && self.dialogue == other.dialogue
    }

    pub(crate) fn matches_enqueue(
        &self,
        digest: &str,
        identity: Option<&str>,
        incarnation: Option<&ExternalCredentialIncarnation>,
        binding: Option<&ExternalInputBinding>,
    ) -> bool {
        self.digest == digest
            && match (&self.dialogue, identity, incarnation) {
                (Some(dialogue), Some(identity), Some(proof)) => {
                    !dialogue.alias.is_empty()
                        && dialogue.binding.as_ref() == binding
                        && dialogue.matches(self, identity, proof)
                }
                (None, _, None) => binding.is_none(),
                _ => false,
            }
    }

    pub(super) fn dialogue_admission_key(
        &self,
    ) -> Result<Option<super::reply::DialogueAdmissionKey>, Error> {
        self.dialogue
            .as_ref()
            .filter(|admission| !admission.alias.is_empty())
            .map(|admission| {
                admission.validate(&self.receipt.operation_id)?;
                // The exact commitment remains stable when a queued receipt is
                // advanced to consumed or history is selected on another branch.
                let fields = serde_json::to_vec(&(
                    &self.receipt.operation_id,
                    self.receipt.ordinal,
                    &self.digest,
                    admission,
                ))?;
                let mut digest = Sha256::new();
                digest.update(b"microcrab/private-dialogue-admission/v1\0");
                digest.update(fields);
                Ok(super::reply::DialogueAdmissionKey::new(
                    admission.canonical_id,
                    format!("{:x}", digest.finalize()),
                ))
            })
            .transpose()
    }

    /// A presentation identifier only. Authenticate before exposing it.
    pub fn dialogue_alias(&self) -> Option<&str> {
        self.dialogue
            .as_ref()
            .map(|dialogue| dialogue.alias.as_str())
            .filter(|alias| !alias.is_empty())
    }

    /// A retained credential witness may predate the reply alias. Such a row
    /// participates in consumption evidence but cannot create reply authority.
    /// Presence does not authorize a caller. Always verify the credential via
    /// authenticated_external_operation before exposing any receipt data.
    pub fn has_external_admission(&self) -> bool {
        self.dialogue.is_some()
    }

    pub(crate) fn legacy_receipt(&self) -> Option<QueuedReceipt> {
        self.dialogue.is_none().then(|| self.receipt.clone())
    }

    pub(crate) fn authenticated_external_receipt(
        &self,
        identity: &str,
        incarnation: &ExternalCredentialIncarnation,
    ) -> Option<ExternalDialogueReceipt> {
        self.dialogue
            .as_ref()
            .filter(|row| !row.alias.is_empty() && row.matches(self, identity, incarnation))
            .map(|row| ExternalDialogueReceipt {
                receipt: self.receipt.clone(),
                dialogue_id: row.alias.clone(),
            })
    }
}
/// An exact, already-committed external POST observation. This cannot enqueue.
pub enum ExternalReplay {
    Legacy(QueuedReceipt),
    Dialogue(ExternalDialogueReceipt),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedCarrier {
    pub operation_id: String,
    pub ordinal: u64,
    pub body: String,
    pub source: UserSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<Correspondent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speaker: Option<ExternalSpeaker>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableInbox {
    pub revision: u64,
    pub next_ordinal: u64,
    pub pending: InboxRows<AcceptedCarrier>,
    pub receipts: InboxRows<OperationReceipt>,
}

/// Receipt positions and aliases remain stable across consumption. The Session
/// rebuilds this derived index whenever a different inbox is restored.
#[derive(Default)]
pub(crate) struct ReceiptIndex {
    positions: std::collections::HashMap<String, usize>,
    aliases: std::collections::HashSet<u32>,
    #[cfg(test)]
    pub(crate) rebuilds: usize,
}

impl ReceiptIndex {
    pub(crate) fn rebuild(&mut self, inbox: &DurableInbox) {
        self.positions.clear();
        self.aliases.clear();
        self.positions.reserve(inbox.receipts.len());
        for (position, row) in inbox.receipts.iter().enumerate() {
            self.record(row, position);
        }
        #[cfg(test)]
        {
            self.rebuilds += 1;
        }
    }

    pub(crate) fn sync(&mut self, inbox: &DurableInbox) {
        if self.positions.len() != inbox.receipts.len() {
            self.rebuild(inbox);
        }
    }

    pub(crate) fn record(&mut self, row: &OperationReceipt, position: usize) {
        self.positions
            .insert(row.receipt.operation_id.clone(), position);
        if let Some(dialogue) = &row.dialogue {
            self.aliases.insert(dialogue.canonical_id.as_fields().0);
        }
    }

    pub(crate) fn get(&self, op: &str) -> Option<&usize> {
        self.positions.get(op)
    }
}

/// One immutable admission or queued->consumed transition in an incremental batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxChange {
    pub receipt: OperationReceipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<AcceptedCarrier>,
}

/// Strict O(batch) incremental communication update without retained queue bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxDelta {
    pub expected_revision: u64,
    pub next_revision: u64,
    pub next_ordinal: u64,
    pub changes: Vec<InboxChange>,
}

impl InboxDelta {
    /// Validate only the touched entries in O(changes.len()) time.
    pub fn validate(&self) -> Result<(), Error> {
        let expected_next = self
            .expected_revision
            .checked_add(1)
            .ok_or_else(|| Error::config("communication revision overflow"))?;
        if self.next_revision != expected_next {
            return Err(Error::StateObservationConflict);
        }
        let mut seen_ops = std::collections::HashSet::with_capacity(self.changes.len());
        let mut seen_ords = std::collections::HashSet::with_capacity(self.changes.len());
        for change in &self.changes {
            let receipt = &change.receipt;
            receipt.validate_metadata()?;
            if receipt.receipt.ordinal > self.next_ordinal
                || !seen_ops.insert(receipt.receipt.operation_id.as_str())
                || !seen_ords.insert(receipt.receipt.ordinal)
            {
                return Err(Error::config("invalid durable inbox receipt"));
            }
            match receipt.receipt.status {
                DeliveryStatus::Queued => {
                    let carrier = change
                        .carrier
                        .as_ref()
                        .ok_or_else(|| Error::config("queued receipt has no retained carrier"))?;
                    validate_body(&carrier.body)?;
                    if carrier.operation_id != receipt.receipt.operation_id
                        || carrier.ordinal != receipt.receipt.ordinal
                        || receipt.digest != DurableInbox::digest(carrier)?
                    {
                        return Err(Error::config("carrier receipt witness mismatch"));
                    }
                    if receipt.dialogue.as_ref().is_some_and(|dialogue| {
                        !matches!(&carrier.source, UserSource::External { identity } if identity == &dialogue.identity)
                    }) {
                        return Err(Error::config("carrier receipt witness mismatch"));
                    }
                    match &carrier.source {
                        UserSource::Agent { agent_id, .. } => {
                            if carrier
                                .correspondent
                                .as_ref()
                                .is_none_or(|row| row.agent_id.as_str() != agent_id)
                                || carrier.speaker.is_some()
                            {
                                return Err(Error::config(
                                    "agent carrier lacks authenticated correspondent witness",
                                ));
                            }
                        }
                        UserSource::External { identity } => {
                            let speaker = carrier.speaker.as_ref().ok_or_else(|| {
                                Error::config(
                                    "external carrier lacks authenticated speaker witness",
                                )
                            })?;
                            speaker.validate()?;
                            if &speaker.identity != identity || carrier.correspondent.is_some() {
                                return Err(Error::config(
                                    "external carrier speaker witness mismatch",
                                ));
                            }
                        }
                        UserSource::Framework => {
                            return Err(Error::config(
                                "framework notices retain their execution owner",
                            ));
                        }
                    }
                }
                DeliveryStatus::Consumed => {
                    if change.carrier.is_some() {
                        return Err(Error::config(
                            "consumed receipt must not carry a queued payload",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate and apply this delta atomically against an optional predecessor.
    ///
    /// Returns `(next_inbox, changed)`. When every change already matches the
    /// predecessor verbatim, `changed` is `false` and `revision` is preserved.
    /// Rejects partial mutations, binding changes, consumed-to-queued reversions,
    /// and incremental consumption of messages that were never admitted.
    pub fn apply_to(&self, current: Option<&DurableInbox>) -> Result<(DurableInbox, bool), Error> {
        self.validate()?;
        let mut next = current.cloned().unwrap_or_default();
        if next.revision != self.expected_revision {
            return Err(Error::StateObservationConflict);
        }
        let prior_high_water = next.next_ordinal;
        if self.next_ordinal < prior_high_water {
            return Err(Error::config("communication ordinal cannot regress"));
        }
        let mut changed = false;
        let mut inserted = false;
        for change in &self.changes {
            let op = change.receipt.receipt.operation_id.as_str();
            if let Some(pos) = next
                .receipts
                .iter()
                .position(|r| r.receipt.operation_id == op)
            {
                let prior = &next.receipts[pos];
                if !prior.same_admission(&change.receipt)
                    || (prior.receipt.status == DeliveryStatus::Consumed
                        && change.receipt.receipt.status != DeliveryStatus::Consumed)
                {
                    return Err(Error::config(
                        "communication receipt cannot be replaced or replayed",
                    ));
                }
                if prior.receipt.status == DeliveryStatus::Queued
                    && change.receipt.receipt.status == DeliveryStatus::Consumed
                {
                    next.receipts[pos].receipt.status = DeliveryStatus::Consumed;
                    next.pending.retain(|c| c.operation_id != op);
                    changed = true;
                }
            } else {
                if change.receipt.receipt.status != DeliveryStatus::Queued {
                    return Err(Error::config(
                        "cannot consume missing communication receipt",
                    ));
                }
                if change.receipt.receipt.ordinal <= prior_high_water {
                    return Err(Error::config(
                        "new communication receipt must advance the arrival ordinal",
                    ));
                }
                let carrier = change
                    .carrier
                    .clone()
                    .ok_or_else(|| Error::config("queued receipt has no retained carrier"))?;
                next.receipts.push(change.receipt.clone());
                next.pending.push(carrier);
                changed = true;
                inserted = true;
            }
        }
        if !inserted && self.next_ordinal > prior_high_water {
            return Err(Error::config(
                "communication ordinal cannot advance without a new receipt",
            ));
        }
        if changed {
            next.revision = self.next_revision;
            next.next_ordinal = self.next_ordinal;
        }
        Ok((next, changed))
    }
}
impl AcceptedCarrier {
    pub(crate) fn external(
        operation_id: String,
        identity: String,
        body: String,
    ) -> Result<Self, Error> {
        let speaker = ExternalSpeaker {
            identity: identity.clone(),
        };
        speaker.validate()?;
        Ok(Self {
            operation_id,
            ordinal: 0,
            body,
            source: UserSource::External { identity },
            correspondent: None,
            speaker: Some(speaker),
        })
    }
}

impl DurableInbox {
    /// Idempotent sidecar publication with irreversible accepted receipts.
    pub fn check_successor(&self, previous: Option<&Self>) -> Result<bool, Error> {
        self.validate()?;
        if let Some(prior) = previous {
            prior.validate()?;
            if prior == self {
                return Ok(false);
            }
            let next_by_op: std::collections::HashMap<&str, &OperationReceipt> = self
                .receipts
                .iter()
                .map(|row| (row.receipt.operation_id.as_str(), row))
                .collect();
            let mut prior_ops = std::collections::HashSet::with_capacity(prior.receipts.len());
            for receipt in &prior.receipts {
                prior_ops.insert(receipt.receipt.operation_id.as_str());
                let next = next_by_op
                    .get(receipt.receipt.operation_id.as_str())
                    .copied()
                    .ok_or_else(|| Error::config("communication receipt cannot be forgotten"))?;
                if !receipt.same_admission(next)
                    || (receipt.receipt.status == DeliveryStatus::Consumed
                        && next.receipt.status != receipt.receipt.status)
                {
                    return Err(Error::config(
                        "communication receipt cannot be replaced or replayed",
                    ));
                }
            }
            if self.next_ordinal < prior.next_ordinal {
                return Err(Error::config("communication ordinal cannot regress"));
            }
            for receipt in &self.receipts {
                if receipt.receipt.ordinal <= prior.next_ordinal
                    && !prior_ops.contains(receipt.receipt.operation_id.as_str())
                {
                    return Err(Error::config(
                        "new communication receipt must advance the arrival ordinal",
                    ));
                }
            }
        }
        let revision = previous
            .map_or(0, |value| value.revision)
            .checked_add(1)
            .ok_or_else(|| Error::config("communication revision overflow"))?;
        if self.revision != revision {
            return Err(Error::StateObservationConflict);
        }
        Ok(true)
    }
    pub(crate) fn operation(&self, operation_id: &str) -> Option<&OperationReceipt> {
        self.receipts
            .iter()
            .find(|row| row.receipt.operation_id == operation_id)
    }
    /// Compatibility observation for receipts without an exact credential binding.
    pub fn receipt(&self, operation_id: &str) -> Option<QueuedReceipt> {
        self.operation(operation_id)?.legacy_receipt()
    }
    /// Check whether this POST names the same committed body, sender and (for
    /// current rows) credential incarnation. A conflicting prior operation is
    /// never treated as absence. The caller authorizes the current bearer first.
    pub fn replay_external(
        &self,
        operation_id: &str,
        identity: &str,
        body: &str,
        incarnation: Option<&ExternalCredentialIncarnation>,
    ) -> Result<Option<ExternalReplay>, Error> {
        validate_operation(operation_id)?;
        validate_body(body)?;
        let Some(row) = self.operation(operation_id) else {
            return Ok(None);
        };
        let carrier = AcceptedCarrier::external(operation_id.into(), identity.into(), body.into())?;
        let digest = Self::digest(&carrier)?;
        if let Some(receipt) = row.legacy_receipt()
            && row.matches_enqueue(&digest, None, None, None)
        {
            return Ok(Some(ExternalReplay::Legacy(receipt)));
        }
        if let Some(incarnation) = incarnation
            && row.matches_enqueue(&digest, Some(identity), Some(incarnation), None)
            && let Some(receipt) = row.authenticated_external_receipt(identity, incarnation)
        {
            return Ok(Some(ExternalReplay::Dialogue(receipt)));
        }
        Err(Error::config(
            "operation id already names a different communication admission",
        ))
    }

    /// Match exact operation and credential incarnation; never infer a legacy link.
    pub fn authenticated_external_receipt(
        &self,
        operation_id: &str,
        identity: &str,
        incarnation: &ExternalCredentialIncarnation,
    ) -> Result<Option<ExternalDialogueReceipt>, Error> {
        validate_operation(operation_id)?;
        Ok(self
            .operation(operation_id)
            .and_then(|row| row.authenticated_external_receipt(identity, incarnation)))
    }
    /// Resolve a presentation alias only with its exact authenticated credential
    /// incarnation. Legacy receipts are deliberately never upgraded here.
    pub fn authenticated_external_dialogue(
        &self,
        alias: &str,
        identity: &str,
        incarnation: &ExternalCredentialIncarnation,
    ) -> Result<Option<(ExternalDialogueReceipt, super::reply::DialogueAdmissionKey)>, Error> {
        let Some(row) = self.receipts.iter().find(|row| {
            row.dialogue
                .as_ref()
                .is_some_and(|admission| admission.alias == alias)
        }) else {
            return Ok(None);
        };
        let Some(receipt) = row.authenticated_external_receipt(identity, incarnation) else {
            return Ok(None);
        };
        Ok(row.dialogue_admission_key()?.map(|key| (receipt, key)))
    }

    pub(crate) fn digest(carrier: &AcceptedCarrier) -> Result<String, Error> {
        Ok(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(
                &carrier.source,
                &carrier.body,
                &carrier.correspondent,
                &carrier.speaker
            ))?)
        ))
    }
    pub fn validate(&self) -> Result<(), Error> {
        if self.has_ordered_certificate() {
            return Ok(());
        }
        let pending_ops: std::collections::HashSet<&str> = self
            .pending
            .iter()
            .map(|carrier| carrier.operation_id.as_str())
            .collect();
        let mut ordinals = std::collections::HashSet::with_capacity(self.pending.len());
        let mut operations = std::collections::HashMap::with_capacity(self.receipts.len());
        let mut receipt_ordinals = std::collections::HashSet::with_capacity(self.receipts.len());
        let mut dialogue_ids = std::collections::HashSet::new();
        let mut dialogue_aliases = std::collections::HashSet::new();
        for receipt in &self.receipts {
            receipt.validate_metadata()?;
            if let Some(dialogue) = &receipt.dialogue
                && (!dialogue_ids.insert(dialogue.canonical_id)
                    || (!dialogue.alias.is_empty() && !dialogue_aliases.insert(&dialogue.alias)))
            {
                return Err(Error::config(
                    "duplicate external dialogue identity or alias",
                ));
            }
            if receipt.receipt.status == DeliveryStatus::Queued
                && !pending_ops.contains(receipt.receipt.operation_id.as_str())
            {
                return Err(Error::config("queued receipt has no retained carrier"));
            }
            if receipt.receipt.ordinal > self.next_ordinal
                || operations
                    .insert(receipt.receipt.operation_id.as_str(), receipt)
                    .is_some()
                || !receipt_ordinals.insert(receipt.receipt.ordinal)
            {
                return Err(Error::config("invalid durable inbox receipt"));
            }
        }
        for carrier in &self.pending {
            validate_body(&carrier.body)?;
            if !ordinals.insert(carrier.ordinal) {
                return Err(Error::config("duplicate carrier ordinal"));
            }
            let receipt = operations
                .get(carrier.operation_id.as_str())
                .copied()
                .ok_or_else(|| Error::config("carrier has no durable receipt"))?;
            if receipt.receipt.ordinal != carrier.ordinal
                || receipt.receipt.status != DeliveryStatus::Queued
                || receipt.digest != Self::digest(carrier)?
                || receipt.dialogue.as_ref().is_some_and(|dialogue| {
                    !matches!(&carrier.source, UserSource::External { identity } if identity == &dialogue.identity)
                })
            {
                return Err(Error::config("carrier receipt witness mismatch"));
            }
            match &carrier.source {
                UserSource::Agent { agent_id, .. } => {
                    if carrier
                        .correspondent
                        .as_ref()
                        .is_none_or(|row| row.agent_id.as_str() != agent_id)
                        || carrier.speaker.is_some()
                    {
                        return Err(Error::config(
                            "agent carrier lacks authenticated correspondent witness",
                        ));
                    }
                }
                UserSource::External { identity } => {
                    let speaker = carrier.speaker.as_ref().ok_or_else(|| {
                        Error::config("external carrier lacks authenticated speaker witness")
                    })?;
                    speaker.validate()?;
                    if &speaker.identity != identity || carrier.correspondent.is_some() {
                        return Err(Error::config("external carrier speaker witness mismatch"));
                    }
                }
                UserSource::Framework => {
                    return Err(Error::config(
                        "framework notices retain their execution owner",
                    ));
                }
            }
        }
        Ok(())
    }
}
pub fn validate_operation(id: &str) -> Result<(), Error> {
    if id.is_empty() || id.len() > 128 || id.chars().any(|character| character.is_control()) {
        return Err(Error::config(
            "carrier operation id must contain 1..128 non-control bytes",
        ));
    }
    Ok(())
}
pub(crate) fn validate_body(body: &str) -> Result<(), Error> {
    if body.trim().is_empty() {
        return Err(Error::config("carrier body must not be blank"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
