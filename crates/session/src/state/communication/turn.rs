//! Exact evidence of a Turn consuming authenticated external operations.
use super::inbox::{DeliveryStatus, OperationReceipt};
use super::{AgentId, CommunicationState, SessionInteraction};
use crate::Error;
use crate::admission::inbox::MAX_IDLE_CARRIERS;
use serde::{Deserialize, Serialize};
use uuid::{Uuid, Variant, Version};

pub const MAX_ACTIVE_EXTERNAL_DIALOGUES: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveExternalDialogue {
    pub alias: String,
    pub speaker: String,
    pub binding: super::reply::DialogueReplyBinding,
    pub admitted_epoch: u64,
    pub admitted_turn: u64,
    #[serde(default)]
    pub cross_turn_replies: u8,
    #[serde(default)]
    pub finalized: bool,
}

impl ActiveExternalDialogue {
    pub(crate) fn upsert_into(list: &mut Vec<Self>, entry: Self) {
        if let Some(existing) = list.iter_mut().find(|row| row.alias == entry.alias) {
            *existing = entry;
        } else {
            if list.len() >= MAX_ACTIVE_EXTERNAL_DIALOGUES {
                if let Some(pos) = list.iter().position(|row| row.finalized) {
                    list.remove(pos);
                } else {
                    list.remove(0);
                }
            }
            list.push(entry);
        }
    }
}

/// Unique admitted Turn, independent of counters that history travel can reuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedDialogueTurn {
    id: Uuid,
    number: u64,
}

impl AdmittedDialogueTurn {
    pub(crate) fn fresh(number: u64) -> Result<Self, Error> {
        let turn = Self {
            id: Uuid::new_v4(),
            number,
        };
        turn.validate()?;
        Ok(turn)
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.number == 0
            || self.id.get_version() != Some(Version::Random)
            || self.id.get_variant() != Variant::RFC4122
        {
            return Err(Error::config("invalid admitted external dialogue Turn"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DialogueTurnWitness {
    agent_id: AgentId,
    epoch: u64,
    turn: AdmittedDialogueTurn,
    admissions: Vec<OperationReceipt>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reply_store: bool,
}

impl DialogueTurnWitness {
    pub(crate) fn new(
        agent_id: AgentId,
        epoch: u64,
        number: u64,
        admissions: Vec<OperationReceipt>,
        reply_store: bool,
    ) -> Result<Self, Error> {
        Ok(Self {
            agent_id,
            epoch,
            turn: AdmittedDialogueTurn::fresh(number)?,
            admissions,
            reply_store,
        })
    }

    pub(crate) fn expects_reply_store(&self) -> bool {
        self.reply_store
    }

    // Canonical private handoff for the Session reply/settlement owner.
    pub(crate) fn exact_parts(
        &self,
    ) -> (&AgentId, u64, &AdmittedDialogueTurn, &[OperationReceipt]) {
        (&self.agent_id, self.epoch, &self.turn, &self.admissions)
    }

    pub(crate) fn active_dialogues(
        &self,
        speakers: &std::collections::BTreeMap<String, String>,
    ) -> Result<Vec<ActiveExternalDialogue>, Error> {
        if !self.reply_store {
            return Ok(Vec::new());
        }
        let mut entries = Vec::with_capacity(self.admissions.len());
        for admission in &self.admissions {
            let Some(alias) = admission.dialogue_alias() else {
                continue;
            };
            let Some(binding) = super::reply::DialogueReplyBinding::from_admission(
                self.agent_id.clone(),
                admission,
                self.turn.clone(),
            )?
            else {
                continue;
            };
            let speaker = speakers
                .get(&admission.receipt.operation_id)
                .cloned()
                .unwrap_or_default();
            entries.push(ActiveExternalDialogue {
                alias: alias.to_owned(),
                speaker,
                binding,
                admitted_epoch: self.epoch,
                admitted_turn: self.turn.number(),
                cross_turn_replies: 0,
                finalized: false,
            });
        }
        Ok(entries)
    }

    pub(crate) fn validate(
        &self,
        communication: Option<&CommunicationState>,
        epoch: u64,
        last_turn: u64,
    ) -> Result<(), Error> {
        self.validate_scope(communication, epoch, last_turn)?;
        let communication =
            communication.ok_or_else(|| Error::config("missing external dialogue owner"))?;
        for admitted in &self.admissions {
            if !communication
                .inbox
                .operation(&admitted.receipt.operation_id)
                .is_some_and(|row| {
                    row.receipt.status == DeliveryStatus::Consumed && row.same_admission(admitted)
                })
            {
                return Err(Error::config(
                    "external dialogue consumption receipt mismatch",
                ));
            }
        }
        Ok(())
    }

    fn validate_scope(
        &self,
        communication: Option<&CommunicationState>,
        epoch: u64,
        last_turn: u64,
    ) -> Result<(), Error> {
        self.turn.validate()?;
        if self.epoch > epoch || self.admissions.is_empty() {
            return Err(Error::config(
                "invalid external dialogue consumption certificate",
            ));
        }
        crate::budget::check(
            crate::LimitKind::InboxEntries,
            self.admissions.len(),
            MAX_IDLE_CARRIERS,
        )?;
        if self.epoch == epoch && self.turn.number() > last_turn {
            return Err(Error::config(
                "invalid external dialogue consumption certificate",
            ));
        }
        let Some(communication) = communication.filter(|owner| {
            owner.identity.agent_id == self.agent_id
                && owner.identity.interaction == SessionInteraction::Persistent
                && (!self.reply_store || owner.identity.depth == 0)
        }) else {
            return Err(Error::config(
                "external dialogue consumption owner mismatch",
            ));
        };
        let mut prior_ordinal = 0;
        for admitted in &self.admissions {
            admitted.validate_metadata()?;
            if admitted.receipt.ordinal <= prior_ordinal
                || admitted.receipt.ordinal > communication.inbox.next_ordinal
                || !admitted.has_external_admission()
                || admitted.receipt.status != DeliveryStatus::Consumed
            {
                return Err(Error::config(
                    "external dialogue consumption receipt mismatch",
                ));
            }
            prior_ordinal = admitted.receipt.ordinal;
        }
        Ok(())
    }
}

impl crate::SessionState {
    pub(crate) fn validate_communication_scope(&self) -> Result<(), Error> {
        if let Some(communication) = &self.communication {
            communication.validate()?;
            let expected_depth = match self.session_kind {
                Some(crate::SessionKind::Interactive) => 0,
                Some(crate::SessionKind::Delegated) => 1,
                _ => {
                    return Err(Error::config(
                        "communication identity requires a conversational Session kind",
                    ));
                }
            };
            if communication.identity.depth != expected_depth
                || (expected_depth == 1 && communication.identity.parent_session_id.is_none())
            {
                return Err(Error::config(
                    "recovered communication lineage disagrees with Session kind",
                ));
            }
        }
        Ok(())
    }

    /// Bounded evidence retained by a checkpoint after admission but possibly
    /// before the sidecar acknowledgment. The storage reader must additionally
    /// match each selected receipt to the exact durable admission. This alone
    /// never grants live dialogue or tool authority.
    pub fn external_consumption_witness(&self) -> Result<&[OperationReceipt], Error> {
        self.validate_communication_scope()?;
        let Some(witness) = &self.dialogue_turn else {
            return Ok(&[]);
        };
        witness.validate_scope(
            self.communication.as_ref(),
            self.epoch_id,
            self.last_turn_id(),
        )?;
        Ok(&witness.admissions)
    }
}
