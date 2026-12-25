//! Protocol-independent operation binding and read-only authorized evidence.
use super::{
    AcceptedCarrier, DurableInbox, ExternalCredentialIncarnation, OperationReceipt, QueuedReceipt,
};
use crate::{Error, state::communication::reply::DialogueAdmissionKey};
use serde::{Deserialize, Serialize};

/// The transport owns parsing and key derivation. These two modes must never
/// match each other, even if they name the same operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalOperationMode {
    Explicit,
    Derived,
}

/// The additional digest covers semantic inputs such as part boundaries that
/// the text carrier cannot retain. It never replaces the carrier digest.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalInputBinding {
    version: u8,
    mode: ExternalOperationMode,
    correlation: String,
    pub(super) digest: [u8; 32],
}

impl std::fmt::Debug for ExternalInputBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalInputBinding")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl ExternalInputBinding {
    pub fn new(
        mode: ExternalOperationMode,
        correlation: String,
        digest: [u8; 32],
    ) -> Result<Self, Error> {
        let binding = Self {
            version: 1,
            mode,
            correlation,
            digest,
        };
        binding.validate()?;
        Ok(binding)
    }

    pub fn mode(&self) -> ExternalOperationMode {
        self.mode
    }

    pub fn correlation(&self) -> &str {
        &self.correlation
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.version != 1 {
            return Err(Error::config("unsupported external input binding version"));
        }
        if self.correlation.trim().is_empty()
            || self.correlation.len() > 256
            || self.correlation.chars().any(char::is_control)
        {
            return Err(Error::config(
                "external correlation must contain 1..256 non-control bytes and not be blank",
            ));
        }
        Ok(())
    }
}

/// An authorized operation may predate dialogue aliases or input binding.
/// Neither is synthesized during observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalOperation {
    pub receipt: QueuedReceipt,
    pub dialogue: Option<(String, DialogueAdmissionKey)>,
    pub binding: Option<ExternalInputBinding>,
}

impl OperationReceipt {
    /// A receipt without independently verified credential evidence is invisible.
    /// A proof without an alias cannot name a reply.
    pub fn authenticated_external_operation(
        &self,
        identity: &str,
        incarnation: &ExternalCredentialIncarnation,
    ) -> Result<Option<ExternalOperation>, Error> {
        self.validate_metadata()?;
        let Some(admission) = self
            .dialogue
            .as_ref()
            .filter(|d| d.matches(self, identity, incarnation))
        else {
            return Ok(None);
        };
        Ok(Some(ExternalOperation {
            receipt: self.receipt.clone(),
            dialogue: self
                .dialogue_admission_key()?
                .map(|key| (admission.alias.clone(), key)),
            binding: admission.binding.clone(),
        }))
    }

    /// Compare the full admitted input after authorizing the operation. This
    /// works even when the original carrier is no longer available.
    pub fn matches_external_input(
        &self,
        identity: &str,
        body: &str,
        binding: &ExternalInputBinding,
    ) -> Result<bool, Error> {
        binding.validate()?;
        self.matches_external(identity, body, Some(binding))
    }

    /// Internal callers can replay an authenticated, alias-bearing historical
    /// admission without assigning a correlation or weakening a newer binding.
    pub fn matches_unbound_external_input(
        &self,
        identity: &str,
        body: &str,
    ) -> Result<bool, Error> {
        self.matches_external(identity, body, None)
    }

    fn matches_external(
        &self,
        identity: &str,
        body: &str,
        binding: Option<&ExternalInputBinding>,
    ) -> Result<bool, Error> {
        self.validate_metadata()?;
        super::validate_body(body)?;
        let carrier = AcceptedCarrier::external(
            self.receipt.operation_id.clone(),
            identity.into(),
            body.into(),
        )?;
        Ok(self.dialogue.as_ref().is_some_and(|d| {
            !d.alias.is_empty() && d.identity == identity && d.binding.as_ref() == binding
        }) && DurableInbox::digest(&carrier)? == self.digest)
    }
}
