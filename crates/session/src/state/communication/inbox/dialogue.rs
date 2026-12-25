//! Exact external admission identity, kept beside the canonical operation receipt.
use super::{
    AcceptedCarrier, ExternalInputBinding, ExternalOperationMode, OperationReceipt, QueuedReceipt,
    ReceiptIndex,
};
use crate::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Caller-authenticated, opaque identifier for one credential incarnation.
/// The application must supply independent, stable random bytes, never a bearer
/// token, a display fingerprint, or an identifier reused on credential replacement.
#[derive(Clone)]
pub struct ExternalCredentialIncarnation([u8; 32]);

impl ExternalCredentialIncarnation {
    pub fn new(opaque_incarnation: [u8; 32]) -> Self {
        Self(opaque_incarnation)
    }

    fn witness(&self, canonical_id: Uuid) -> String {
        let mut digest = Sha256::new();
        digest.update(b"microcrab/external-dialogue-incarnation/v1\0");
        digest.update(canonical_id.as_bytes());
        digest.update(self.0);
        format!("{:x}", digest.finalize())
    }
}

/// Public admission metadata only. The eight-digit alias is not authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalDialogueReceipt {
    pub receipt: QueuedReceipt,
    pub dialogue_id: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DialogueAdmission {
    pub(super) canonical_id: Uuid,
    // Independently proven receipts can predate the presentation alias.
    // An empty or null value on the wire is malformed. Only omission is legacy.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "present_alias"
    )]
    pub(super) alias: String,
    pub(super) identity: String,
    incarnation_witness: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_binding"
    )]
    pub(super) binding: Option<ExternalInputBinding>,
}

impl std::fmt::Debug for DialogueAdmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DialogueAdmission")
            .field("canonical_id", &self.canonical_id)
            .field("alias", &self.alias)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl DialogueAdmission {
    pub(super) fn allocate(
        index: &ReceiptIndex,
        carrier: &AcceptedCarrier,
        incarnation: &ExternalCredentialIncarnation,
        input: Option<(&ExternalInputBinding, &QueuedReceipt, &str)>,
        mut next_id: impl FnMut() -> Uuid,
    ) -> Result<Self, Error> {
        let Some(speaker) = &carrier.speaker else {
            return Err(Error::config(
                "dialogue admission requires an external speaker",
            ));
        };
        // The caller holds the communication fence. Check all retained receipts,
        // including consumed ones; neither identity nor alias may be recycled.
        for _ in 0..32 {
            let canonical_id = next_id();
            // Valid aliases are exactly the UUID's first field. An unused alias
            // therefore also implies an unused canonical identity.
            let prefix = canonical_id.as_fields().0;
            if !index.aliases.contains(&prefix)
                && carrier.operation_id.parse::<Uuid>().ok() != Some(canonical_id)
            {
                let mut admission = Self {
                    canonical_id,
                    alias: format!("{prefix:08x}"),
                    identity: speaker.identity.clone(),
                    incarnation_witness: String::new(),
                    binding: input.map(|(binding, _, _)| binding.clone()),
                };
                admission.incarnation_witness = match input {
                    Some((binding, receipt, digest)) => {
                        binding.validate()?;
                        admission.witness(receipt, digest, incarnation)
                    }
                    None => incarnation.witness(canonical_id),
                };
                return Ok(admission);
            }
        }
        Err(Error::config(
            "could not allocate a unique external dialogue identity",
        ))
    }

    pub(super) fn validate(&self, operation_id: &str) -> Result<(), Error> {
        use uuid::{Variant, Version};
        super::ExternalSpeaker {
            identity: self.identity.clone(),
        }
        .validate()?;
        if self.canonical_id.get_version() != Some(Version::Random)
            || self.canonical_id.get_variant() != Variant::RFC4122
            || operation_id.parse::<Uuid>().ok() == Some(self.canonical_id)
            || (self.alias.is_empty() && self.binding.is_some())
            || (!self.alias.is_empty()
                && self.alias != format!("{:08x}", self.canonical_id.as_fields().0))
            || self.incarnation_witness.len() != 64
            || !lowercase_hex(&self.incarnation_witness)
        {
            return Err(Error::config("invalid external dialogue admission witness"));
        }
        if let Some(binding) = &self.binding {
            binding.validate()?;
        }
        Ok(())
    }

    /// Domain separate bound rows so removing their binding cannot turn them
    /// into authorized historical rows. The original witness stays byte-stable.
    fn witness(
        &self,
        receipt: &QueuedReceipt,
        carrier_digest: &str,
        incarnation: &ExternalCredentialIncarnation,
    ) -> String {
        let Some(binding) = &self.binding else {
            return incarnation.witness(self.canonical_id);
        };
        let mut digest = Sha256::new();
        digest.update(b"microcrab/external-bound-admission/v1\0");
        digest.update(self.canonical_id.as_bytes());
        digest.update(receipt.ordinal.to_be_bytes());
        digest.update([match binding.mode() {
            ExternalOperationMode::Explicit => 0,
            ExternalOperationMode::Derived => 1,
        }]);
        for field in [
            self.identity.as_str(),
            receipt.operation_id.as_str(),
            carrier_digest,
            binding.correlation(),
        ] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        digest.update(binding.digest);
        digest.update(incarnation.0);
        format!("{:x}", digest.finalize())
    }

    pub(super) fn matches(
        &self,
        receipt: &OperationReceipt,
        identity: &str,
        incarnation: &ExternalCredentialIncarnation,
    ) -> bool {
        self.identity == identity
            && self.incarnation_witness
                == self.witness(&receipt.receipt, &receipt.digest, incarnation)
    }
}

fn present_alias<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let alias = String::deserialize(decoder)?;
    if alias.is_empty() {
        return Err(serde::de::Error::custom("empty dialogue alias"));
    }
    Ok(alias)
}

fn present_binding<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<ExternalInputBinding>, D::Error> {
    let binding = ExternalInputBinding::deserialize(decoder)?;
    binding.validate().map_err(serde::de::Error::custom)?;
    Ok(Some(binding))
}

fn lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
