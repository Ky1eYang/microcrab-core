//! Stream, Display graph, and segmented event IR value types.

use super::{CommitOutcome, Digest32, StoreError, StoreResult, WriteCounts, validate_id};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Audit,
    Display,
    Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StreamKey {
    pub owner: String,
    pub session_id: String,
    pub kind: StreamKind,
    /// Empty string for Audit and Display; non-empty canonical ledger name for Usage.
    pub ledger: String,
}

impl StreamKey {
    /// Validate nested rows before origin lookup, including deletion intents and retries.
    pub fn validate_display(
        &self,
        attempt: Option<&str>,
        blocks: &[DisplayBlockEntry],
        links: &[DisplayLinkEntry],
    ) -> StoreResult<()> {
        if self.kind != StreamKind::Display {
            if !blocks.is_empty() || !links.is_empty() {
                return Err(StoreError::InvalidInput(
                    "display rows require a display stream".into(),
                ));
            }
            return Ok(());
        }
        if attempt.is_none() {
            return Err(StoreError::InvalidInput(
                "display stream event requires attempt".into(),
            ));
        }
        if blocks
            .iter()
            .any(|b| b.owner != self.owner || b.session_id != self.session_id)
            || links
                .iter()
                .any(|l| l.owner != self.owner || l.session_id != self.session_id)
        {
            return Err(StoreError::DeniedScope(
                "display row scope does not match stream scope".into(),
            ));
        }
        for link in links {
            if link.kind == DisplayLinkKind::SelectionIntent {
                // A selection with neither field set deletes the intent.
                if link.target.is_some() {
                    return Err(StoreError::InvalidInput(
                        "selection_intent link forbids target".into(),
                    ));
                }
            } else if link.intent_bytes.is_some() {
                return Err(StoreError::InvalidInput(
                    "non-selection display link forbids intent_bytes".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> StoreResult<()> {
        validate_id("owner", &self.owner)?;
        validate_id("session_id", &self.session_id)?;
        match self.kind {
            StreamKind::Audit | StreamKind::Display => {
                if !self.ledger.is_empty() {
                    return Err(StoreError::InvalidInput(
                        "audit and display streams require empty ledger".into(),
                    ));
                }
            }
            StreamKind::Usage => validate_id("usage ledger", &self.ledger)?,
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHeadEntry {
    pub key: StreamKey,
    pub seq: u64,
    pub chain: Option<Digest32>,
    pub checkpoint_seq: Option<u64>,
    pub checkpoint: Option<Digest32>,
    pub dashboard_through: Option<u64>,
}

impl StreamHeadEntry {
    /// Check a monotone usage summary CAS under the backend's writer fence.
    /// A lost commit acknowledgement must be observable without rewriting
    /// either the summary object or its head, even if newer events arrived.
    pub fn check_usage_checkpoint(
        &self,
        expected: u64,
        next: u64,
        summary: &[u8],
    ) -> StoreResult<Option<CommitOutcome<Self>>> {
        self.key.validate()?;
        if self.key.kind != StreamKind::Usage || next == 0 || next > self.seq || expected > next {
            return Err(StoreError::InvalidInput(
                "invalid usage checkpoint range".into(),
            ));
        }
        let current = self.checkpoint_seq.unwrap_or(0);
        if current > self.seq || self.checkpoint.is_some() != self.checkpoint_seq.is_some() {
            return Err(StoreError::Corrupt("inconsistent usage checkpoint".into()));
        }
        if current == next {
            if self.checkpoint != Some(Digest32::of_bytes(summary)) {
                return Err(StoreError::Conflict(
                    "usage checkpoint content differs".into(),
                ));
            }
            return Ok(Some(CommitOutcome {
                value: self.clone(),
                replayed: true,
                writes: WriteCounts::zero(),
            }));
        }
        if expected != current || next < current {
            return Err(StoreError::Conflict("stale usage checkpoint".into()));
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEventEntry {
    pub key: StreamKey,
    pub seq: u64,
    pub origin: String,
    pub input_hash: Digest32,
    pub body: Digest32,
    pub event_kind: String,
    pub prev_hash: Option<Digest32>,
    pub record_hash: Option<Digest32>,
    pub epoch: Option<u64>,
    pub turn_no: Option<u64>,
    pub round_no: Option<u64>,
    pub call_id: Option<String>,
    pub request_hash: Option<Digest32>,
    pub attempt: Option<String>,
    pub occurred_ms: u64,
    pub metrics_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayBlockEntry {
    pub owner: String,
    pub session_id: String,
    pub block_id: String,
    pub parent_block: Option<String>,
    pub block_type: String,
    pub content_ref: String,
    pub content_bytes: u64,
    pub seq: u64,
    pub occurred_ms: u64,
    pub attempt: String,
    pub stream_key: String,
    pub origin_scope: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayLinkKind {
    Checkpoint,
    AttemptParent,
    SelectionIntent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayLinkEntry {
    pub owner: String,
    pub session_id: String,
    pub kind: DisplayLinkKind,
    pub link_key: String,
    pub target: Option<String>,
    pub intent_bytes: Option<Vec<u8>>,
}

/// A stream publication with independently reusable contents. The same write
/// transaction owns the envelope, its bodies and the stream-specific metadata.
pub struct SegmentedEvent<'a> {
    pub key: StreamKey,
    pub expected_seq: u64,
    pub origin: String,
    pub input_hash: Digest32,
    pub envelope_bytes: &'a [u8],
    pub extra_blobs: Vec<Vec<u8>>,
    pub occurred_ms: u64,
    pub details: EventDetails,
}

/// Owned counterpart of `SegmentedEvent` for batched multi-event durable commits.
pub struct OwnedSegmentedEvent {
    pub key: StreamKey,
    pub expected_seq: u64,
    pub origin: String,
    pub input_hash: Digest32,
    pub envelope_bytes: Vec<u8>,
    pub extra_blobs: Vec<Vec<u8>>,
    pub occurred_ms: u64,
    pub details: EventDetails,
}

pub enum EventDetails {
    Audit {
        prev_hash: Option<Digest32>,
        record_hash: Option<Digest32>,
        segmented: bool,
    },
    Display {
        attempt: Option<String>,
        blocks: Vec<DisplayBlockEntry>,
        links: Vec<DisplayLinkEntry>,
        checkpoint: Option<Vec<u8>>,
    },
}

#[derive(Default)]
pub struct StreamFields {
    pub event_kind: String,
    pub prev_hash: Option<Digest32>,
    pub record_hash: Option<Digest32>,
    pub attempt: Option<String>,
    pub blocks: Vec<DisplayBlockEntry>,
    pub links: Vec<DisplayLinkEntry>,
    pub checkpoint: Option<Vec<u8>>,
}

pub const AUDIT_BODIES: &str = "audit_bodies_v1";

impl EventDetails {
    pub fn for_stream(self, kind: StreamKind, input_hash: Digest32) -> StoreResult<StreamFields> {
        match (kind, self) {
            (
                StreamKind::Audit,
                Self::Audit {
                    prev_hash,
                    record_hash,
                    segmented,
                },
            ) => Ok(StreamFields {
                event_kind: if segmented { AUDIT_BODIES } else { "audit" }.into(),
                prev_hash,
                record_hash,
                ..Default::default()
            }),
            (
                StreamKind::Display,
                Self::Display {
                    attempt,
                    blocks,
                    links,
                    checkpoint,
                },
            ) => Ok(StreamFields {
                event_kind: "display".into(),
                record_hash: Some(input_hash),
                attempt,
                blocks,
                links,
                checkpoint,
                ..Default::default()
            }),
            _ => Err(StoreError::InvalidInput(
                "event details disagree with stream kind".into(),
            )),
        }
    }
}
