//! Inbox head, admission, and atomic batch commit IR value types.

use super::{Digest32, OwnerScope};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxHeadEntry {
    pub owner: String,
    pub session_id: String,
    pub agent: String,
    pub rev: u64,
    pub next_ordinal: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxStatus {
    Queued,
    Consumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxMessageEntry {
    pub owner: String,
    pub session_id: String,
    pub agent: String,
    pub message_op: String,
    pub ordinal: u64,
    pub receipt_seq: u64,
    pub input_hash: Digest32,
    pub status: InboxStatus,
    pub carrier: Option<Digest32>,
    pub dialogue_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxBatchRow {
    pub message_op: String,
    pub ordinal: u64,
    pub input_hash: Digest32,
    pub status: InboxStatus,
    pub carrier_bytes: Option<Vec<u8>>,
    pub dialogue_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxBatchCommit {
    pub owner: OwnerScope,
    pub session_id: String,
    pub agent: String,
    pub expected_rev: Option<u64>,
    pub next_rev: u64,
    pub next_ordinal: u64,
    pub complete: bool,
    pub rows: Vec<InboxBatchRow>,
}
