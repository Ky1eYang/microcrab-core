//! Storage IR, content framing, memory reference model, and durable adapter traits.
//! Runtime recovery remains authoritative for Host restoration; history selection
//! is published only after the Journal acknowledgement of successful recovery.
#![forbid(unsafe_code)]
pub mod audit;
pub mod bodies;
pub mod display;
pub mod history;
pub mod ir;
pub mod usage;

pub use history::{
    AuditAnchor, CreatorJournal, JournalCursor, ModelSelection, Travel, inspect_request_heads,
    inspect_turn_end_fork_point, load_history_point, read_inbox_bytes,
};
