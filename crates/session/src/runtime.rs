//! Admitted-turn execution and its tool catalog.
pub(crate) mod cache;
pub(crate) mod collaboration;
pub mod control_model;
pub mod execution;
pub(crate) mod handler;
pub mod journal;
pub(crate) mod lifecycle;
pub mod messaging;
#[cfg(feature = "wasm")]
pub(crate) mod round_snapshot;
pub mod slash;
pub mod subagents;
pub mod tool;
pub(crate) mod vault_engine;
pub(crate) mod vault_projection;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use handler::{Runtime, RuntimeHandler, TurnOutcome, TurnStopReason};
pub use tool::{
    AdmittedDialogueReply, BuiltinTool, DialogueReplyAdapter, DialogueReplyPosition,
    DialogueReplyReceipt, DialogueReplyRegistration, DialogueReplyRequest,
    MAX_DIALOGUE_REPLY_RECEIPT_BYTES, ToolOrigin, ToolRegistration, builtin_tools,
};
