//! Structured process wire DTOs and handle types.
use crate::types::HandleId;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProcessHandle(pub HandleId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Signal {
    Term,
    Kill,
    Int,
    Hup,
    Usr1,
    Usr2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySize {
    pub rows: u16,
    pub cols: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub pty: Option<PtySize>,
    #[serde(default)]
    pub detach_descendants: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitStatus {
    /// The actual operating-system exit code, when available.
    pub code: Option<i32>,
    /// Native termination signal when reported. Kill also records a known Host
    /// force-termination operation selected before terminal publication, including
    /// on Windows; it does not claim a Windows OS signal or prove the leader's
    /// death was caused by that operation when natural exit raced termination.
    pub signal: Option<Signal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum ProcessState {
    Running,
    Exited { status: ExitStatus },
    Failed { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessStatus {
    /// Present only when the backend owns a real operating-system process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(flatten)]
    pub state: ProcessState,
    pub elapsed_s: u64,
}

/// A conservative bound for each captured pipe in the convenience helper.
/// A backend with a smaller resource budget must enforce its own tighter bound.
pub const EXEC_PIPE_LIMIT: usize = 16 * 1024 * 1024;
