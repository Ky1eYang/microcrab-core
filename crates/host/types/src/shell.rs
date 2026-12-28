//! Shell capture wire DTOs.
use alloc::string::String;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellRequest {
    pub command: String,
    /// Relative paths resolve against the configured Host root.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Shared retained UTF-8 byte budget for stdout and stderr.
    pub output_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellPosition {
    pub line: u64,
    pub column: usize,
}

impl Default for ShellPosition {
    fn default() -> Self {
        Self { line: 1, column: 0 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredRange {
    pub through_line: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub next: ShellPosition,
    pub cursor: ShellPosition,
    pub expired: Option<ExpiredRange>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellCaptureStatus {
    pub closed: bool,
    pub cursor: ShellPosition,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub truncated: bool,
}
