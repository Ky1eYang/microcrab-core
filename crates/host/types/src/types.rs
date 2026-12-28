//! Common execution handle and capability identifiers.
use alloc::collections::BTreeSet;
use alloc::string::String;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HandleId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCategory {
    NotFound,
    Permission,
    Timeout,
    Cancelled,
    Conflict,
    Unsupported,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOS,
    Windows,
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub process_pty: bool,
    pub process_kill_tree: bool,
    pub fs_watch: bool,
    pub fs_symlink: bool,
    pub net_listen: bool,
    pub net_udp: bool,
    /// Canonical names such as `process.spawn` and `filesystem.read`; never a permission grant.
    pub supported_operations: BTreeSet<String>,
}

impl Capabilities {
    pub fn supports(&self, operation: &str) -> bool {
        self.supported_operations.contains(operation)
    }
}
