//! Local implementation of injected Host shell and file capabilities.
//!
//! File access relies on OS user/ACL permissions; symbolic links and Windows
//! device/ADS aliases are rejected, and Shell working directories remain
//! workspace-relative without links. Process resources are bounded via OS limits.

mod cache;
#[cfg(windows)]
mod detached;
mod file;
mod filesystem;
mod jobs;
mod mutation;
mod net;
mod paths;
mod primitive;
mod process;
mod resource_policy;
mod resources;
mod search;
mod shell;
mod text;
mod workspace;

#[cfg(windows)]
pub use detached::DetachedChild;
pub use resource_policy::ResourceLimits;
pub use shell::NativeHost;
