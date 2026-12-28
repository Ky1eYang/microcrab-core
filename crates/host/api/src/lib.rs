//! Composable execution contracts; authorization and auditing belong to Runtime.
#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
mod facade;
pub mod files;
pub mod filesystem;
#[cfg(feature = "std")]
pub mod host_reference;
#[cfg(feature = "std")]
pub mod markdown;
pub mod net;
pub mod process;
#[cfg(feature = "std")]
pub mod reference;
pub mod shell;
#[cfg(feature = "std")]
mod tool;
#[cfg(feature = "std")]
pub mod tool_api;
pub mod types;
pub mod web_transport;

pub use microcrab_host_types::cache::{
    CachePointRequest, FileCachePoint, MAX_CACHE_POINT_BYTES,
};
pub use microcrab_host_types::mutation::{
    DeleteRequest, FileMutation, MAX_FILE_MUTATIONS, MAX_MUTATION_BYTES, MoveRequest,
    MutationOutput,
};
pub use microcrab_host_types::paths::{
    UNRESTRICTED_FILESYSTEM_DESCRIPTION, is_normalized_cache_path, is_normalized_file_path,
    is_portable_file_name,
};
pub use microcrab_protocol::{
    ErrorReason, HostInfo, OsFamily, ReferenceCapabilities, ReferenceContent, ReferenceEntry,
    ReferenceError, ReferenceErrorKind, ReferenceInfo, ReferenceLimitDetails, ReferenceNodeKind,
    ReferencePatch, ReferencePayload, ReferenceProjection, ReferenceQuota, ReferenceWrite,
};
pub use files::{
    GlobEntry, GlobEntryKind, GlobIgnoreRuleFile, GlobIgnoreSnapshot, GlobOutput, GlobRequest,
    GlobScanIncomplete, GlobScanReason, GrepMatch, GrepOutput, GrepRequest,
    MAX_GLOB_IGNORE_RULE_BYTES, MAX_GLOB_IGNORE_RULE_FILES, MAX_GLOB_IGNORE_RULE_LINES_PER_FILE,
    MAX_GLOB_IGNORED_PATH_BYTES, MAX_GLOB_IGNORED_PATHS, ReadOutput, ReadRequest,
    ResolvedGlobOutput, WriteOutput, WritePrecondition, WriteRequest, glob_ignore_rule_json_bytes,
    glob_ignored_path_json_bytes,
};
#[cfg(feature = "std")]
pub use files::{validate_glob_ignore_rules, validate_glob_ignored_paths};
pub use net::{ListenerHandle, NetHostPattern, NetRule, SocketHandle, UdpSocketHandle};
#[cfg(feature = "std")]
pub use net::{Datagram, NetApi, NetPolicy};
pub use types::{Capabilities, ErrorCategory, HandleId, Platform};
#[cfg(feature = "std")]
pub use types::{BoxStream, CancelToken, HostError, OpContext};
#[cfg(feature = "std")]
pub use bytes::Bytes;
#[cfg(feature = "std")]
pub use facade::HostAPI;
#[cfg(feature = "std")]
pub use filesystem::FsApi;
#[cfg(feature = "std")]
pub use futures_util::{Stream, stream};
#[cfg(feature = "std")]
pub use host_reference::{HostMarkdownReference, HostReferenceSpec, HostSkillsReference};
#[cfg(feature = "std")]
pub use process::ProcessApi;
#[cfg(feature = "std")]
pub use reference::{CompositeReference, DynReference, Reference};
#[cfg(feature = "std")]
pub use shell::{PrivateShellRequest, ShellApi};
pub use shell::{ExpiredRange, ShellCaptureStatus, ShellOutput, ShellPosition, ShellRequest};
#[cfg(feature = "std")]
pub use tool::{Host, PrivateFileBuffer, ToolError, WorkspaceFile, WorkspaceSnapshot};
#[cfg(feature = "std")]
pub use tool_api::FileMutationApi;
