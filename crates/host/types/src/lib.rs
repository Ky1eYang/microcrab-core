//! Pure `no_std + alloc` wire DTOs and identifiers for MicroCrab Host contracts.
#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod cache;
pub mod files;
pub mod filesystem;
pub mod mutation;
pub mod net;
pub mod paths;
pub mod process;
pub mod shell;
pub mod types;
pub mod web_transport;

pub use cache::{CachePointRequest, FileCachePoint, MAX_CACHE_POINT_BYTES};
pub use files::{
    GlobEntry, GlobEntryKind, GlobIgnoreRuleFile, GlobIgnoreSnapshot, GlobOutput, GlobRequest,
    GlobScanIncomplete, GlobScanReason, GrepMatch, GrepOutput, GrepRequest,
    MAX_GLOB_IGNORE_RULE_BYTES, MAX_GLOB_IGNORE_RULE_FILES, MAX_GLOB_IGNORE_RULE_LINES_PER_FILE,
    MAX_GLOB_IGNORED_PATH_BYTES, MAX_GLOB_IGNORED_PATHS, ReadOutput, ReadRequest,
    ResolvedGlobOutput, WriteOutput, WritePrecondition, WriteRequest, glob_ignore_rule_json_bytes,
    glob_ignored_path_json_bytes,
};
pub use filesystem::{
    DirEntry, FileHandle, FileKind, ListBatchEntry, ListOptions, ListStreamBatch, OpenOptions,
};
pub use microcrab_protocol::{
    ErrorReason, HostInfo, OsFamily, ReferenceCapabilities, ReferenceContent, ReferenceEntry,
    ReferenceError, ReferenceErrorKind, ReferenceInfo, ReferenceLimitDetails, ReferenceNodeKind,
    ReferencePatch, ReferencePayload, ReferenceProjection, ReferenceQuota, ReferenceWrite,
};
pub use mutation::{
    DeleteRequest, FileMutation, MAX_FILE_MUTATIONS, MAX_MUTATION_BYTES, MoveRequest,
    MutationOutput,
};
pub use net::{ListenerHandle, NetHostPattern, NetRule, SocketHandle, UdpSocketHandle};
pub use paths::{
    UNRESTRICTED_FILESYSTEM_DESCRIPTION, is_normalized_cache_path, is_normalized_file_path,
    is_portable_file_name,
};
pub use process::{
    EXEC_PIPE_LIMIT, ExitStatus, ProcessHandle, ProcessSpec, ProcessState, ProcessStatus, PtySize,
    Signal,
};
pub use shell::{ExpiredRange, ShellCaptureStatus, ShellOutput, ShellPosition, ShellRequest};
pub use types::{Capabilities, ErrorCategory, HandleId, Platform};
