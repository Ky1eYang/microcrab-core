//! Versioned Host contract shared by direct native and virtual browser transports.
#![forbid(unsafe_code)]
mod carrier;
mod codec;
pub use carrier::{decode_transfer_chunk, encode_transfer_chunk};
pub use codec::pb;
#[cfg(feature = "grpc")]
pub use codec::{HostBridge, HostBridgeClient, HostBridgeServer};
pub use codec::{
    decode_frame, decode_frame_with_native_control_features,
    decode_frame_with_web_transport_features, decode_frame_with_web_transport_version,
    encode_frame, encode_frame_with_native_control_features,
    encode_frame_with_web_transport_features, encode_frame_with_web_transport_version,
    frame_from_proto, frame_from_proto_with_native_control_features,
    frame_from_proto_with_web_transport_features, frame_from_proto_with_web_transport_version,
    frame_to_proto, frame_to_proto_with_native_control_features,
    frame_to_proto_with_web_transport_features, frame_to_proto_with_web_transport_version,
};
mod file_read;
pub use file_read::{
    FILE_READ_V1, FileReadPart, FileReadReply, FileReadRequest, NativeControlFeatures,
    file_read_v1_negotiated,
};
mod web_transport;
pub use web_transport::{
    WEB_TRANSPORT_V1, WebTransportFeatures, WebTransportRequest, web_transport_v1_negotiated,
};
mod cause;
mod digest;
pub use cause::HostCause;
pub use digest::{descriptor_fingerprint, descriptor_matches_pin, payload_digest, sha256};
use microcrab_host_api::{
    GlobIgnoreRuleFile, GlobRequest, GrepRequest, HostInfo, ReadRequest, WriteRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_FRAME_BYTES: usize = 131072;
pub const MAX_CHUNK_BYTES: usize = 16384;
pub const MAX_TRANSFER_BYTES: usize = 67108864;
pub const MAX_PENDING_REQUESTS: usize = 32;
/// Per-Control capability returned only after Pair/Resume authentication. Execute
/// must present it; a workspace's public lease counter is never authentication.
pub const GRPC_EXECUTE_TOKEN_HEADER: &str = "x-microcrab-execute-token";
/// Offer and acknowledgment on authenticated gRPC Control only. A route-local
/// negotiation, not a change to the immutable execution descriptor or pin.
pub const GRPC_PRIVATE_FILE_HEADER: &str = "x-microcrab-private-file";
pub const GRPC_PRIVATE_FILE_V1: &str = "1";
/// Offer and acknowledgment on authenticated gRPC Control only. Keep this
/// additive operation off the immutable descriptor and its existing pins.
pub const GRPC_GLOB_IGNORE_HEADER: &str = "x-microcrab-glob-ignore";
pub const GRPC_GLOB_IGNORE_V1: &str = "1";
/// Separate acknowledgment: old peers supporting rule files do not support resolved paths.
pub const GRPC_GLOB_PATHS_HEADER: &str = "x-microcrab-glob-paths";
pub const GRPC_GLOB_PATHS_V1: &str = "1";
pub const MAX_PRIVATE_FILE_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_PRIVATE_FILE_PATH_BYTES: usize = 4096;
pub const MAX_PRIVATE_FILE_BUDGET_MS: u32 = 30_000;
mod scope;
pub use scope::{
    BindingScope, ConversationScope, ConversationScopeKind, ConversationScopeVersion, ProjectScope,
};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostDescriptor {
    pub protocol_version: u32,
    pub host_id: String,
    pub workspace_id: String,
    pub bridge_instance_id: String,
    pub workspace_root: String,
    pub platform: String,
    pub info: HostInfo,
    pub tool_capabilities: Vec<String>,
    pub supported_primitives: Vec<String>,
    pub descriptor_digest: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unsupported,
    Denied,
    Timeout,
    Cancelled,
    Conflict,
    InvalidRequest,
    Limit,
    Io,
    Disconnected,
    LeaseExpired,
    OutcomeUnknown,
    OperationConflict,
    NotFound,
    PairingDenied,
    WorkspaceDenied,
    BindingMismatch,
}
/// Safe bridge evidence: identifiers and closed vocabulary only, never request content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BridgeDiagnostic {
    pub event_id: String,
    pub timestamp_ms: u64,
    pub bridge_instance_id: String,
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    pub lease_generation: String,
    pub method: Option<String>,
    pub phase: BridgeDiagnosticPhase,
    pub error_code: Option<ErrorCode>,
    pub elapsed_ms: Option<u64>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BridgeDiagnosticPhase {
    OperationFailed,
    CancelReceived,
    ConnectionClosed,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<HostCause>,
}
impl WireError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: microcrab_protocol::diagnostic::sanitize(&message.into(), 4096),
            cause: None,
        }
    }
    pub fn with_cause(mut self, cause: Option<HostCause>) -> Self {
        self.cause = cause;
        self
    }
}
impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for WireError {}
pub mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
        }
        out
    }

    pub fn decode(input: &str) -> Result<Vec<u8>, &'static str> {
        let bytes = input.as_bytes();
        if !bytes.len().is_multiple_of(4) {
            return Err("invalid base64 length");
        }
        let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
        for chunk in bytes.chunks_exact(4) {
            let val = |c: u8| -> Result<Option<u8>, &'static str> {
                match c {
                    b'A'..=b'Z' => Ok(Some(c - b'A')),
                    b'a'..=b'z' => Ok(Some(c - b'a' + 26)),
                    b'0'..=b'9' => Ok(Some(c - b'0' + 52)),
                    b'+' => Ok(Some(62)),
                    b'/' => Ok(Some(63)),
                    b'=' => Ok(None),
                    _ => Err("invalid base64 character"),
                }
            };
            let v0 = val(chunk[0])?.ok_or("unexpected base64 padding")?;
            let v1 = val(chunk[1])?.ok_or("unexpected base64 padding")?;
            let v2 = val(chunk[2])?;
            let v3 = val(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            match (v2, v3) {
                (Some(a), Some(b)) => {
                    out.push((v1 << 4) | (a >> 2));
                    out.push((a << 6) | b);
                }
                (Some(a), None) => out.push((v1 << 4) | (a >> 2)),
                (None, None) => {}
                (None, Some(_)) => return Err("invalid base64 padding"),
            }
        }
        Ok(out)
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        decode(&encoded).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FsBytesReply {
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FsTempReply {
    pub path: String,
    pub handle: microcrab_host_api::filesystem::FileHandle,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetBytesReply {
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetAcceptReply {
    pub handle: microcrab_host_api::net::SocketHandle,
    pub peer: std::net::SocketAddr,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetDatagramReply {
    pub addr: std::net::SocketAddr,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "method",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum HostRequest {
    CachePoint(microcrab_host_api::CachePointRequest),
    Read(ReadRequest),
    Write(WriteRequest),
    PreflightMutations {
        requests: Vec<microcrab_host_api::FileMutation>,
    },
    Mutate(microcrab_host_api::FileMutation),
    Glob(GlobRequest),
    GlobIgnoreSnapshot,
    GlobWithIgnoreRules {
        request: GlobRequest,
        rules: Vec<GlobIgnoreRuleFile>,
    },
    GlobIgnoredPaths,
    GlobWithIgnoredPaths {
        request: GlobRequest,
        paths: Vec<String>,
    },
    Grep(GrepRequest),
    Normalize {
        path: String,
    },
    ReadFile {
        path: String,
        max_bytes: u32,
    },
    Stat {
        path: String,
    },
    FsList {
        path: String,
        options: microcrab_host_api::filesystem::ListOptions,
    },
    FsListStreamOpen {
        paths: Vec<String>,
        options: microcrab_host_api::filesystem::ListOptions,
        batch_size: u32,
    },
    FsListStreamRead {
        handle: microcrab_host_api::HandleId,
        max_entries: u32,
    },
    FsListStreamClose {
        handle: microcrab_host_api::HandleId,
    },
    FsOpen {
        path: String,
        options: microcrab_host_api::filesystem::OpenOptions,
    },
    FsRead {
        handle: microcrab_host_api::filesystem::FileHandle,
        offset: u64,
        len: u32,
    },
    FsWrite {
        handle: microcrab_host_api::filesystem::FileHandle,
        offset: u64,
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    FsFsync {
        handle: microcrab_host_api::filesystem::FileHandle,
    },
    FsClose {
        handle: microcrab_host_api::filesystem::FileHandle,
    },
    FsMkdir {
        path: String,
        recursive: bool,
    },
    FsRename {
        from: String,
        to: String,
    },
    FsRemove {
        path: String,
        recursive: bool,
    },
    FsCreateTemp {
        dir: String,
    },
    FsAtomicWrite {
        path: String,
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    NetResolve {
        host: String,
    },
    NetConnectTcp {
        address: std::net::SocketAddr,
    },
    NetListenTcp {
        address: std::net::SocketAddr,
    },
    NetAccept {
        listener: microcrab_host_api::net::ListenerHandle,
    },
    NetRead {
        socket: microcrab_host_api::net::SocketHandle,
        max_bytes: u32,
    },
    NetWrite {
        socket: microcrab_host_api::net::SocketHandle,
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    NetCloseSocket {
        socket: microcrab_host_api::net::SocketHandle,
    },
    NetCloseListener {
        listener: microcrab_host_api::net::ListenerHandle,
    },
    NetBindUdp {
        address: std::net::SocketAddr,
    },
    NetSendTo {
        socket: microcrab_host_api::net::UdpSocketHandle,
        address: std::net::SocketAddr,
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    NetRecvFrom {
        socket: microcrab_host_api::net::UdpSocketHandle,
        max_bytes: u32,
    },
    NetCloseUdp {
        socket: microcrab_host_api::net::UdpSocketHandle,
    },
    ProcessSpawn(microcrab_host_api::process::ProcessSpec),
    ShellLaunch(microcrab_host_api::ShellRequest),
    ProcessInventory,
    ProcessStatus {
        handle: microcrab_host_api::process::ProcessHandle,
    },
    ProcessPid {
        handle: microcrab_host_api::process::ProcessHandle,
    },
    ProcessWait {
        handle: microcrab_host_api::process::ProcessHandle,
    },
    ProcessSignal {
        handle: microcrab_host_api::process::ProcessHandle,
        signal: microcrab_host_api::process::Signal,
    },
    ProcessKill {
        handle: microcrab_host_api::process::ProcessHandle,
        force: bool,
    },
    ProcessRelease {
        handle: microcrab_host_api::process::ProcessHandle,
    },
    ProcessWrite {
        handle: microcrab_host_api::process::ProcessHandle,
        data: Vec<u8>,
    },
    ProcessCloseStdin {
        handle: microcrab_host_api::process::ProcessHandle,
    },
    ProcessResize {
        handle: microcrab_host_api::process::ProcessHandle,
        rows: u16,
        cols: u16,
    },
    /// Taking a raw pipe is exclusive. Cursor reads (`offset: Some(..)`) are
    /// non-consuming and repeatable over the Host's bounded ring buffer.
    ProcessStreamOpen {
        handle: microcrab_host_api::process::ProcessHandle,
        stderr: bool,
    },
    ProcessStreamRead {
        handle: microcrab_host_api::process::ProcessHandle,
        stderr: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        max_bytes: u32,
    },
    ShellCaptureStatus {
        handle: microcrab_host_api::process::ProcessHandle,
    },
    ShellRead {
        handle: microcrab_host_api::process::ProcessHandle,
        from: Option<microcrab_host_api::ShellPosition>,
    },
    ShellDrain {
        handle: microcrab_host_api::process::ProcessHandle,
        max_bytes: u32,
    },
    ShellWrite {
        handle: microcrab_host_api::process::ProcessHandle,
        data: Vec<u8>,
        eof: bool,
    },
    Recovery,
    /// Settle one fenced original intent without replaying its payload.
    SettleUnknown {
        operation_id: String,
        payload_digest: String,
        scope: BindingScope,
    },
    WebTransport(WebTransportRequest),
    Unsupported {
        owner: String,
        operation: String,
    },
}
macro_rules! host_request_method_names {
    ($($request:pat => $name:literal),+ $(,)?) => {
        /// Closed protocol vocabulary; safe to record without serializing parameters.
        pub fn method_name(&self) -> &'static str {
            match self {
                $($request => $name,)+
            }
        }

        /// Validate a method name carried by a diagnostic from another peer.
        pub fn is_method_name(name: &str) -> bool {
            matches!(name, $($name)|+)
        }
    };
}

impl HostRequest {
    host_request_method_names! {
        Self::CachePoint(_) => "cache_point",
        Self::Read(_) => "read",
        Self::Write(_) => "write",
        Self::PreflightMutations { .. } => "preflight_mutations",
        Self::Mutate(_) => "mutate",
        Self::Glob(_) => "glob",
        Self::GlobIgnoreSnapshot => "glob_ignore_snapshot",
        Self::GlobWithIgnoreRules { .. } => "glob_with_ignore_rules",
        Self::GlobIgnoredPaths => "glob_ignored_paths",
        Self::GlobWithIgnoredPaths { .. } => "glob_with_ignored_paths",
        Self::Grep(_) => "grep",
        Self::Normalize { .. } => "normalize",
        Self::ReadFile { .. } => "read_file",
        Self::Stat { .. } => "stat",
        Self::FsList { .. } => "fs_list",
        Self::FsListStreamOpen { .. } => "fs_list_stream_open",
        Self::FsListStreamRead { .. } => "fs_list_stream_read",
        Self::FsListStreamClose { .. } => "fs_list_stream_close",
        Self::FsOpen { .. } => "fs_open",
        Self::FsRead { .. } => "fs_read",
        Self::FsWrite { .. } => "fs_write",
        Self::FsFsync { .. } => "fs_fsync",
        Self::FsClose { .. } => "fs_close",
        Self::FsMkdir { .. } => "fs_mkdir",
        Self::FsRename { .. } => "fs_rename",
        Self::FsRemove { .. } => "fs_remove",
        Self::FsCreateTemp { .. } => "fs_create_temp",
        Self::FsAtomicWrite { .. } => "fs_atomic_write",
        Self::NetResolve { .. } => "net_resolve",
        Self::NetConnectTcp { .. } => "net_connect_tcp",
        Self::NetListenTcp { .. } => "net_listen_tcp",
        Self::NetAccept { .. } => "net_accept",
        Self::NetRead { .. } => "net_read",
        Self::NetWrite { .. } => "net_write",
        Self::NetCloseSocket { .. } => "net_close_socket",
        Self::NetCloseListener { .. } => "net_close_listener",
        Self::NetBindUdp { .. } => "net_bind_udp",
        Self::NetSendTo { .. } => "net_send_to",
        Self::NetRecvFrom { .. } => "net_recv_from",
        Self::NetCloseUdp { .. } => "net_close_udp",
        Self::ProcessSpawn(_) => "process_spawn",
        Self::ShellLaunch(_) => "shell_launch",
        Self::ProcessInventory => "process_inventory",
        Self::ProcessStatus { .. } => "process_status",
        Self::ProcessPid { .. } => "process_pid",
        Self::ProcessWait { .. } => "process_wait",
        Self::ProcessSignal { .. } => "process_signal",
        Self::ProcessKill { .. } => "process_kill",
        Self::ProcessRelease { .. } => "process_release",
        Self::ProcessWrite { .. } => "process_write",
        Self::ProcessCloseStdin { .. } => "process_close_stdin",
        Self::ProcessResize { .. } => "process_resize",
        Self::ProcessStreamOpen { .. } => "process_stream_open",
        Self::ProcessStreamRead { .. } => "process_stream_read",
        Self::ShellCaptureStatus { .. } => "shell_capture_status",
        Self::ShellRead { .. } => "shell_read",
        Self::ShellDrain { .. } => "shell_drain",
        Self::ShellWrite { .. } => "shell_write",
        Self::Recovery => "recovery",
        Self::SettleUnknown { .. } => "settle_unknown",
        Self::WebTransport(_) => "web_transport",
        Self::Unsupported { .. } => "unsupported",
    }
    /// Reserved bounded admission keeps cancellation/cleanup and ownership
    /// observation reachable when ordinary requests occupy every data slot.
    pub fn is_control(&self) -> bool {
        matches!(
            self,
            Self::FsClose { .. }
                | Self::FsListStreamClose { .. }
                | Self::NetCloseSocket { .. }
                | Self::NetCloseListener { .. }
                | Self::NetCloseUdp { .. }
                | Self::ProcessKill { .. }
                | Self::ProcessRelease { .. }
                | Self::ProcessSignal { .. }
                | Self::ProcessStatus { .. }
                | Self::ProcessPid { .. }
                | Self::ShellCaptureStatus { .. }
                | Self::ProcessInventory
                | Self::Recovery
                | Self::SettleUnknown { .. }
                | Self::WebTransport(WebTransportRequest::WsClose { .. } | WebTransportRequest::ReleaseScope { .. })
        )
    }
    /// Blocking stream/socket reads may wait quietly until data arrives or owner cancels.
    pub fn is_blocking_read(&self) -> bool {
        matches!(
            self,
            Self::ProcessStreamRead { .. }
                | Self::NetRead { .. }
                | Self::NetAccept { .. }
                | Self::NetRecvFrom { .. }
        )
    }
    /// These requests are correlated in memory only. Never persist a receipt,
    /// extend their lifetime across lease changes, or replay them.
    pub fn is_ephemeral(&self) -> bool {
        matches!(self, Self::WebTransport(_))
    }
    pub fn is_process_operation(&self) -> bool {
        matches!(
            self,
            Self::ProcessStatus { .. }
                | Self::ProcessPid { .. }
                | Self::ProcessWait { .. }
                | Self::ProcessSignal { .. }
                | Self::ProcessKill { .. }
                | Self::ProcessRelease { .. }
                | Self::ProcessWrite { .. }
                | Self::ProcessCloseStdin { .. }
                | Self::ProcessResize { .. }
                | Self::ProcessStreamOpen { .. }
                | Self::ProcessStreamRead { .. }
                | Self::ShellCaptureStatus { .. }
                | Self::ShellRead { .. }
                | Self::ShellDrain { .. }
                | Self::ShellWrite { .. }
        )
    }
    /// Consuming output keeps immutable intent/deduplication, but uncertainty
    /// belongs only to this output cursor/pipe. It cannot fence other processes,
    /// workspace writes, or positively owned kill/release cleanup.
    pub fn consumption_key(&self) -> Option<String> {
        match self {
            Self::ShellDrain { handle, .. } => Some(format!("shell:{}", handle.0.0)),
            Self::ProcessStreamOpen { handle, stderr } => {
                Some(format!("pipe:{}:{}", handle.0.0, stderr))
            }
            Self::ProcessStreamRead {
                handle,
                stderr,
                offset: None,
                ..
            } => Some(format!("pipe:{}:{}", handle.0.0, stderr)),
            _ => None,
        }
    }
    pub fn is_start(&self) -> bool {
        matches!(self, Self::ProcessSpawn(_) | Self::ShellLaunch(_))
    }
    /// Whether this operation needs an immutable intent and no-replay receipt.
    /// Consuming output is an effect even when no persistent file is changed:
    /// retrying a drain or raw pipe read could otherwise consume different bytes.
    pub fn is_mutation(&self) -> bool {
        self.is_start()
            || matches!(
                self,
                Self::Write(_)
                    | Self::Mutate(_)
                    | Self::FsWrite { .. }
                    | Self::FsMkdir { .. }
                    | Self::FsRename { .. }
                    | Self::FsRemove { .. }
                    | Self::FsAtomicWrite { .. }
                    | Self::ProcessSignal { .. }
                    | Self::ProcessKill { .. }
                    | Self::ProcessRelease { .. }
                    | Self::ProcessWrite { .. }
                    | Self::ProcessCloseStdin { .. }
                    | Self::ProcessResize { .. }
                    | Self::ProcessStreamOpen { .. }
                    | Self::ProcessStreamRead { offset: None, .. }
                    | Self::ShellDrain { .. }
                    | Self::ShellWrite { .. }
            )
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferRef {
    pub transfer_id: String,
    pub byte_length: u64,
    pub sha256: String,
    pub kind: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", content = "result", rename_all = "snake_case")]
pub enum ReceiptState {
    Intent,
    Completed(Result<Value, WireError>),
    Indeterminate,
    FailedUnknown {
        reason: WireError,
        effects_may_have_occurred: bool,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationReceipt {
    pub operation_id: String,
    pub payload_digest: String,
    pub scope: BindingScope,
    pub state: ReceiptState,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessStarted {
    pub handle: microcrab_host_api::process::ProcessHandle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub revision: u64,
}
pub type HostReply = Result<Value, WireError>;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostFrame {
    Inspect {
        request: InspectRequest,
    },
    Inspected {
        request_id: String,
        result: Result<HostDescriptor, WireError>,
    },
    HandshakeRejected {
        error: WireError,
    },
    Pair {
        token: String,
        scope: BindingScope,
        #[serde(default)]
        directory: Option<String>,
        #[serde(default)]
        expected_host_id: Option<String>,
        #[serde(default)]
        expected_workspace_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_descriptor_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_workspace_root: Option<String>,
    },
    Resume {
        credential: String,
        scope: BindingScope,
        #[serde(default)]
        directory: Option<String>,
        #[serde(default)]
        expected_host_id: Option<String>,
        #[serde(default)]
        expected_workspace_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_descriptor_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_workspace_root: Option<String>,
    },
    WorkspaceBound {
        descriptor: HostDescriptor,
        project_id: String,
        backend_id: String,
    },
    Hello {
        descriptor: HostDescriptor,
        credential: String,
        lease_generation: String,
    },
    Request {
        request_id: String,
        operation_id: String,
        lease_generation: String,
        remaining_budget_ms: u32,
        method: HostRequest,
    },
    #[serde(skip)]
    FileReadRequest {
        read_id: [u8; 16],
        lease_generation: String,
        request: FileReadRequest,
    },
    #[serde(skip)]
    FileReadReply {
        read_id: [u8; 16],
        lease_generation: String,
        reply: FileReadReply,
    },
    Response {
        request_id: String,
        operation_id: String,
        result: HostReply,
    },
    Cancel {
        request_id: String,
        lease_generation: String,
    },
    Status {
        request_id: String,
        operation_id: String,
        lease_generation: String,
    },
    Receipt {
        request_id: String,
        receipt: Option<OperationReceipt>,
    },
    Diagnostic {
        event: BridgeDiagnostic,
    },
    ProcessChanged {
        lease_generation: String,
        handle: microcrab_host_api::process::ProcessHandle,
        revision: u64,
    },
    Ping {
        lease_generation: String,
    },
    Pong {
        lease_generation: String,
    },
    TransferChunk {
        transfer_id: String,
        sequence: u32,
        data: Vec<u8>,
        eof: bool,
    },
    Detach {
        lease_generation: String,
    },
}

/// One bounded raw stream read, with EOF distinct from an empty data chunk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessChunk {
    pub data: Vec<u8>,
    pub eof: bool,
    #[serde(default)]
    pub next_offset: u64,
    #[serde(default)]
    pub dropped: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use microcrab_host_api::{HandleId, process::ProcessHandle};
    #[test]
    fn shared_process_identity_round_trips_and_pipe_reads_are_effects() {
        let handle = ProcessHandle(HandleId((1_u64 << 53) - 1));
        let request = HostRequest::ShellWrite {
            handle,
            data: vec![0, 255],
            eof: true,
        };
        let decoded: HostRequest =
            serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
        assert!(
            matches!(decoded, HostRequest::ShellWrite { handle: actual, .. } if actual == handle)
        );
        assert!(request.is_process_operation());
        assert!(request.is_mutation());
        let read = HostRequest::ProcessStreamRead {
            handle,
            stderr: false,
            offset: None,
            max_bytes: MAX_CHUNK_BYTES as u32,
        };
        assert!(
            read.is_mutation(),
            "legacy non-cursor raw reads must retain no-replay receipts"
        );
        let cursor_read = HostRequest::ProcessStreamRead {
            handle,
            stderr: false,
            offset: Some(0),
            max_bytes: MAX_CHUNK_BYTES as u32,
        };
        assert!(
            !cursor_read.is_mutation(),
            "cursor-based non-consuming raw reads must not consume durable receipt slots"
        );
        assert!(cursor_read.consumption_key().is_none());
        assert!(
            HostRequest::ShellDrain {
                handle,
                max_bytes: MAX_CHUNK_BYTES as u32,
            }
            .is_mutation(),
            "consuming shell drains must retain no-replay receipts"
        );
        assert!(!HostRequest::ShellRead { handle, from: None }.is_mutation());
        assert!(!HostRequest::ProcessStatus { handle }.is_mutation());
        assert!(HostRequest::ProcessSpawn(Default::default()).is_start());
        assert!(
            HostRequest::ShellLaunch(microcrab_host_api::ShellRequest {
                command: "echo".into(),
                cwd: None,
                output_bytes: 16
            })
            .is_start()
        );
    }
    #[test]
    fn retired_shell_job_wire_operations_are_rejected() {
        for method in ["shell", "start_job", "job_status", "job_release"] {
            let payload = serde_json::json!({"method": method, "params": {}});
            assert!(serde_json::from_value::<HostRequest>(payload).is_err());
        }
    }

    #[test]
    fn fs_and_net_wire_operations_classify_controls_blocking_reads_and_b64() {
        let sock = microcrab_host_api::SocketHandle(HandleId(9));
        let udp = microcrab_host_api::UdpSocketHandle(HandleId(10));
        let fh = microcrab_host_api::filesystem::FileHandle(HandleId(11));

        assert!(HostRequest::FsClose { handle: fh }.is_control());
        assert!(HostRequest::NetCloseSocket { socket: sock }.is_control());
        assert!(HostRequest::NetCloseUdp { socket: udp }.is_control());
        assert!(HostRequest::NetRead { socket: sock, max_bytes: 64 }.is_blocking_read());
        assert!(HostRequest::NetRecvFrom { socket: udp, max_bytes: 64 }.is_blocking_read());
        assert!(HostRequest::FsAtomicWrite {
            path: "a".into(),
            data: b"hello".to_vec(),
        }
        .is_mutation());

        let write_req = HostRequest::NetWrite {
            socket: sock,
            data: vec![0, 1, 254, 255],
        };
        let encoded = serde_json::to_vec(&write_req).unwrap();
        let decoded: HostRequest = serde_json::from_slice(&encoded).unwrap();
        assert!(matches!(
            decoded,
            HostRequest::NetWrite { socket, data } if socket == sock && data == vec![0, 1, 254, 255]
        ));
    }
}

/// Authentication for descriptor inspection grants no execution authority.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InspectAuthentication {
    Pair { token: String },
    Resume { credential: String },
}
impl std::fmt::Debug for InspectAuthentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Pair { .. } => "Pair { token: [redacted] }",
            Self::Resume { .. } => "Resume { credential: [redacted] }",
        })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectRequest {
    pub request_id: String,
    pub authentication: InspectAuthentication,
    pub scope: BindingScope,
    pub directory: Option<String>,
    pub expected_host_id: Option<String>,
    pub expected_workspace_id: Option<String>,
}
impl InspectRequest {
    pub fn new(request_id: String, handshake: &HostFrame) -> Result<Self, WireError> {
        let (authentication, scope, directory, expected_host_id, expected_workspace_id) =
            match handshake {
                HostFrame::Pair {
                    token,
                    scope,
                    directory,
                    expected_host_id,
                    expected_workspace_id,
                    ..
                } => (
                    InspectAuthentication::Pair {
                        token: token.clone(),
                    },
                    scope,
                    directory,
                    expected_host_id,
                    expected_workspace_id,
                ),
                HostFrame::Resume {
                    credential,
                    scope,
                    directory,
                    expected_host_id,
                    expected_workspace_id,
                    ..
                } => (
                    InspectAuthentication::Resume {
                        credential: credential.clone(),
                    },
                    scope,
                    directory,
                    expected_host_id,
                    expected_workspace_id,
                ),
                _ => {
                    return Err(WireError::new(
                        ErrorCode::InvalidRequest,
                        "inspection requires Pair or Resume intent",
                    ));
                }
            };
        let request = Self {
            request_id,
            authentication,
            scope: scope.clone(),
            directory: directory.clone(),
            expected_host_id: expected_host_id.clone(),
            expected_workspace_id: expected_workspace_id.clone(),
        };
        request.validate()?;
        Ok(request)
    }
    pub fn validate(&self) -> Result<(), WireError> {
        if self.request_id.is_empty()
            || self.request_id.len() > 128
            || !self
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !self.scope.valid()
            || !self.scope.is_project()
        {
            return Err(WireError::new(
                ErrorCode::InvalidRequest,
                "invalid inspection identity or scope",
            ));
        }
        Ok(())
    }
    /// Reconstruct only the intended authentication, never an inspected execution grant.
    pub fn handshake(&self) -> HostFrame {
        match &self.authentication {
            InspectAuthentication::Pair { token } => HostFrame::Pair {
                token: token.clone(),
                scope: self.scope.clone(),
                directory: self.directory.clone(),
                expected_host_id: self.expected_host_id.clone(),
                expected_workspace_id: self.expected_workspace_id.clone(),
                expected_descriptor_digest: None,
                expected_workspace_root: None,
            },
            InspectAuthentication::Resume { credential } => HostFrame::Resume {
                credential: credential.clone(),
                scope: self.scope.clone(),
                directory: self.directory.clone(),
                expected_host_id: self.expected_host_id.clone(),
                expected_workspace_id: self.expected_workspace_id.clone(),
                expected_descriptor_digest: None,
                expected_workspace_root: None,
            },
        }
    }
}
