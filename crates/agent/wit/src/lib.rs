//! Standard agent, host and session Component Model contract constants.

pub const ABI_VERSION: &str = "0.11.0";
pub const HOST_INFO_INTERFACE: &str = "microcrab:host/host-info@0.2.0";
pub const HOST_PROCESS_INTERFACE: &str = "microcrab:host/process@0.2.0";
pub const HOST_FS_INTERFACE: &str = "microcrab:host/fs@0.2.0";
pub const HOST_FS_ASYNC_INTERFACE: &str = "microcrab:host/fs-async@0.2.0";
pub const HOST_NET_INTERFACE: &str = "microcrab:host/net@0.2.0";
pub const SESSION_TYPES_INTERFACE: &str = "microcrab:session/types@0.6.0";
pub const SESSION_INTERFACE: &str = "microcrab:session/session@0.6.0";
pub const MUTATION_INTERFACE: &str = "microcrab:agent/mutation@0.11.0";
pub const TOOL_CONTENT_INTERFACE: &str = "microcrab:agent/tool-content@0.11.1";
pub const FRAMED_INVOKE_INTERFACE: &str = "microcrab:agent/framed-invoke@0.11.1";
pub const LIFECYCLE_INTERFACE: &str = "microcrab:agent/lifecycle@0.11.2";
pub const EXECUTE_MODE: &str = "execute";
pub const WIT_SOURCE: &str = include_str!("../wit/agent.wit");
pub const FRAMED_WIT_SOURCE: &str = include_str!("../framed/agent.wit");
pub const LIFECYCLE_WIT_SOURCE: &str = include_str!("../lifecycle/agent.wit");
