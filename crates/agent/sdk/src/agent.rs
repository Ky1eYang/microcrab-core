//! Trait entrypoint and host-testable dispatch helpers for MicroCrab agent guests.

use crate::types::{
    AgentInfo, AgentInitError, AgentToolError, AgentToolOutput, HostInfo, ToolCallContext,
};
use std::future::Future;

/// Primary trait implemented by Rust WebAssembly Component Model agent guests.
pub trait MicroCrabAgent: Default + Send + Sync + 'static {
    /// Optional one-time initialization hook executed before tool dispatch.
    fn init(&self) -> impl Future<Output = Result<(), AgentInitError>> + Send {
        async { Ok(()) }
    }

    /// Return agent metadata, modes, tools, and declarative permission defaults.
    fn describe(&self, host: &HostInfo) -> Result<Vec<AgentInfo>, String>;

    /// Execute an admitted tool call and return its structured output or error.
    fn invoke(
        &self,
        call: ToolCallContext,
    ) -> impl Future<Output = Result<AgentToolOutput, AgentToolError>> + Send;
}

/// Pure host-testable adapter corresponding to the WIT `describe` export.
pub fn dispatch_describe<A: MicroCrabAgent>(agent: &A, host_json: &str) -> Result<String, String> {
    let host: HostInfo = serde_json::from_str(host_json)
        .map_err(|error| format!("invalid host info JSON: {error}"))?;
    let agents = agent.describe(&host)?;
    serde_json::to_string(&agents)
        .map_err(|error| format!("failed to serialize agent catalog: {error}"))
}

/// Pure host-testable adapter corresponding to the WIT `invoke` export.
pub async fn dispatch_invoke<A: MicroCrabAgent>(
    agent: &A,
    name: &str,
    arguments_json: &str,
) -> Result<AgentToolOutput, AgentToolError> {
    agent
        .invoke(ToolCallContext::new(name, arguments_json))
        .await
}
