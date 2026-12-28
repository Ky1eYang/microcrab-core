//! Trait entrypoint and host-testable dispatch helpers for MicroCrab agent guests.

use crate::types::{
    AgentCollaborationError, AgentInfo, AgentInitError, AgentRoundError, AgentToolError,
    AgentToolOutput, CollaborationEvent, HostInfo, RoundEvent, SlashCommandSpec, SlashExecution,
    SlashRequest, ToolCallContext,
};
use crate::{Resolution, ResolvedAgent, StaticCatalog, ToolProjection, Variable};
use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;

/// Primary trait implemented by Rust WebAssembly Component Model agent guests.
pub trait MicroCrabAgent: Default + Send + Sync + 'static {
    /// Once per new owner, never for ordinary restore or Epoch refresh.
    fn on_session_created(
        &self,
        _origin: crate::CreationOrigin,
    ) -> impl Future<Output = Result<(), AgentInitError>> + Send {
        async { Ok(()) }
    }

    /// Identity JSON shared with the final component's outer catalog section.
    const CATALOG: &'static [u8];

    /// `agent` starts with validated static modes, no permissions and no tools.
    /// Return the complete Agent tool catalog for this environment and policies
    /// for every mode. Switching modes does not call Resolve again.
    fn resolve(
        &self,
        _host: &HostInfo,
        _mode: &str,
        _bootstrap: &Variable,
        agent: AgentInfo,
    ) -> Resolution {
        Resolution::Ready(agent)
    }
}

/// Implement only for Guests that export the optional tools world.
pub trait AgentTools: MicroCrabAgent {
    /// Execute an admitted tool call and return its structured output or error.
    fn invoke(
        &self,
        call: ToolCallContext,
    ) -> impl Future<Output = Result<AgentToolOutput, AgentToolError>> + Send;
}

/// Implement only for Guests that export the optional `microcrab:agent/round` interface.
pub trait AgentRoundHooks: MicroCrabAgent {
    /// Inspect or patch the current Session-owned Round snapshot revision.
    fn on_round(
        &self,
        event: RoundEvent,
    ) -> impl Future<Output = Result<(), AgentRoundError>> + Send;
}

/// Implement only for Guests that export the optional `microcrab:agent/collaboration` interface.
pub trait AgentCollaborationHooks: MicroCrabAgent {
    /// Observe committed child, peer edge, and message delivery facts.
    fn on_collaboration(
        &self,
        event: CollaborationEvent,
    ) -> impl Future<Output = Result<(), AgentCollaborationError>> + Send;
}

/// Implement only for Guests that export the optional `microcrab:agent/slash` interface.
pub trait AgentSlashCommands: MicroCrabAgent {
    /// List dynamic slash commands owned by this agent guest.
    fn list_commands(&self) -> impl Future<Output = Result<Vec<SlashCommandSpec>, String>> + Send;

    /// Execute one control-plane slash command invocation.
    fn execute_slash(
        &self,
        request: SlashRequest,
    ) -> impl Future<Output = Result<SlashExecution, String>> + Send;
}

/// Resolve only the requested identity. No invocation is authorized by this result.
pub fn dispatch_resolve<A: MicroCrabAgent>(
    agent: &A,
    host: &HostInfo,
    name: &str,
    mode: &str,
    bootstrap: &Variable,
) -> Result<(ResolvedAgent, ToolProjection), String> {
    let catalog = StaticCatalog::from_json(A::CATALOG)?;
    catalog.resolve(name, mode, |info| {
        agent.resolve(host, mode, bootstrap, info)
    })
}

/// Pure host-testable adapter corresponding to the WIT `invoke` export.
pub async fn dispatch_invoke<A: AgentTools>(
    agent: &A,
    name: &str,
    arguments_json: &str,
) -> Result<AgentToolOutput, AgentToolError> {
    agent
        .invoke(ToolCallContext::new(name, arguments_json))
        .await
}

/// Pure host-testable adapter corresponding to the WIT `on-round` export.
pub async fn dispatch_round<A: AgentRoundHooks>(
    agent: &A,
    event: RoundEvent,
) -> Result<(), AgentRoundError> {
    agent.on_round(event).await
}

/// Pure host-testable adapter corresponding to the WIT `on-collaboration` export.
pub async fn dispatch_collaboration<A: AgentCollaborationHooks>(
    agent: &A,
    event: CollaborationEvent,
) -> Result<(), AgentCollaborationError> {
    agent.on_collaboration(event).await
}

/// Pure host-testable adapter corresponding to WIT `list-commands` and `execute-slash`.
pub async fn dispatch_list_commands<A: AgentSlashCommands>(
    agent: &A,
) -> Result<Vec<SlashCommandSpec>, String> {
    agent.list_commands().await
}

pub async fn dispatch_execute_slash<A: AgentSlashCommands>(
    agent: &A,
    request: SlashRequest,
) -> Result<SlashExecution, String> {
    agent.execute_slash(request).await
}
