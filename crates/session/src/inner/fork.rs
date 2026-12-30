//! A fork borrows a settled model prefix, never the source's execution ownership.
use super::*;
use crate::runtime::journal::Recover;

impl SessionInner {
    pub(crate) fn shares_journal(
        &self,
        journal: &Arc<dyn crate::runtime::journal::Journal>,
    ) -> bool {
        Arc::ptr_eq(&self.journal, journal)
    }

    /// Caller-owned destination assembly remains separate from this coherent read.
    /// In particular no checkpoint is committed to the source Journal here.
    pub(crate) async fn fork_recover(&self) -> Result<Recover, Error> {
        let _operation = self.reserve().await?;
        self.ensure_open()?;
        let _fence = self.endpoint.fence().await?;
        if !self.agent_initialization_complete() {
            return Err(Error::lifecycle(
                "fork requires successful source Agent initialization",
            ));
        }
        if self.has_continuation() || self.state.executions().has_pending() {
            return Err(Error::config(
                "fork requires settled invocation tasks and no suspended turn",
            ));
        }
        let context = self.context_snapshot()?;
        let mut state = self.state();
        #[cfg(feature = "wasm")]
        if let Some(binding) = self.runtime.agent_binding() {
            state.agent_component = Some(binding.component().to_owned());
            state.agent_tools = Some(self.runtime.registry().agent_tool_names(binding.identity()));
        }
        // Preserve allocation positions and the complete frozen prefix. Old State
        // frames may describe source jobs; they are evidence, not target handles.
        state.epoch_id = context.epoch;
        state.turn_id = None;
        state.round_id = None;
        state.variables.clear_ephemeral();
        state.vault_store.clear_all();
        state.executions.clear();
        state.tool_tasks = None;
        state.agent_seed = None;
        state.travel_failure_barrier = None;
        let recover = Recover {
            state,
            context,
            continuation: None,
            workspace: None,
            cache_report: None,
            agent: self.state.agent_metadata().map(Into::into),
            prompt_config: Some(self.prompt_config.clone()),
        };
        recover.validate()?;
        Ok(recover)
    }
}

/// Sanitize an already-certified historical Turn-end checkpoint for a fresh
/// destination Session without requiring the live source Session to be idle.
/// Source file mutation responsibility is never transferred to the destination.
pub fn prepare_historical_fork_recover(
    source_session_id: &str,
    mut recover: Recover,
    selected_mode: Option<&str>,
    destination: &str,
    pending_agent: bool,
) -> Result<Recover, Error> {
    if destination.is_empty() || destination == source_session_id {
        return Err(Error::config(
            "historical fork requires a fresh destination identity",
        ));
    }
    if recover.continuation.is_some()
        || recover.context.pending_epoch
        || recover
            .state
            .executions
            .iter()
            .any(|task| task.status.is_pending())
    {
        return Err(Error::config(
            "historical fork requires a settled Turn-end checkpoint",
        ));
    }
    if pending_agent && recover.state.agent_component.is_none() {
        return Err(Error::config("pending Agent fork requires a pinned Guest"));
    }
    if recover.state.agent_component.is_some()
        && recover.state.agent_startup() != crate::state::AgentStartup::Published
    {
        return Err(Error::lifecycle(
            "historical fork requires successful source Agent initialization",
        ));
    }
    if let Some(mode) = selected_mode {
        recover.state.selected_mode = Some(mode.to_owned());
    }
    recover.state.epoch_id = recover.context.epoch;
    recover.state.turn_id = None;
    recover.state.round_id = None;
    recover.state.variables.clear_ephemeral();
    recover.state.vault_store.clear_all();
    recover.state.executions.clear();
    recover.state.tool_tasks = None;
    recover.state.agent_seed = None;
    recover.state.travel_failure_barrier = None;
    recover.continuation = None;
    recover.workspace = None;
    recover.cache_report = None;
    crate::session::PreparedFork::reset_ownership(
        &mut recover,
        crate::SessionKind::Interactive,
        pending_agent,
    );
    recover.validate()?;
    Ok(recover)
}
