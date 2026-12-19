//! Session owns child construction, parent control and acknowledged cleanup.
mod background;
mod context_seed;
mod control;
mod focus;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod tests;
pub(super) use control::ChildRecord;
mod children;
use crate::runtime::{execution::process::ProcessControl, tool::ToolContext};
use crate::{DelegateExecutor, Error, Session, SessionInput};
use async_trait::async_trait;
pub use children::{Children, Completion};
use microcrab_auditor::Auditor;
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Usage remains with its external ledger owner; Session only projects totals.
pub trait DelegateUsage: Send + Sync {
    fn total(&self) -> microcrab_protocol::Usage;
}
/// The child has been built, but its lifecycle has not started. The shared owner
/// performs cancellable start/mode/submit and always acknowledges cleanup.
pub struct ChildSession {
    pub id: String,
    pub session: Session,
    pub mode: String,
    pub ledger: Arc<dyn DelegateUsage>,
    pub auditor: Arc<dyn Auditor>,
}

/// Builds an unstarted child. The returned future must be cancellation safe:
/// dropping it releases factory-owned partial resources, and any blocking worker
/// must own and drop an unpublished result if its receiver disappears. Do not
/// start a Session or publish a live child outside the returned ChildSession.
/// The delegate owner cancels assembly by dropping this future, then closes any
/// ChildSession that was already returned before reporting completion.
#[async_trait]
pub trait ChildFactory: Send + Sync {
    #[expect(
        clippy::too_many_arguments,
        reason = "Preserves separate target, mode, context_mode, optional model_id, process scope and issuer epoch"
    )]
    async fn create_for_request(
        &self,
        caller_mode: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        context_mode: &str,
        model_id: Option<&str>,
        parent_processes: Arc<dyn ProcessControl>,
        issuer_epoch: u64,
        _issuer_models: Option<(Option<crate::Model<dyn crate::Client>>, crate::ModelRoles)>,
    ) -> Result<ChildSession, Error> {
        if model_id.is_some() {
            return Err(Error::tool(
                "delegate child factory does not support model_id selection",
            ));
        }
        self.create_for_epoch(
            caller_mode,
            target,
            requested_mode,
            context_mode,
            parent_processes,
            issuer_epoch,
        )
        .await
    }
    /// Capture route-sensitive assembly from the issuing operation's epoch before
    /// later asynchronous filesystem/audit work can observe another main Turn.
    async fn create_for_epoch(
        &self,
        caller_mode: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        context_mode: &str,
        parent_processes: Arc<dyn ProcessControl>,
        _issuer_epoch: u64,
    ) -> Result<ChildSession, Error> {
        self.create(
            caller_mode,
            target,
            requested_mode,
            context_mode,
            parent_processes,
        )
        .await
    }
    async fn configure(&self, _child: &ChildSession) -> Result<(), Error> {
        Ok(())
    }
    /// Runs outside cancellable execution after close and audit flush settle.
    /// Display failures remain advisory and cannot change the child's outcome.
    async fn finalize(&self, _child: &ChildSession, _close_succeeded: bool) -> Result<(), Error> {
        Ok(())
    }

    async fn create(
        &self,
        caller_mode: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        context_mode: &str,
        parent_processes: Arc<dyn ProcessControl>,
    ) -> Result<ChildSession, Error>;
}

#[derive(Clone)]
pub struct OwnedDelegateExecutor {
    children: Children,
    factory: Arc<dyn ChildFactory>,
    parent: Arc<
        std::sync::RwLock<
            Option<std::sync::Weak<dyn crate::runtime::tool::delegate::DelegateParent>>,
        >,
    >,
}

impl OwnedDelegateExecutor {
    pub fn new(children: Children, factory: Arc<dyn ChildFactory>) -> Self {
        Self {
            children,
            factory,
            parent: Arc::new(std::sync::RwLock::new(None)),
        }
    }
}

#[async_trait]
impl DelegateExecutor for OwnedDelegateExecutor {
    fn bind_parent(
        &self,
        parent: std::sync::Weak<dyn crate::runtime::tool::delegate::DelegateParent>,
    ) {
        *self.parent.write().unwrap_or_else(|e| e.into_inner()) = Some(parent);
    }
    async fn execute(
        &self,
        _target: &str,
        _input: &str,
        _mode: Option<&str>,
        _context_mode: &str,
        _timeout_ms: Option<u64>,
        _invocation: ToolContext,
    ) -> Result<String, Error> {
        Err(Error::tool(
            "delegation is Buffered; invoke through the owning Session and use explicit child follow-up/close controls",
        ))
    }
    async fn control(
        &self,
        action: &str,
        child_id: &str,
        target: &str,
        input: Option<&str>,
        invocation: ToolContext,
    ) -> Result<crate::runtime::execution::ToolOutput, Error> {
        self.control_with_references(action, child_id, target, input, vec![], invocation)
            .await
    }
    async fn control_with_references(
        &self,
        action: &str,
        child_id: &str,
        target: &str,
        input: Option<&str>,
        references: Vec<crate::state::reference::focus::FocusSelection>,
        invocation: ToolContext,
    ) -> Result<crate::runtime::execution::ToolOutput, Error> {
        let parent = self
            .parent
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .ok_or_else(|| Error::Closed)?;
        let preview = match action {
            "follow_up" => {
                json!({"child_id":child_id,"submitted":true,"reply_channel":"reply","closed":false})
            }
            "resume" => {
                json!({"child_id":child_id,"resumed":true,"reply_channel":"reply","closed":false})
            }
            _ => json!({"child_id":child_id,"closed":true,"cleanup_acknowledged":true}),
        };
        crate::budget::check(
            crate::LimitKind::ToolOutput,
            preview.to_string().len(),
            invocation.state.snapshot().limits.max_tool_output_bytes,
        )?;
        let receipt = match action {
            "follow_up" => {
                let focus = if references.is_empty() {
                    crate::state::reference::focus::CapturedFocus::default()
                } else {
                    parent.capture_focus(references, &invocation).await?
                };
                let _outcome = parent
                    .submit_child_with_focus(
                        child_id,
                        target,
                        input
                            .filter(|s| !s.trim().is_empty())
                            .ok_or_else(|| Error::tool("follow_up requires input"))?
                            .to_owned(),
                        focus,
                    )
                    .await?;
                json!({"child_id":child_id,"submitted":true,"reply_channel":"reply","closed":false})
            }
            "resume" => {
                let _outcome = parent.resume_child(child_id, target).await?;
                json!({"child_id":child_id,"resumed":true,"reply_channel":"reply","closed":false})
            }
            "close" => {
                parent.close_child(child_id, target).await?;
                json!({"child_id":child_id,"closed":true,"cleanup_acknowledged":true})
            }
            _ => return Err(Error::tool("unknown delegate action")),
        };
        Ok(crate::runtime::execution::ToolOutput::text(
            receipt.to_string(),
        ))
    }
    async fn link_peers(
        &self,
        action: &str,
        source_child_id: Option<&str>,
        source_agent_id: Option<&str>,
        peer_agent_id: &str,
        direction: &str,
        invocation: ToolContext,
    ) -> Result<crate::runtime::execution::ToolOutput, Error> {
        let parent = self
            .parent
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(Error::Closed)?;
        let receipt = parent.link_child_peers(
            action,
            source_child_id,
            source_agent_id,
            peer_agent_id,
            direction,
            &invocation,
        )?;
        crate::budget::check(
            crate::LimitKind::ToolOutput,
            receipt.to_string().len(),
            invocation.state.snapshot().limits.max_tool_output_bytes,
        )?;
        Ok(crate::runtime::execution::ToolOutput::text(
            receipt.to_string(),
        ))
    }
    async fn execute_focused_output(
        &self,
        target: &str,
        input: &str,
        mode: Option<&str>,
        context_mode: &str,
        timeout_ms: Option<u64>,
        interaction: crate::state::communication::SessionInteraction,
        references: Vec<crate::state::reference::focus::FocusSelection>,
        invocation: ToolContext,
    ) -> Result<crate::runtime::execution::ToolOutput, Error> {
        self.execute_team_output(
            target,
            input,
            mode,
            context_mode,
            timeout_ms,
            interaction,
            references,
            crate::runtime::tool::delegate::DelegateStartOptions::default(),
            invocation,
        )
        .await
    }
    async fn execute_team_output(
        &self,
        target: &str,
        input: &str,
        mode: Option<&str>,
        context_mode: &str,
        timeout_ms: Option<u64>,
        interaction: crate::state::communication::SessionInteraction,
        references: Vec<crate::state::reference::focus::FocusSelection>,
        options: crate::runtime::tool::delegate::DelegateStartOptions,
        invocation: ToolContext,
    ) -> Result<crate::runtime::execution::ToolOutput, Error> {
        let parent = self
            .parent
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(Error::Closed)?;
        let context_seed = parent.capture_context_seed(options.context_seed, &invocation)?;
        let focus = parent.capture_focus(references, &invocation).await?;
        background::start(
            self,
            target,
            input,
            mode,
            context_mode,
            timeout_ms,
            interaction,
            focus,
            context_seed,
            options,
            invocation,
        )
        .await
    }
    async fn execute_output(
        &self,
        target: &str,
        input: &str,
        mode: Option<&str>,
        context_mode: &str,
        timeout_ms: Option<u64>,
        invocation: ToolContext,
    ) -> Result<crate::runtime::execution::ToolOutput, Error> {
        background::start(
            self,
            target,
            input,
            mode,
            context_mode,
            timeout_ms,
            crate::state::communication::SessionInteraction::Persistent,
            crate::state::reference::focus::CapturedFocus::default(),
            crate::runtime::tool::delegate::CapturedContextSeed::default(),
            crate::runtime::tool::delegate::DelegateStartOptions::default(),
            invocation,
        )
        .await
    }
}

// Execution snapshots are metadata only. Bound their count and the child outcome
// text with explicit omission/truncation feedback; never mutate durable results.
// Child identity, outcome counters and usage remain mandatory receipt metadata.
fn bound_delegate_receipt(mut value: serde_json::Value, limit: usize) -> Result<String, Error> {
    let original = value.clone();
    let count = value["executions"].as_array().map_or(0, Vec::len);
    let mut share = limit / count.saturating_add(2);
    let mut omitted = 0;
    loop {
        let encoded = value.to_string();
        if encoded.len() <= limit {
            return Ok(encoded);
        }
        if let Some(text) = original["outcome"]["content"].as_str() {
            let mut end = text.len().min(share);
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            value["outcome"]["content"] = text[..end].into();
            if end < text.len() {
                value["outcome"]["content_truncated"] = true.into();
            }
        }
        let encoded = value.to_string();
        if encoded.len() <= limit {
            return Ok(encoded);
        }
        if share > 0 {
            share /= 2;
            continue;
        }
        if value["executions"]
            .as_array_mut()
            .and_then(Vec::pop)
            .is_some()
        {
            omitted += 1;
            value["executions_omitted"] = omitted.into();
            continue;
        }
        return Err(Error::tool(
            "delegate result metadata exceeds output budget",
        ));
    }
}
