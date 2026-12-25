//! Caller-facing execution handles, progress ports, and typed completion payloads.
use super::{
    ExecutionController, ExecutionId, ExecutionStatus, cleanup::CleanupUnacknowledged,
    registry::ExecutionRegistry,
};
use crate::Error;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

pub(super) struct Completion {
    content: Result<String, Arc<Error>>,
    media: Mutex<Option<Vec<super::MediaAttachment>>>,
    had_media: bool,
    cleanup_unacknowledged: Option<CleanupUnacknowledged>,
}

impl Completion {
    pub(super) fn new(
        result: Result<super::ResolvedOutput, Arc<Error>>,
        cleanup_unacknowledged: Option<CleanupUnacknowledged>,
    ) -> Self {
        match result {
            Ok(output) => Self {
                had_media: !output.attachments.is_empty(),
                content: Ok(output.content),
                media: Mutex::new(Some(output.attachments)),
                cleanup_unacknowledged,
            },
            Err(error) => Self {
                had_media: false,
                content: Err(error),
                media: Mutex::new(None),
                cleanup_unacknowledged,
            },
        }
    }

    pub(super) fn result(&self) -> Result<super::ResolvedOutput, Error> {
        let content = self
            .content
            .as_ref()
            .cloned()
            .map_err(|error| match error.as_ref() {
                Error::Cancelled => Error::Cancelled,
                Error::ExecutionInterrupted => Error::ExecutionInterrupted,
                Error::ToolFailure(failure) => Error::ToolFailure(failure.clone()),
                Error::Tool(message) => Error::Tool(message.clone()),
                Error::Limit(message) => Error::Limit(message.clone()),
                other => Error::diagnostic(other.tool_diagnostic()),
            })?;
        let attachments = if self.had_media {
            self.media
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take()
                .ok_or_else(|| Error::tool("typed media completion was already consumed"))?
        } else {
            Vec::new()
        };
        Ok(super::ResolvedOutput {
            content,
            attachments,
        })
    }

    pub(super) fn text_result(&self) -> Result<String, Error> {
        if self.had_media {
            return Err(Error::tool("image output requires typed Session admission"));
        }
        self.result()?.into_text()
    }
}

#[derive(Clone)]
pub struct ExecutionProgress {
    pub(super) registry: Weak<ExecutionRegistry>,
    pub(super) id: ExecutionId,
}

impl ExecutionProgress {
    /// A progress port is valid only for the authoritative invocation registry/id.
    pub(crate) fn belongs_to(&self, registry: &Arc<ExecutionRegistry>, id: ExecutionId) -> bool {
        self.id == id && Weak::ptr_eq(&self.registry, &Arc::downgrade(registry))
    }

    /// Retain one actual cleanup owner before its first resource effect. Owners
    /// survive a dropped/poisoned guest Store; registration grants no Host access.
    pub fn retain_cleanup(&self, owner: Arc<dyn ExecutionController>) -> Result<(), Error> {
        let registry = self.registry.upgrade().ok_or(Error::Closed)?;
        registry.retain_cleanup(self.id, owner)
    }

    pub fn execution_id(&self) -> ExecutionId {
        self.id
    }

    /// Bind the child returned by Creator assembly, once, without another job.
    pub fn bind_delegate_child(&self, child: super::DelegateChild) -> Result<(), Error> {
        if child.session_id.trim().is_empty()
            || child.target.trim().is_empty()
            || child.session_id.len() > 256
            || child.target.len() > 256
        {
            return Err(Error::tool("invalid delegate child binding"));
        }
        let registry = self.registry.upgrade().ok_or(Error::Closed)?;
        {
            let mut state = registry
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let entry = state.entries.get_mut(&self.id).ok_or(Error::Closed)?;
            if entry.row.tool != "delegate" {
                return Err(Error::tool("child binding requires a delegate execution"));
            }
            match &entry.row.delegate_child {
                Some(existing) if existing != &child => {
                    return Err(Error::tool("delegate child is already bound"));
                }
                Some(_) => return Ok(()),
                None => entry.row.delegate_child = Some(child),
            }
        }
        registry.notify();
        Ok(())
    }

    pub(crate) fn mark_delegate_adopted(&self, agent_id: Option<String>) {
        if let Some(registry) = self.registry.upgrade() {
            {
                let mut state = registry
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if let Some(entry) = state.entries.get_mut(&self.id) {
                    entry.delegate_adopted = Some(agent_id);
                }
            }
            registry.notify();
        }
    }

    pub fn mark_running(&self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.mark(self.id, ExecutionStatus::Running);
        }
    }

    pub fn mark_waiting(&self) {
        if let Some(registry) = self.registry.upgrade() {
            registry.mark(self.id, ExecutionStatus::Waiting);
        }
    }

    pub fn mark_paused_waiting(&self) {
        self.mark_waiting()
    }
}

pub struct ExecutionHandle {
    pub id: ExecutionId,
    pub(super) completion: watch::Receiver<Option<Arc<Completion>>>,
    pub(super) activation: Option<oneshot::Sender<()>>,
    pub(super) cancellation: CancellationToken,
    pub(super) detached: bool,
}

impl ExecutionHandle {
    pub fn activate(&mut self) -> Result<(), Error> {
        self.activation
            .take()
            .ok_or_else(|| Error::config("execution already activated"))?
            .send(())
            .map_err(|_| Error::Cancelled)
    }

    pub fn detach(&mut self) {
        self.detached = true;
    }

    pub async fn wait(&mut self) -> Result<String, Error> {
        self.wait_completion().await?.text_result()
    }

    pub(crate) async fn wait_output(
        &mut self,
    ) -> (Result<super::ResolvedOutput, Error>, Option<bool>) {
        match self.wait_completion().await {
            Ok(completion) => (
                completion.result(),
                Some(completion.cleanup_unacknowledged.is_some()),
            ),
            Err(error) => (Err(error), None),
        }
    }

    async fn wait_completion(&mut self) -> Result<Arc<Completion>, Error> {
        loop {
            if let Some(completion) = self.completion.borrow_and_update().clone() {
                return Ok(completion);
            }
            self.completion.changed().await.map_err(|_| Error::Closed)?;
        }
    }
}

impl Drop for ExecutionHandle {
    fn drop(&mut self) {
        if !self.detached {
            self.cancellation.cancel();
        }
    }
}
