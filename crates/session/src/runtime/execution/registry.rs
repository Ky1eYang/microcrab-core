//! Session execution owner. Host/controller callbacks run outside short locks.
//! The trusted notice sink is the exception: registry -> inbox serialization
//! publishes semantic facts before quiescence, and never invokes user callbacks.
pub(super) use super::handle::{Completion, ExecutionHandle, ExecutionProgress};
use super::{
    ExecutionController, ExecutionId, ExecutionSnapshot, ExecutionStatus, ToolFailureKind,
    ToolOutput,
    buffer::Buffer,
    cleanup::{CleanupAttempts, CleanupRequest, CleanupUnacknowledged},
};
#[cfg(test)]
use super::{OutputOptions, OutputWriter};
use crate::{Error, Limits};
use futures_util::FutureExt;
use std::{
    collections::BTreeMap,
    future::Future,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex, Weak},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
pub(super) struct Entry {
    pub(super) redaction: super::InvocationRedaction,
    // One admission per reserved identity, independent of mutable tool contexts.
    pub(super) admission_claimed: bool,
    pub(super) row: ExecutionSnapshot,
    pub(super) started: Option<Instant>,
    pub(super) cancellation: CancellationToken,
    pub(super) buffer: Option<Buffer>,
    pub(super) controller: Option<Arc<dyn ExecutionController>>,
    pub(super) subordinate_cleanups: Vec<Arc<dyn ExecutionController>>,
    pub(super) nonce: u64,
    pub(super) adopted: bool,
    pub(super) exposed: bool,
    pub(super) released: bool,
    pub(super) worker: Option<tokio::task::JoinHandle<()>>,
    pub(super) cleanup: Option<CleanupAttempts>,
    pub(super) revision: u64,
    pub(super) observation: Option<serde_json::Value>,
    pub(super) result_delivered: bool,
    pub(super) notice_observation: Option<ExecutionSnapshot>,
    pub(super) terminal_observer: Option<watch::Sender<Option<ExecutionStatus>>>,
    pub(super) delegate_adopted: Option<Option<String>>,
    pub(super) capture: Option<super::capture::ExecutionCaptureState>,
}
pub(super) struct RegistryState {
    pub(super) next_id: u64,
    pub(super) closed: bool,
    pub(super) entries: BTreeMap<ExecutionId, Entry>,
}
impl RegistryState {
    pub(super) fn buffers_used(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| {
                (entry.buffer.is_some() || entry.controller.is_some()) && !entry.released
            })
            .count()
    }

    pub(super) fn pending_used(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.row.status_projection().is_pending() && !entry.adopted)
            .count()
    }
}

/// Advisory occupancy of the live registry, not a reservation or a history count.
#[derive(serde::Serialize)]
pub(crate) struct ExecutionCapacity {
    pub(super) buffers: CapacitySlots,
    pub(super) pending: CapacitySlots,
}

#[derive(serde::Serialize)]
pub(super) struct CapacitySlots {
    limit: usize,
    used: usize,
    remaining: usize,
}

impl CapacitySlots {
    pub(super) fn new(limit: usize, used: usize) -> Self {
        Self {
            limit,
            used,
            remaining: limit.saturating_sub(used),
        }
    }
}

pub(super) struct CapturedRow {
    pub(super) row: ExecutionSnapshot,
    pub(super) controller: Option<Arc<dyn ExecutionController>>,
}

pub struct ExecutionRegistry {
    pub(super) state: Mutex<RegistryState>,
    pub(super) limits: Limits,
    pub(super) private_allocations: Arc<tokio::sync::Semaphore>,
    changed: watch::Sender<u64>,
    pub(super) self_ref: Weak<ExecutionRegistry>,
    pub(super) quiesce_gate: tokio::sync::Mutex<()>,
    notice_sink: Mutex<Option<Weak<dyn super::ExecutionNoticeSink>>>,
}
/// Revisions stay exactly representable by browser clients and wrap to a live value.
#[derive(Debug)]
enum ResolveError {
    Invocation(Error),
    Cleanup(Error, CleanupUnacknowledged),
}

impl From<Error> for ResolveError {
    fn from(error: Error) -> Self {
        Self::Invocation(error)
    }
}

fn next_revision(revision: u64) -> u64 {
    if revision >= 9_007_199_254_740_991 {
        1
    } else {
        revision + 1
    }
}

#[cfg(test)]
#[path = "tests/drain_budget.rs"]
mod drain_budget_tests;
#[cfg(test)]
#[path = "tests/drain_release.rs"]
mod drain_release_tests;

#[cfg(test)]
#[path = "tests/reservation_resources.rs"]
mod reservation_resource_tests;

impl ExecutionRegistry {
    pub(crate) fn retain_cleanup(
        &self,
        id: ExecutionId,
        owner: Arc<dyn ExecutionController>,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed {
            return Err(Error::Closed);
        }
        let entry = state.entries.get_mut(&id).ok_or(Error::Closed)?;
        if entry
            .subordinate_cleanups
            .iter()
            .any(|current| Arc::ptr_eq(current, &owner))
        {
            return Ok(());
        }
        if entry.cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if entry.cleanup.is_some() || !entry.row.status_projection().is_pending() {
            return Err(Error::tool(
                "execution cleanup registration is already closed",
            ));
        }
        crate::budget::check(
            crate::LimitKind::ExecutionBuffers,
            entry.subordinate_cleanups.len().saturating_add(1),
            8,
        )?;
        entry.subordinate_cleanups.push(owner);
        Ok(())
    }
    /// Claim proof issuance under the execution owner's existing identity lock.
    /// Context clones or cleared proof fields cannot reset this private fact.
    pub(crate) fn claim_admission(&self, id: ExecutionId) -> Result<bool, Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state.entries.get_mut(&id).ok_or(Error::Closed)?;
        if entry.admission_claimed {
            return Ok(false);
        }
        entry.admission_claimed = true;
        Ok(true)
    }
    pub fn new(limits: Limits) -> Arc<Self> {
        let (changed, _) = watch::channel(0);
        Arc::new_cyclic(|weak| Self {
            state: Mutex::new(RegistryState {
                next_id: 1,
                closed: false,
                entries: BTreeMap::new(),
            }),
            private_allocations: Arc::new(tokio::sync::Semaphore::new(
                limits
                    .max_execution_buffers
                    .min(tokio::sync::Semaphore::MAX_PERMITS),
            )),
            limits,
            changed,
            self_ref: weak.clone(),
            quiesce_gate: tokio::sync::Mutex::new(()),
            notice_sink: Mutex::new(None),
        })
    }
    pub fn generation(&self) -> u64 {
        *self.changed.borrow()
    }
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
    pub(crate) fn bind_notice_sink(&self, sink: Weak<dyn super::ExecutionNoticeSink>) {
        *self
            .notice_sink
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(sink);
    }

    /// Context owns this acknowledgement, after its tool-result append succeeds.
    pub(crate) fn acknowledge_result_delivered(&self, id: ExecutionId) {
        {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(entry) = state.entries.get_mut(&id) {
                entry.result_delivered = true;
            }
        }
        self.notify();
    }

    /// Registry -> inbox is the sole lock order. Flush semantic observations in
    /// this same fence so a producer's mutation cannot look quiescent before its
    /// notice is accepted. The callback must not reenter this registry.
    pub(crate) fn with_quiescence<R>(&self, project: impl FnOnce(bool) -> R) -> R {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        self.publish_notices(&mut state);
        project(
            !state
                .entries
                .values()
                .any(|entry| entry.row.status_projection().is_pending()),
        )
    }

    pub(super) fn notice_row(entry: &Entry) -> ExecutionSnapshot {
        let mut row = entry.row.metadata();
        row.output = entry.buffer.as_ref().map(Buffer::metadata);
        row.elapsed_ms = None;
        row.started_at_unix_ms = None;
        row.arguments_available = None;
        row.result_available = None;
        row
    }

    fn publish_notices(&self, state: &mut RegistryState) {
        let sink = self
            .notice_sink
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(Weak::upgrade);
        for entry in state.entries.values_mut() {
            if !entry.result_delivered || !entry.exposed {
                continue;
            }
            let row = Self::notice_row(entry);
            let changed = entry.notice_observation.as_ref().is_none_or(|previous| {
                serde_json::to_value(previous).ok() != serde_json::to_value(&row).ok()
            });
            if changed {
                let previous = entry.notice_observation.replace(row.clone());
                if let Some(sink) = &sink {
                    sink.changed(super::ExecutionNotice {
                        row,
                        previous,
                        result_delivered: true,
                    });
                }
            }
        }
    }

    pub(super) fn notify(&self) {
        {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            for entry in state.entries.values_mut() {
                Self::refresh_revision(entry);
            }
            self.publish_notices(&mut state);
        }
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
    // Revisions describe bounded target facts, never elapsed time or unrelated
    // history. Refresh under the same lock as page/snapshot observation so a
    // producer mutation is visible even before its shared wake hint is sent.
    pub(super) fn refresh_revision(entry: &mut Entry) -> u64 {
        if !entry.row.status.is_pending()
            && let Some(observer) = &entry.terminal_observer
        {
            observer.send_if_modified(|outcome| {
                if outcome.is_none() {
                    *outcome = Some(entry.row.status);
                    true
                } else {
                    false
                }
            });
        }
        let observation = serde_json::json!([
            entry.row.status,
            entry.row.delegate_child,
            entry.row.failure,
            entry.row.diagnostic,
            entry.row.capabilities,
            entry.row.elapsed_ms,
            entry.row.arguments.is_some(),
            entry.row.invocation_result.is_some(),
            entry.row.result.is_some(),
            entry.buffer.as_ref().map(Buffer::metadata),
            entry.capture.as_ref().map(|c| (
                c.state,
                c.committed_bytes,
                c.dirty_generation,
                c.committed_generation
            )),
            entry.adopted,
            entry.exposed,
            entry.released
        ]);
        if entry.observation.as_ref() != Some(&observation) {
            entry.observation = Some(observation);
            entry.revision = next_revision(entry.revision);
        }
        entry.revision
    }
    #[cfg(test)]
    pub(crate) fn observe_terminal(
        &self,
        id: ExecutionId,
    ) -> Result<watch::Receiver<Option<ExecutionStatus>>, Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::tool("unknown execution handle for terminal observation"))?;
        if entry.terminal_observer.is_none() {
            entry.terminal_observer = Some(watch::channel(None).0);
        }
        Self::refresh_revision(entry);
        Ok(entry
            .terminal_observer
            .as_ref()
            .expect("terminal observer was installed above")
            .subscribe())
    }
    pub fn execution_revision(&self, id: ExecutionId) -> Result<u64, Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::tool("unknown execution handle"))?;
        Ok(Self::refresh_revision(entry))
    }
    pub async fn wait_for_execution_change(
        &self,
        id: ExecutionId,
        revision: Option<u64>,
        cancellation: CancellationToken,
    ) -> Result<(u64, ExecutionSnapshot), Error> {
        let mut changed = self.subscribe();
        let revision = match revision {
            Some(revision) => revision,
            None => self.execution_revision(id)?,
        };
        loop {
            changed.borrow_and_update();
            let observation = {
                let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                let entry = state
                    .entries
                    .get_mut(&id)
                    .ok_or_else(|| Error::tool("unknown execution handle"))?;
                let current = Self::refresh_revision(entry);
                (
                    current,
                    {
                        let mut row = entry.row.metadata();
                        row.output_availability = Some(if entry.buffer.is_none() {
                            super::OutputAvailability::None
                        } else if entry.released {
                            super::OutputAvailability::Released
                        } else {
                            super::OutputAvailability::Retained
                        });
                        row
                    },
                    entry.buffer.as_ref().map(Buffer::metadata),
                    entry.controller.clone(),
                )
            };
            if observation.0 != revision || !observation.1.status.is_pending() {
                let mut row = observation.1;
                row.output = observation.2;
                row.capabilities = observation
                    .3
                    .as_ref()
                    .map(|controller| controller.capabilities())
                    .unwrap_or_default();
                return Ok((observation.0, row));
            }
            tokio::select! {biased;_=cancellation.cancelled()=>return Err(Error::Cancelled),result=changed.changed()=>{result.map_err(|_|Error::Closed)?;}}
        }
    }
    pub(crate) fn start<F, Make>(
        self: &Arc<Self>,
        mut row: ExecutionSnapshot,
        cancellation: CancellationToken,
        make: Make,
    ) -> Result<ExecutionHandle, Error>
    where
        F: Future<Output = Result<ToolOutput, Error>> + Send + 'static,
        Make: FnOnce(ExecutionProgress) -> F,
    {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err(Error::Closed);
        }
        if row.execution_id.0 == 0 {
            self.check_pending_admission(&state)?;
        }
        let terminal: Vec<_> = state
            .entries
            .iter()
            .filter(|(_, e)| {
                !e.row.status_projection().is_pending()
                    && e.controller.is_none()
                    && e.subordinate_cleanups.is_empty()
                    && ((!e.exposed && e.buffer.is_none()) || e.released)
            })
            .map(|(id, _)| *id)
            .collect();
        let remove =
            super::retention::RetentionPolicy::executions(&self.limits).evict_count(terminal.len());
        if remove > 0 {
            // Retained capacity is a discard boundary, not a failure: record it so
            // dropped history stays auditable after the fact.
            tracing::warn!(
                evicted = remove,
                retained_capacity = self.limits.max_retained_executions,
                "retained execution history exceeded its capacity; oldest terminal entries were evicted"
            );
        }
        for id in terminal.into_iter().take(remove) {
            if let Some(entry) = state.entries.get_mut(&id) {
                Self::refresh_revision(entry);
            }
            state.entries.remove(&id);
        }
        if row.execution_id.0 == 0 {
            crate::budget::check(
                crate::LimitKind::ExecutionHistory,
                state.entries.len().saturating_add(1),
                super::retention::RetentionPolicy::executions(&self.limits)
                    .execution_history_capacity(&self.limits),
            )?;
        }
        let id = if row.execution_id.0 == 0 {
            let id = ExecutionId(state.next_id);
            state.next_id = state
                .next_id
                .checked_add(1)
                .filter(|n| *n <= 9_007_199_254_740_991)
                .ok_or_else(|| {
                    crate::budget::reject(crate::LimitKind::Arithmetic, "execution id overflow")
                })?;
            id
        } else {
            let entry = state
                .entries
                .get(&row.execution_id)
                .filter(|e| {
                    e.worker.is_none()
                        && e.controller.is_none()
                        && e.buffer.is_none()
                        && e.cleanup.is_none()
                        && e.row.status_projection().is_pending()
                        && e.row.call_id == row.call_id
                        && e.row.session_id == row.session_id
                })
                .ok_or_else(|| Error::tool("invalid execution reservation"))?;
            row.started_at_unix_ms = entry.row.started_at_unix_ms;
            row.arguments = entry.row.arguments.clone();
            row.execution_id
        };
        row.execution_id = id;
        if row.started_at_unix_ms.is_none() {
            row.started_at_unix_ms = Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
                    .try_into()
                    .unwrap_or(u64::MAX),
            );
        }
        let started = state
            .entries
            .get(&id)
            .and_then(|entry| entry.started)
            .unwrap_or_else(Instant::now);
        let progress = ExecutionProgress {
            registry: Arc::downgrade(self),
            id,
        };
        let future = make(progress);
        let (activation, activated) = oneshot::channel();
        let (sender, completion) = watch::channel(None);
        let weak = Arc::downgrade(self);
        let token = cancellation.clone();
        let cleanup = self.limits.lifecycle_timeout_ms;
        let execution_span =
            tracing::info_span!("tool_execution", execution_id = id.0, tool = %row.tool);
        let worker = tokio::spawn(async move {
            let result = async {
                activated.await.map_err(|_| Error::Cancelled)?;
                if token.is_cancelled() {
                    return Err(Error::Cancelled);
                }
                future.await
            };
            let execution = AssertUnwindSafe(result).catch_unwind();
            tokio::pin!(execution);
            let result = tokio::select! {biased;_=token.cancelled()=>match tokio::time::timeout(std::time::Duration::from_millis(cleanup),&mut execution).await{Ok(result)=>result.unwrap_or_else(|_|Err(Error::tool("execution panicked during cancellation"))),Err(_)=>Err(Error::ExecutionInterrupted)},result=&mut execution=>result.unwrap_or_else(|_|Err(Error::tool("execution panicked; effects may be unknown")))};
            if let Some(registry) = weak.upgrade() {
                let (resolved, cleanup_unacknowledged) = registry.settle(id, result).await;
                let _ = sender.send(Some(Arc::new(Completion::new(
                    resolved.map_err(Arc::new),
                    cleanup_unacknowledged,
                ))));
            }
        }.instrument(execution_span));
        let admission_claimed = state
            .entries
            .get(&id)
            .is_some_and(|entry| entry.admission_claimed);
        let terminal_observer = state
            .entries
            .get_mut(&id)
            .and_then(|entry| entry.terminal_observer.take());
        let subordinate_cleanups = state
            .entries
            .get_mut(&id)
            .map(|entry| std::mem::take(&mut entry.subordinate_cleanups))
            .unwrap_or_default();
        let redaction = state
            .entries
            .get(&id)
            .map(|entry| entry.redaction.clone())
            .unwrap_or_default();
        let capture = state
            .entries
            .get_mut(&id)
            .and_then(|entry| entry.capture.take());
        state.entries.insert(
            id,
            Entry {
                redaction,
                admission_claimed,
                row,
                started: Some(started),
                cancellation: cancellation.clone(),
                buffer: None,
                controller: None,
                subordinate_cleanups,
                nonce: id.0,
                adopted: false,
                exposed: false,
                released: false,
                worker: Some(worker),
                cleanup: None,
                revision: 0,
                observation: None,
                result_delivered: false,
                notice_observation: None,
                terminal_observer,
                delegate_adopted: None,
                capture,
            },
        );
        drop(state);
        self.notify();
        Ok(ExecutionHandle {
            id,
            completion,
            activation: Some(activation),
            cancellation,
            detached: false,
        })
    }
    fn check_pending_admission(&self, state: &RegistryState) -> Result<(), Error> {
        crate::budget::check(
            crate::LimitKind::PendingExecutions,
            state.pending_used().saturating_add(1),
            self.limits.max_pending_executions,
        )
    }

    pub(crate) fn admit_subordinate_delegate(
        self: &Arc<Self>,
        parent: &crate::runtime::tool::ToolContext,
        arguments: &serde_json::Value,
    ) -> Result<(ExecutionId, ExecutionProgress, CancellationToken), Error> {
        let cancellation = CancellationToken::new();
        let mut row = crate::runtime::execution::ExecutionSnapshot::new(
            parent.session_id.clone(),
            format!("{}:delegate", parent.call_id),
            "delegate".into(),
            parent.agent.clone(),
            parent.mode.clone(),
        );
        row.subject = parent.subject.clone();
        row.arguments = Some(arguments.to_string());
        let id = self.admit_detached(row, cancellation.clone())?;
        self.install_redaction(id, parent.redaction_handle())?;
        let progress = ExecutionProgress {
            registry: Arc::downgrade(self),
            id,
        };
        Ok((id, progress, cancellation))
    }

    pub(crate) async fn adopt_subordinate_buffered(
        self: &Arc<Self>,
        id: ExecutionId,
        output: super::BufferedOutput,
    ) -> Result<String, Error> {
        let (resolved, _) = self.settle(id, Ok(ToolOutput::Buffered(output))).await;
        self.acknowledge_result_delivered(id);
        resolved?.into_text()
    }

    pub(crate) async fn wait_for_delegate_adopted(
        self: &Arc<Self>,
        id: ExecutionId,
        timeout: std::time::Duration,
        cancellation: CancellationToken,
    ) -> Result<(String, Option<String>), Error> {
        let mut rx = self.subscribe();
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            enum AdoptionPoll {
                Ready(String, Option<String>),
                Done(Error),
                Pending,
            }
            let poll = {
                let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let entry = state
                    .entries
                    .get(&id)
                    .ok_or_else(|| Error::tool("unknown execution handle"))?;
                if let Some(agent_id) = entry.delegate_adopted.clone()
                    && let Some(child) = entry.row.delegate_child.clone()
                {
                    AdoptionPoll::Ready(child.session_id, agent_id)
                } else if !entry.row.status_projection().is_pending() {
                    if entry.row.status == ExecutionStatus::Succeeded
                        && let Some(child) = entry.row.delegate_child.clone()
                    {
                        AdoptionPoll::Ready(child.session_id, None)
                    } else if let Some(diag) = entry.row.diagnostic.clone() {
                        AdoptionPoll::Done(Error::diagnostic(diag))
                    } else if let Some(failure) = entry.row.failure.clone() {
                        AdoptionPoll::Done(Error::ToolFailure(failure))
                    } else {
                        AdoptionPoll::Done(Error::tool(
                            "delegated child terminated before adoption",
                        ))
                    }
                } else {
                    AdoptionPoll::Pending
                }
            };
            match poll {
                AdoptionPoll::Ready(child_id, agent_id) => return Ok((child_id, agent_id)),
                AdoptionPoll::Done(err) => return Err(err),
                AdoptionPoll::Pending => {}
            }
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(Error::Cancelled),
                _ = &mut deadline => return Err(Error::tool("timed out waiting for delegated child adoption")),
                res = rx.changed() => {
                    if res.is_err() {
                        return Err(Error::Closed);
                    }
                }
            }
        }
    }

    pub(crate) fn admit_detached(
        self: &Arc<Self>,
        mut row: ExecutionSnapshot,
        cancellation: CancellationToken,
    ) -> Result<ExecutionId, Error> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err(Error::Closed);
        }
        self.check_pending_admission(&state)?;
        let terminal: Vec<_> = state
            .entries
            .iter()
            .filter(|(_, e)| {
                !e.row.status_projection().is_pending()
                    && e.controller.is_none()
                    && e.subordinate_cleanups.is_empty()
                    && ((!e.exposed && e.buffer.is_none()) || e.released)
            })
            .map(|(id, _)| *id)
            .collect();
        let remove =
            super::retention::RetentionPolicy::executions(&self.limits).evict_count(terminal.len());
        if remove > 0 {
            // Retained capacity is a discard boundary, not a failure: record it so
            // dropped history stays auditable after the fact.
            tracing::warn!(
                evicted = remove,
                retained_capacity = self.limits.max_retained_executions,
                "retained execution history exceeded its capacity; oldest terminal entries were evicted"
            );
        }
        for id in terminal.into_iter().take(remove) {
            if let Some(entry) = state.entries.get_mut(&id) {
                Self::refresh_revision(entry);
            }
            state.entries.remove(&id);
        }
        crate::budget::check(
            crate::LimitKind::ExecutionHistory,
            state.entries.len().saturating_add(1),
            super::retention::RetentionPolicy::executions(&self.limits)
                .execution_history_capacity(&self.limits),
        )?;
        let id = ExecutionId(state.next_id);
        state.next_id = state
            .next_id
            .checked_add(1)
            .filter(|n| *n <= 9_007_199_254_740_991)
            .ok_or_else(|| {
                crate::budget::reject(crate::LimitKind::Arithmetic, "execution id overflow")
            })?;
        row.execution_id = id;
        row.started_at_unix_ms = Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
        );
        state.entries.insert(
            id,
            Entry {
                redaction: super::InvocationRedaction::default(),
                admission_claimed: false,
                row,
                started: Some(Instant::now()),
                cancellation,
                buffer: None,
                controller: None,
                subordinate_cleanups: Vec::new(),
                nonce: id.0,
                adopted: false,
                exposed: false,
                released: false,
                worker: None,
                cleanup: None,
                revision: 0,
                observation: None,
                result_delivered: false,
                notice_observation: None,
                terminal_observer: None,
                delegate_adopted: None,
                capture: None,
            },
        );
        drop(state);
        self.notify();
        Ok(id)
    }
    pub(crate) async fn complete_detached(
        self: &Arc<Self>,
        id: ExecutionId,
        output: super::FinalOutput,
    ) -> Result<(), Error> {
        self.settle(id, Ok(ToolOutput::Final(output)))
            .await
            .0
            .map(|_| ())
    }

    async fn settle(
        self: &Arc<Self>,
        id: ExecutionId,
        result: Result<ToolOutput, Error>,
    ) -> (
        Result<super::ResolvedOutput, Error>,
        Option<CleanupUnacknowledged>,
    ) {
        match self.resolve(id, result).await {
            Ok(output) => (Ok(output), None),
            Err(ResolveError::Invocation(error)) => {
                let cleanup = self.settle_error(id, &error).await;
                (Err(error), cleanup)
            }
            Err(ResolveError::Cleanup(error, cleanup)) => (Err(error), Some(cleanup)),
        }
    }

    async fn resolve(
        self: &Arc<Self>,
        id: ExecutionId,
        result: Result<ToolOutput, Error>,
    ) -> Result<super::ResolvedOutput, ResolveError> {
        match result {
            Ok(ToolOutput::Buffered(mut output)) => {
                if !Arc::ptr_eq(self, &output.registry) || output.id != id {
                    return Err(Error::tool("foreign buffered output").into());
                }
                self.cleanup_invocation(id, CleanupRequest::ObserveInvocation)
                    .await
                    .map_err(|(error, witness)| ResolveError::Cleanup(error, witness))?;
                // Controller callbacks remain outside the registry lock. The
                // model-visible status/output and notice baseline below share
                // one locked observation, including the optional initial page.
                let capabilities = self.get(id)?.capabilities;
                let receipt = {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = state
                        .entries
                        .get_mut(&id)
                        .filter(|e| e.nonce == output.nonce && e.buffer.is_some() && !e.adopted)
                        .ok_or_else(|| Error::tool("stale or already adopted output"))?;
                    entry.adopted = true;
                    entry.exposed = true;
                    let include_output = output.include_output && entry.capture.is_none();
                    let receipt = self.receipt_from_entry(id, entry, include_output, capabilities);
                    if receipt.is_err() {
                        entry.adopted = false;
                        entry.exposed = false;
                    } else {
                        entry.notice_observation = Some(Self::notice_row(entry));
                    }
                    receipt?
                };
                output.adopted = true;
                self.notify();
                Ok(super::ResolvedOutput::text(receipt))
            }
            Ok(ToolOutput::Final(mut final_output)) => {
                let redaction = self.redaction(id)?;
                final_output.content = redaction.redact_content(&final_output.content);
                final_output.failure = final_output
                    .failure
                    .map(|failure| failure.redacted(&redaction))
                    .transpose()?;
                if let Some(failure) = &final_output.failure {
                    failure.validate()?;
                }
                let intercepted_capture = {
                    let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                    if let Some(entry) = state.entries.get_mut(&id)
                        && let Some(capture) = &mut entry.capture
                    {
                        if final_output.failure.is_none() {
                            capture.set_final_content(&final_output.content);
                        } else if capture.spec.is_secret() {
                            capture.wipe_buf();
                        }
                        if capture.spec.is_secret() {
                            final_output.content.clear();
                            if let Some(failure) = &mut final_output.failure {
                                failure.message =
                                    "tool failed; output suppressed by _into secret capture".into();
                            }
                        } else {
                            final_output.content.clear();
                        }
                        true
                    } else {
                        false
                    }
                };
                let body = if intercepted_capture {
                    String::new()
                } else if final_output.failure.is_some() {
                    serde_json::to_string(&serde_json::json!({
                        "content": &final_output.content,
                        "failure": &final_output.failure,
                    }))
                    .map_err(Error::from)?
                } else {
                    final_output.content.clone()
                };
                let observation =
                    super::ResolvedOutput::observation_text(&body, &final_output.attachments)?;
                let display = if final_output.attachments.is_empty() {
                    final_output.content.clone()
                } else {
                    observation.clone()
                };
                {
                    let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                    let entry = state.entries.get_mut(&id).ok_or(Error::Closed)?;
                    if let Some(buffer) = &mut entry.buffer {
                        buffer.closed = true;
                    }
                    // A private producer may have launched before a guest returned
                    // an incompatible Final result. Keep its backing until cleanup ACK.
                    if !entry.buffer.as_ref().is_some_and(Buffer::is_private) {
                        entry.buffer = None;
                    }
                    entry.row.result = Some(display.clone());
                    entry.row.invocation_result = Some(observation.clone());
                    entry.row.elapsed_ms = entry
                        .started
                        .map(|t| t.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
                }
                // Producer completion is measurable before potentially slow Host
                // cleanup. Keep pending status and owner until actual ACK; display
                // reads never release, acknowledge or resume a model continuation.
                self.notify();
                self.cleanup_invocation(id, CleanupRequest::Invocation)
                    .await
                    .map_err(|(error, witness)| ResolveError::Cleanup(error, witness))?;
                {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let entry = state.entries.get_mut(&id).ok_or(Error::Closed)?;
                    entry.row.status = match final_output.failure.as_ref().map(|f| f.kind) {
                        None => ExecutionStatus::Succeeded,
                        Some(ToolFailureKind::Cancelled) => ExecutionStatus::Cancelled,
                        _ => ExecutionStatus::Failed,
                    };
                    entry.row.failure = final_output.failure;
                    entry.row.result = Some(display);
                    entry.buffer = None;
                    entry.released = true;
                    entry.redaction = super::InvocationRedaction::default();
                }
                self.notify();
                Ok(super::ResolvedOutput {
                    content: body,
                    attachments: final_output.attachments,
                })
            }
            Err(error) => Err(self.redaction(id)?.redact_error(error).into()),
        }
    }

    pub(crate) async fn finish_error(&self, id: ExecutionId, error: &Error) {
        self.settle_error(id, error).await;
    }

    pub(crate) async fn finish_unsettled_error(&self, id: ExecutionId, error: &Error) -> bool {
        self.settle_error(id, error).await.is_some()
    }

    async fn settle_error(&self, id: ExecutionId, error: &Error) -> Option<CleanupUnacknowledged> {
        {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(entry) = state.entries.get_mut(&id) {
                let mut diagnostic = entry.redaction.redact_diagnostic(error.tool_diagnostic());
                let is_secret_capture = entry
                    .capture
                    .as_ref()
                    .is_some_and(|cap| cap.spec.is_secret());
                entry.row.failure = if let Error::ToolFailure(failure) = error {
                    if entry.buffer.is_none() {
                        entry.row.result = Some(String::new());
                    }
                    match failure.clone().redacted(&entry.redaction) {
                        Ok(mut failure) => {
                            if is_secret_capture {
                                failure.message =
                                    "tool failed; output suppressed by _into secret capture".into();
                            }
                            Some(failure)
                        }
                        Err(error) => {
                            diagnostic = entry.redaction.redact_diagnostic(error.tool_diagnostic());
                            None
                        }
                    }
                } else {
                    None
                };
                entry.row.diagnostic = Some(diagnostic);
                if entry.row.elapsed_ms.is_none() {
                    entry.row.elapsed_ms = entry
                        .started
                        .map(|start| start.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
                }
                if let Some(buffer) = &mut entry.buffer {
                    if let Err(error) = buffer.flush_redaction() {
                        entry.row.diagnostic = Some(error.tool_diagnostic());
                    }
                    buffer.closed = true;
                }
                if let Some(capture) = &mut entry.capture
                    && capture.spec.is_secret()
                {
                    capture.wipe_buf();
                }
            }
        }
        self.notify();
        let request = if matches!(error, Error::ExecutionInterrupted) {
            CleanupRequest::ObserveInvocation
        } else {
            CleanupRequest::Invocation
        };
        if let Err((_, witness)) = self.cleanup_invocation(id, request).await {
            return Some(witness);
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = state.entries.get_mut(&id)
            && entry.row.status != ExecutionStatus::Interrupted
        {
            entry.row.status = match error {
                Error::Cancelled => ExecutionStatus::Cancelled,
                Error::ToolFailure(failure) if failure.kind == ToolFailureKind::Cancelled => {
                    ExecutionStatus::Cancelled
                }
                Error::ExecutionInterrupted => ExecutionStatus::Interrupted,
                _ => ExecutionStatus::Failed,
            };
        }
        drop(state);
        self.notify();
        None
    }
    /// Invocation admission/progress owns these lifecycle transitions; output reads
    /// do not. Completed executions remain terminal and notifications refresh the
    /// registry's revision/notice projection after releasing the owner lock.
    pub fn mark(&self, id: ExecutionId, status: ExecutionStatus) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.entries.get_mut(&id)
            && entry.row.status_projection().is_pending()
        {
            entry.row.status = status;
        }
        drop(state);
        self.notify();
    }
    pub async fn write(
        &self,
        id: ExecutionId,
        data: String,
        eof: bool,
        cancellation: CancellationToken,
    ) -> Result<(), Error> {
        let controller = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entry = state
                .entries
                .get(&id)
                .filter(|e| e.adopted && !e.released)
                .ok_or_else(|| Error::tool("unknown or unavailable execution"))?;
            entry
                .controller
                .clone()
                .ok_or_else(|| Error::tool("execution has no input controller"))?
        };
        if !controller.capabilities().input {
            return Err(Error::tool("execution does not support input"));
        }
        controller.write(data, eof, cancellation).await
    }
    pub async fn cancel(&self, id: ExecutionId) -> Result<(), Error> {
        let controller = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entry = state
                .entries
                .get_mut(&id)
                .ok_or_else(|| Error::tool("unknown execution handle"))?;
            if !entry.row.status_projection().is_pending() {
                return Err(Error::tool("execution is already terminal"));
            }
            entry.row.status = ExecutionStatus::Cancelling;
            if !entry.adopted {
                entry.cancellation.cancel();
            }
            entry.controller.clone()
        };
        self.notify();
        if let Some(controller) = controller {
            let timeout = std::time::Duration::from_millis(self.limits.lifecycle_timeout_ms);
            match tokio::time::timeout(
                timeout,
                AssertUnwindSafe(controller.cancel(CancellationToken::new())).catch_unwind(),
            )
            .await
            {
                Ok(Ok(result)) => result?,
                _ => {
                    let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                    if let Some(entry) = state.entries.get_mut(&id) {
                        entry.row.status = ExecutionStatus::Interrupted;
                        entry.row.diagnostic = Some(Error::ExecutionInterrupted.tool_diagnostic());
                        if let Some(buffer) = &mut entry.buffer {
                            buffer.closed = true;
                        }
                    }
                    drop(state);
                    self.notify();
                    return Err(Error::ExecutionInterrupted);
                }
            }
        }
        Ok(())
    }
    pub async fn release(
        &self,
        id: ExecutionId,
        cancellation: CancellationToken,
    ) -> Result<(), Error> {
        {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state
                .entries
                .get(&id)
                .ok_or_else(|| Error::tool("unknown execution handle"))?;
            if entry.row.status_projection().is_pending() {
                return Err(Error::tool("cancel running execution before release"));
            }
        }
        tokio::select! {biased;_=cancellation.cancelled()=>return Err(Error::Cancelled),result=self.cleanup_controller(id)=>{result?;}}
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = state.entries.get_mut(&id) {
            entry.released = true;
            entry.redaction = super::InvocationRedaction::default();
            if let Some(buffer) = &mut entry.buffer {
                buffer.closed = true;
                buffer.clear();
                buffer.install_redaction(super::InvocationRedaction::default());
            }
            if let Some(capture) = &mut entry.capture {
                capture.wipe_buf();
            }
        }
        drop(state);
        self.notify();
        Ok(())
    }

    pub(crate) fn install_capture(
        &self,
        id: ExecutionId,
        spec: super::capture::OutputCaptureSpec,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get_mut(&id).ok_or(Error::Closed)?;
        if entry.buffer.is_some() || entry.worker.is_some() {
            return Err(Error::tool(
                "execution output capture must be installed before dispatch",
            ));
        }
        entry.capture = Some(super::capture::ExecutionCaptureState::new(spec));
        Ok(())
    }

    pub(crate) fn capture_metadata(
        &self,
        id: ExecutionId,
    ) -> Option<super::capture::CaptureMetadata> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .entries
            .get(&id)
            .and_then(|entry| entry.capture.as_ref())
            .map(super::capture::ExecutionCaptureState::metadata)
    }

    pub(crate) fn prepare_capture_flushes(
        &self,
        filter_ids: Option<&[ExecutionId]>,
    ) -> Vec<super::capture::DetachedCaptureFlush> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (id, entry) in &state.entries {
            if let Some(ids) = filter_ids
                && !ids.contains(id)
            {
                continue;
            }
            let Some(capture) = &entry.capture else {
                continue;
            };
            let proj = entry.row.status_projection();
            let is_terminal = !proj.is_pending();
            let succeeded = proj.status == ExecutionStatus::Succeeded;
            let cancelled = proj.status == ExecutionStatus::Cancelled;
            if let Some(flush) = capture.snapshot_for_flush(*id, is_terminal, succeeded, cancelled)
            {
                out.push(flush);
            }
        }
        out
    }

    pub(crate) fn record_capture_outcome(
        &self,
        id: ExecutionId,
        generation: u64,
        is_terminal: bool,
        outcome: super::capture::CaptureFlushOutcome,
    ) {
        let mut changed = false;
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.entries.get_mut(&id)
                && let Some(capture) = &mut entry.capture
            {
                capture.apply_outcome(generation, is_terminal, outcome);
                Self::refresh_revision(entry);
                changed = true;
            }
        }
        if changed {
            self.notify();
        }
    }

    pub(crate) fn replace_captured_final_result(&self, id: ExecutionId, receipt: &str) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.entries.get_mut(&id) {
                entry.row.result = Some(receipt.to_owned());
                entry.row.invocation_result = Some(receipt.to_owned());
            }
        }
        self.notify();
    }

    /// Return `<session_id>/<execution_id>` if a running execution has an uncommitted
    /// `_into` capture targeting `key` (`committed_bytes == 0`).
    pub(crate) fn active_pending_capture_handle(&self, key: &str) -> Option<String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entries.values().find_map(|entry| {
            let cap = entry.capture.as_ref()?;
            if entry.row.status_projection().is_pending()
                && cap.spec.key == key
                && cap.committed_bytes == 0
            {
                Some(format!(
                    "{}/{}",
                    entry.row.session_id, entry.row.execution_id.0
                ))
            } else {
                None
            }
        })
    }
    pub(super) fn abandon(self: &Arc<Self>, id: ExecutionId, nonce: u64) {
        let active = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let Some(entry) = state
                .entries
                .get_mut(&id)
                .filter(|entry| entry.nonce == nonce && !entry.adopted)
            else {
                return;
            };
            if let Some(buffer) = &mut entry.buffer {
                buffer.closed = true;
            }
            let active = entry
                .worker
                .as_ref()
                .is_some_and(|worker| !worker.is_finished());
            if !active {
                // A direct caller can still return Final after discarding its
                // prepared buffer. Its cancellation token belongs to the caller;
                // resource cleanup must not cancel subsequent direct calls.
                if entry.row.status_projection().is_pending() {
                    entry.row.status = ExecutionStatus::Interrupted;
                }
            }
            active
        };
        if !active && self.request_cleanup(id, CleanupRequest::Retry).is_err() {
            tracing::warn!(
                execution_id = id.0,
                "unadopted output cleanup remains owned"
            );
        }
        self.notify();
    }
    pub async fn close(&self) -> Result<(), Error> {
        let (ids, workers) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            let mut workers = Vec::new();
            let ids = state
                .entries
                .iter_mut()
                .map(|(id, e)| {
                    e.cancellation.cancel();
                    if let Some(worker) = e.worker.take() {
                        workers.push(worker);
                    }
                    *id
                })
                .collect::<Vec<_>>();
            (ids, workers)
        };
        for id in &ids {
            let pending = self.get(*id)?.status.is_pending();
            if pending {
                let _ = self.cancel(*id).await;
            }
        }
        for worker in workers {
            let _ = worker.await;
        }
        let mut first = None;
        for id in ids {
            let cleaned = match self.cleanup_controller(id).await {
                Ok(()) => true,
                Err(error) => {
                    first.get_or_insert(error);
                    false
                }
            };
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.entries.get_mut(&id) {
                if entry.row.status_projection().is_pending() {
                    entry.row.status = ExecutionStatus::Interrupted;
                }
                if let Some(buffer) = &mut entry.buffer {
                    buffer.closed = true;
                    if cleaned && buffer.is_private() {
                        buffer.clear_private();
                        entry.released = true;
                    }
                } else {
                    entry.released = entry.controller.is_none()
                        && entry.subordinate_cleanups.is_empty()
                        && !entry.exposed;
                }
                if let Some(capture) = &mut entry.capture
                    && capture.spec.is_secret()
                {
                    capture.wipe_buf();
                }
            }
        }
        self.notify();
        if let Some(error) = first {
            Err(error)
        } else {
            Ok(())
        }
    }
    pub fn abort(&self) {
        let ids = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.closed = true;
            state
                .entries
                .iter_mut()
                .map(|(id, entry)| {
                    entry.cancellation.cancel();
                    if let Some(worker) = &entry.worker {
                        worker.abort();
                    }
                    if entry.row.status_projection().is_pending() {
                        entry.row.status = ExecutionStatus::Interrupted;
                    }
                    if let Some(buffer) = &mut entry.buffer {
                        buffer.closed = true;
                    }
                    if let Some(capture) = &mut entry.capture
                        && capture.spec.is_secret()
                    {
                        capture.wipe_buf();
                    }
                    *id
                })
                .collect::<Vec<_>>()
        };
        for id in ids {
            if self.request_cleanup(id, CleanupRequest::Retry).is_err() {
                tracing::warn!(
                    execution_id = id.0,
                    "aborted execution cleanup remains owned"
                );
            }
        }
        self.notify();
    }
}

#[cfg(test)]
mod admission_claim_tests {
    use super::*;
    #[test]
    fn recovery_preserves_the_recorded_invocation_receipt_and_final_result() {
        let registry = ExecutionRegistry::new(Limits::default());
        let mut row = ExecutionSnapshot::new(
            "owner".into(),
            "call".into(),
            "write".into(),
            "agent".into(),
            None,
        );
        row.execution_id = ExecutionId(1);
        row.status = ExecutionStatus::Succeeded;
        row.result = Some("guest summary".into());
        row.invocation_result = Some(r#"{"source":"host_file_mutation","receipts":[]}"#.into());
        registry.restore(std::slice::from_ref(&row)).unwrap();
        let restored = registry.recovery_snapshot();
        assert_eq!(restored[0].result, row.result);
        assert_eq!(restored[0].invocation_result, row.invocation_result);
    }

    #[test]
    fn progress_port_requires_exact_registry_and_execution_even_when_ids_overlap() {
        let owner = ExecutionRegistry::new(Limits::default());
        let foreign = ExecutionRegistry::new(Limits::default());
        let progress = ExecutionProgress {
            registry: Arc::downgrade(&owner),
            id: ExecutionId(1),
        };
        assert!(progress.belongs_to(&owner, ExecutionId(1)));
        assert!(!progress.belongs_to(&owner, ExecutionId(2)));
        assert!(!progress.belongs_to(&foreign, ExecutionId(1)));
    }
    #[test]
    fn concurrent_proof_issuance_claim_has_one_winner_and_missing_record_fails() {
        let registry = ExecutionRegistry::new(Limits::default());
        assert!(registry.claim_admission(ExecutionId(999)).is_err());
        let id = registry
            .admit_detached(
                ExecutionSnapshot::new(
                    "owner".into(),
                    "call".into(),
                    "tool".into(),
                    "agent".into(),
                    None,
                ),
                CancellationToken::new(),
            )
            .unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let wins = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let registry = registry.clone();
                    let barrier = barrier.clone();
                    scope.spawn(move || {
                        barrier.wait();
                        usize::from(registry.claim_admission(id).unwrap())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .sum::<usize>()
        });
        assert_eq!(wins, 1);
        registry.mark(id, ExecutionStatus::Waiting);
        assert!(!registry.claim_admission(id).unwrap());
    }
    #[tokio::test]
    async fn installing_worker_preserves_reserved_execution_admission_claim() {
        let registry = ExecutionRegistry::new(Limits::default());
        let id = registry
            .admit_detached(
                ExecutionSnapshot::new(
                    "owner".into(),
                    "call".into(),
                    "tool".into(),
                    "agent".into(),
                    None,
                ),
                CancellationToken::new(),
            )
            .unwrap();
        assert!(registry.claim_admission(id).unwrap());
        let mut worker = registry
            .start(
                registry.get(id).unwrap(),
                CancellationToken::new(),
                |_| async { Ok(ToolOutput::text("done")) },
            )
            .unwrap();
        assert!(!registry.claim_admission(id).unwrap());
        worker.activate().unwrap();
        worker.wait().await.unwrap();
        worker.detach();
        registry.close().await.unwrap();
    }
}
