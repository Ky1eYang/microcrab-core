//! Process identity, bounded admission, descendant routing and owned Host cleanup.
use super::{
    SessionProcessStatus,
    launch::{Admission, RawPipe, redact_process_status, release_handle},
};
#[cfg(test)]
use super::{ProcessControl, SessionProcessState};
use crate::{Error, Limits, observation::diagnostics::ToolDiagnostic};
use futures_util::FutureExt;
use microcrab_host_api::{Host, OpContext, ProcessApi, process::ProcessHandle};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    panic::AssertUnwindSafe,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::sync::{Notify, oneshot};

// All tree attachments share this short synchronous transaction. Traversal and
// parent claims cannot race another attachment into a reciprocal ownership cycle.
pub(super) static HIERARCHY: Mutex<()> = Mutex::new(());
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct ProcessId(pub u64);

pub(crate) struct OwnedProcess {
    pub(super) redaction: super::super::InvocationRedaction,
    pub process_id: ProcessId,
    pub tool_name: String,
    pub session_id: String,
    pub agent: String,
    pub call_id: String,
    pub registered_at_unix_ms: u64,
    pub handle: ProcessHandle,
    pub pid: Option<u32>,
    pub capture: bool,
    pub(super) private: bool,
    pub(super) releasing: AtomicBool,
    pub(super) release_completion: Mutex<Option<ProcessRelease>>,
    pub(super) bridged: AtomicBool,
    pub(super) stdout: tokio::sync::Mutex<RawPipe>,
    pub(super) stderr: tokio::sync::Mutex<RawPipe>,
    pub(super) status: Mutex<SessionProcessStatus>,
}

// Waiters share the Host acknowledgment. A closed pending channel means runtime
// shutdown dropped the worker, so another runtime may retry the owned process.
pub(super) struct ProcessRelease {
    pub(super) completion: tokio::sync::watch::Receiver<Option<Result<(), ToolDiagnostic>>>,
}
pub(super) struct ProcessReleaseAttempt {
    pub(super) process: Arc<OwnedProcess>,
    pub(super) completion: tokio::sync::watch::Sender<Option<Result<(), ToolDiagnostic>>>,
}
impl Drop for ProcessReleaseAttempt {
    fn drop(&mut self) {
        // Reset before the sender closes: a retry must never inherit a dead worker's
        // in-flight flag. The process remains in Contents until Host acknowledgment.
        self.process.releasing.store(false, Ordering::Release);
    }
}

pub(super) struct Contents {
    pub(super) entries: BTreeMap<ProcessId, Arc<OwnedProcess>>,
    pub(super) children: BTreeMap<String, Arc<ProcessRegistry>>,
    pub(super) sessions: BTreeMap<String, SessionBudget>,
}
// One slot follows an admission through publication and cleanup. It is refunded
// only after Host acknowledgement, never while an owned handle is releasing.
pub(super) struct SessionBudget {
    pub(super) max_processes: usize,
    pub(super) sealed: bool,
    pub(super) occupied: usize,
    pub(super) workers: usize,
    pub(super) stopping: CancellationToken,
    close_gate: Arc<tokio::sync::Mutex<()>>,
}
#[derive(Clone)]
pub(super) struct PendingProcess {
    pub(super) handle: ProcessHandle,
    pub(super) session: String,
}
// Completed outcomes remain stable; closed pending attempts can retry on a new runtime.
struct ProcessClose {
    completion: tokio::sync::watch::Receiver<Option<Result<(), ToolDiagnostic>>>,
}

pub struct ProcessRegistry {
    pub(super) owner: String,
    pub(super) host: Option<Arc<dyn Host>>,
    pub(super) limits: Limits,
    pub(super) sealed: AtomicBool,
    pub(super) reserved: AtomicUsize,
    pub(super) contents: Mutex<Contents>,
    pub(super) changed: Arc<Notify>,
    pub(super) generation: AtomicU64,
    pub(super) self_ref: Weak<ProcessRegistry>,
    pub(super) parent: Mutex<Option<Weak<ProcessRegistry>>>,
    pub(super) stopping: CancellationToken,
    pub(super) pending: Mutex<BTreeMap<u64, PendingProcess>>,
    close_gate: tokio::sync::Mutex<()>,
    close_result: Mutex<Option<ProcessClose>>,
    pub(super) cleanup_failed: AtomicBool,
}

impl ProcessRegistry {
    pub fn new(owner: String, host: Option<Arc<dyn Host>>, limits: Limits) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            owner: owner.clone(),
            host,
            limits: limits.clone(),
            sealed: AtomicBool::new(false),
            reserved: AtomicUsize::new(0),
            contents: Mutex::new(Contents {
                entries: BTreeMap::new(),
                children: BTreeMap::new(),
                sessions: BTreeMap::from([(
                    owner.clone(),
                    SessionBudget {
                        max_processes: limits.max_processes,
                        sealed: false,
                        occupied: 0,
                        workers: 0,
                        stopping: CancellationToken::new(),
                        close_gate: Arc::new(tokio::sync::Mutex::new(())),
                    },
                )]),
            }),
            changed: Arc::new(Notify::new()),
            generation: AtomicU64::new(0),
            self_ref: weak.clone(),
            parent: Mutex::new(None),
            stopping: CancellationToken::new(),
            pending: Mutex::new(BTreeMap::new()),
            close_gate: tokio::sync::Mutex::new(()),
            close_result: Mutex::new(None),
            cleanup_failed: AtomicBool::new(false),
        })
    }
    /// Trusted Session assembly registers the effective immutable quota. Merely
    /// constructing a scoped capability never creates capacity for an identity.
    pub(crate) fn register_session(&self, session_id: &str, limits: &Limits) -> Result<(), Error> {
        if session_id.is_empty() || session_id.contains('/') || limits.max_processes == 0 {
            return Err(Error::config("invalid process Session budget"));
        }
        let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
        if self.sealed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        if let Some(previous) = contents.sessions.get(session_id) {
            if previous.sealed {
                return Err(Error::Closed);
            }
            if previous.max_processes != limits.max_processes {
                return Err(Error::config("process Session budget is immutable"));
            }
            return Ok(());
        }
        contents.sessions.insert(
            session_id.into(),
            SessionBudget {
                max_processes: limits.max_processes,
                sealed: false,
                occupied: 0,
                workers: 0,
                stopping: CancellationToken::new(),
                close_gate: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        Ok(())
    }
    pub fn seal_session(&self, session_id: &str) {
        let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(budget) = contents.sessions.get_mut(session_id) {
            budget.sealed = true;
            budget.stopping.cancel();
        }
        drop(contents);
        self.signal();
    }
    pub(super) fn refund_session(&self, session_id: &str) {
        let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(budget) = contents.sessions.get_mut(session_id) {
            debug_assert!(budget.occupied > 0, "process slot refunded once");
            budget.occupied = budget.occupied.saturating_sub(1);
        }
        drop(contents);
        self.signal();
    }
    /// Scoped shutdown preserves sibling admissions and ownership. The registry
    /// root still owns all Sessions and remains responsible for final tree close.
    pub async fn close_session(&self, session_id: &str) -> Result<(), Error> {
        self.seal_session(session_id);
        let gate = self
            .contents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(session_id)
            .map(|budget| budget.close_gate.clone());
        let Some(gate) = gate else {
            return Ok(());
        };
        let _close = gate.lock().await;
        let mut first_error = None;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let workers = self
                .contents
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get(session_id)
                .map_or(0, |budget| budget.workers);
            if workers != 0 {
                notified.await;
                continue;
            }
            let processes = self
                .local()
                .into_iter()
                .filter(|process| process.session_id == session_id)
                .collect::<Vec<_>>();
            for process in processes {
                if let Some(host) = &self.host {
                    let _ = AssertUnwindSafe(ProcessApi::kill_tree(
                        host.as_ref(),
                        &self.context(CancellationToken::new()),
                        process.handle,
                        true,
                    ))
                    .catch_unwind()
                    .await;
                }
                if let Err(error) = self
                    .source_release(session_id, process.handle, CancellationToken::new())
                    .await
                {
                    // Retain the failed owner for retry, but still attempt every
                    // independent resource before reporting this close failure.
                    first_error.get_or_insert(error);
                }
            }
            let pending = {
                let contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
                if contents
                    .sessions
                    .get(session_id)
                    .is_some_and(|budget| budget.workers != 0)
                {
                    None
                } else {
                    Some(
                        self.pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone(),
                    )
                }
            };
            let Some(pending) = pending else {
                notified.await;
                continue;
            };
            for (id, process) in pending
                .into_iter()
                .filter(|(_, process)| process.session == session_id)
            {
                if let Some(host) = &self.host {
                    if !release_handle(host, process.handle).await {
                        first_error.get_or_insert_with(|| {
                            Error::tool("process containment cleanup failed")
                        });
                        continue;
                    }
                    let removed = self
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id)
                        .is_some();
                    if removed {
                        self.refund_session(session_id);
                    }
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }
            let occupied = self
                .contents
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get(session_id)
                .map_or(0, |budget| budget.occupied);
            if occupied == 0 {
                return Ok(());
            }
            notified.await;
        }
    }
    /// Quiesce this Session's exact resources without permanently sealing future
    /// admissions. Session composition holds its replacement fence until return.
    pub async fn quiesce_session_for_restore(&self, session_id: &str) -> Result<(), Error> {
        let owner = self.self_ref.upgrade().ok_or(Error::Closed)?;
        let session = session_id.to_owned();
        let (sender, receiver) = oneshot::channel();
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            Error::lifecycle("scoped process replacement cleanup needs the embedding async runtime")
        })?;
        runtime.spawn(async move {
            let result = owner.close_session(&session).await;
            {
                let mut contents = owner.contents.lock().unwrap_or_else(|e| e.into_inner());
                if !owner.sealed.load(Ordering::Acquire)
                    && let Some(budget) = contents.sessions.get_mut(&session)
                {
                    budget.sealed = false;
                    budget.stopping = CancellationToken::new();
                }
            }
            owner.signal();
            let _ = sender.send(result);
        });
        receiver
            .await
            .map_err(|_| Error::lifecycle("scoped process replacement cleanup worker stopped"))?
    }
    pub fn configured_limits(&self) -> &Limits {
        &self.limits
    }
    pub fn detached(limits: Limits) -> Arc<Self> {
        Self::new("detached".into(), None, limits)
    }
    pub(super) fn signal(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_waiters();
    }
    pub async fn wait_until_closed(&self) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.has_unclosed() {
                return;
            }
            notified.await;
        }
    }
    pub fn seal(&self) {
        // Admission checks and increments under this same gate. Close must never
        // observe zero between an accepted check and its reservation increment.
        let admission = self.contents.lock().unwrap_or_else(|e| e.into_inner());
        self.sealed.store(true, Ordering::Release);
        self.stopping.cancel();
        drop(admission);
        self.signal();
    }
    /// Seals admission and requests best-effort cleanup on the current runtime.
    /// Without a runtime, owners remain available for a later asynchronous `close`.
    /// Embedders must await `close` before shutting down their final runtime to
    /// guarantee Host cleanup; synchronous destruction cannot perform async I/O.
    pub fn abort(&self) {
        self.seal();
        if tokio::runtime::Handle::try_current().is_err() {
            let children = self
                .contents
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .children
                .values()
                .cloned()
                .collect::<Vec<_>>();
            for child in children {
                child.abort();
            }
            tracing::warn!("process abort needs an async runtime; await close for Host cleanup");
            return;
        }
        let (processes, children) = {
            let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
            let ids = contents
                .entries
                .iter()
                .filter(|(_, process)| !process.releasing.load(Ordering::Acquire))
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            let processes = ids
                .into_iter()
                .filter_map(|id| contents.entries.remove(&id))
                .collect::<Vec<_>>();
            for process in &processes {
                contents
                    .sessions
                    .get_mut(&process.session_id)
                    .expect("owned process has a registered Session")
                    .workers += 1;
            }
            self.reserved.fetch_add(processes.len(), Ordering::AcqRel);
            (
                processes,
                contents.children.values().cloned().collect::<Vec<_>>(),
            )
        };
        if let Some(host) = &self.host {
            for process in processes {
                self.release_detached(host.clone(), process.handle, process.session_id.clone());
            }
        }
        for child in children {
            child.abort();
        }
    }
    pub async fn close(&self) -> Result<(), Error> {
        self.close_attempt(false).await
    }
    /// Retry only retained exact identities, requiring fresh Host release ACKs.
    /// Ordinary close retains its historical result; explicit reconciliation can
    /// supersede a failed containment attempt after all ownership is discharged.
    pub async fn reconcile_close(&self) -> Result<(), Error> {
        self.close_attempt(true).await
    }
    async fn close_attempt(&self, reconcile: bool) -> Result<(), Error> {
        self.seal();
        let mut receiver = {
            let mut result = self.close_result.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(completion) = result.as_ref()
                && !(reconcile && matches!(*completion.completion.borrow(), Some(Err(_))))
                && (completion.completion.borrow().is_some()
                    || completion.completion.has_changed().is_ok())
            {
                completion.completion.clone()
            } else {
                let (sender, receiver) = tokio::sync::watch::channel(None);
                *result = Some(ProcessClose {
                    completion: receiver.clone(),
                });
                let owner = self
                    .self_ref
                    .upgrade()
                    .expect("a live registry has an Arc owner");
                tokio::spawn(async move {
                    let outcome = AssertUnwindSafe(owner.close_owned(reconcile))
                        .catch_unwind()
                        .await;
                    let outcome = match outcome {
                        Ok(result) => result.map_err(|error| error.tool_diagnostic()),
                        Err(_) => Err(Error::lifecycle("process containment cleanup panicked")
                            .tool_diagnostic()),
                    };
                    sender.send_replace(Some(outcome));
                });
                receiver
            }
        };
        loop {
            let result = receiver.borrow().clone();
            if let Some(result) = result {
                return result.map_err(Error::diagnostic);
            }
            receiver.changed().await.map_err(|_| Error::Closed)?;
        }
    }
    fn close_owned(
        &self,
        reconcile: bool,
    ) -> futures_util::future::BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let _close = self.close_gate.lock().await;
            // An accepted start owns cleanup even when its original caller is gone.
            // Register first, then recheck, so the last acknowledgement cannot be lost.
            let (processes, children) = loop {
                let done = self.changed.notified();
                tokio::pin!(done);
                done.as_mut().enable();
                {
                    let contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
                    if self.reserved.load(Ordering::Acquire) == 0 {
                        break (
                            contents.entries.values().cloned().collect::<Vec<_>>(),
                            contents.children.values().cloned().collect::<Vec<_>>(),
                        );
                    }
                }
                done.await;
            };
            let mut failed = !reconcile && self.cleanup_failed.load(Ordering::Acquire);
            let mut first_error = None;
            let pending = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(host) = &self.host {
                for process in processes {
                    let ctx = self.context(CancellationToken::new());
                    if !reconcile {
                        let _ = AssertUnwindSafe(ProcessApi::kill_tree(
                            host.as_ref(),
                            &ctx,
                            process.handle,
                            true,
                        ))
                        .catch_unwind()
                        .await;
                    }
                    // The shared release worker keeps the mapping until Host ack.
                    // A concurrent successful release can already have removed it.
                    if let Err(error) = self
                        .source_release(
                            &process.session_id,
                            process.handle,
                            CancellationToken::new(),
                        )
                        .await
                    {
                        failed = true;
                        first_error.get_or_insert(error);
                    }
                }
                for (id, process) in pending {
                    if release_handle(host, process.handle).await {
                        let removed = self
                            .pending
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id)
                            .is_some();
                        if removed {
                            self.refund_session(&process.session);
                        }
                    } else {
                        failed = true;
                    }
                }
            }
            for child in children {
                let result = if reconcile {
                    Box::pin(child.reconcile_close()).await
                } else {
                    Box::pin(child.close()).await
                };
                if let Err(error) = result {
                    failed = true;
                    first_error.get_or_insert(error);
                } else {
                    self.contents
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .children
                        .remove(&child.owner);
                }
            }
            // Host-wide unresolved startup/release acknowledgement is not an
            // ownership transfer to this registry. Conservatively report failed
            // cleanup rather than claiming containment has settled.
            if self
                .host
                .as_ref()
                .is_some_and(|host| ProcessApi::has_unresolved_cleanup(host.as_ref()))
            {
                failed = true;
            }
            self.signal();
            if failed {
                Err(first_error.unwrap_or_else(|| Error::tool("process containment cleanup failed; unresolved ownership or prior failure requires explicit reconciliation")))
            } else {
                if reconcile {
                    self.cleanup_failed.store(false, Ordering::Release);
                }
                Ok(())
            }
        })
    }
    pub(super) fn context(&self, cancellation: CancellationToken) -> OpContext {
        OpContext {
            cancel: cancellation,
            principal: self.owner.clone(),
            ..OpContext::default()
        }
    }
    pub(super) fn local(&self) -> Vec<Arc<OwnedProcess>> {
        self.contents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .values()
            .cloned()
            .collect()
    }
    fn descendants(&self) -> Vec<Arc<ProcessRegistry>> {
        self.contents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .children
            .values()
            .cloned()
            .collect()
    }
    pub(super) fn owners(&self, owners: &mut BTreeSet<String>) -> bool {
        if !owners.insert(self.owner.clone()) {
            return false;
        }
        self.descendants().iter().all(|child| child.owners(owners))
    }
    pub(super) fn hierarchy_root(&self) -> Arc<Self> {
        let mut root = self
            .self_ref
            .upgrade()
            .expect("a live registry has an Arc owner");
        loop {
            let parent = root
                .parent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .and_then(Weak::upgrade);
            match parent {
                Some(parent) => root = parent,
                None => return root,
            }
        }
    }
    pub(super) fn candidates(&self) -> Vec<(Arc<ProcessRegistry>, Arc<OwnedProcess>)> {
        let mut all = Vec::new();
        if let Some(owner) = self.self_ref.upgrade() {
            for process in self.local() {
                all.push((owner.clone(), process));
            }
        }
        for child in self.descendants() {
            all.extend(child.candidates());
        }
        all
    }
    pub(super) fn update(&self, process: &OwnedProcess, status: SessionProcessStatus) {
        let status = redact_process_status(status, &process.redaction);
        let changed = {
            let mut previous = process.status.lock().unwrap_or_else(|e| e.into_inner());
            let changed = previous.state != status.state || previous.closed != status.closed;
            *previous = status;
            changed
        };
        self.evict();
        if changed {
            self.signal();
        }
    }
    fn evict(&self) {
        let removed = {
            let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
            let closed = contents
                .entries
                .iter()
                .filter(|(_, j)| {
                    !j.private
                        && !j.releasing.load(Ordering::Acquire)
                        && j.status
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .status_projection()
                            .output_closed
                })
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            let remove = super::super::retention::RetentionPolicy::processes(&self.limits)
                .evict_count(closed.len());
            if remove > 0 {
                tracing::warn!(
                    evicted = remove,
                    retained_capacity = self.limits.max_retained_processes,
                    "retained process history exceeded its capacity; oldest closed entries were evicted"
                );
            }
            let removed = closed
                .into_iter()
                .take(remove)
                .filter_map(|id| contents.entries.remove(&id))
                .collect::<Vec<_>>();
            for process in &removed {
                contents
                    .sessions
                    .get_mut(&process.session_id)
                    .expect("owned process has a registered Session")
                    .workers += 1;
            }
            self.reserved.fetch_add(removed.len(), Ordering::AcqRel);
            removed
        };
        if let Some(host) = &self.host {
            for process in removed {
                self.release_detached(host.clone(), process.handle, process.session_id.clone());
            }
        }
    }
    pub(super) fn release_detached(&self, host: Arc<dyn Host>, handle: ProcessHandle, session: String) {
        // Caller reserves cleanup before removing the entry. Keep a retryable
        // handle even if no runtime exists or shutdown drops an unpolled worker.
        self.pending
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                handle.0.0,
                PendingProcess {
                    handle,
                    session: session.clone(),
                },
            );
        let runtime = match tokio::runtime::Handle::try_current() {
            Ok(runtime) => runtime,
            Err(_) => {
                self.reserved.fetch_sub(1, Ordering::AcqRel);
                if let Some(budget) = self
                    .contents
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sessions
                    .get_mut(&session)
                {
                    budget.workers -= 1;
                }
                self.signal();
                tracing::warn!(
                    "process cleanup needs an async runtime; await close for Host cleanup"
                );
                return;
            }
        };
        if let Some(owner) = self.self_ref.upgrade() {
            let admission = Admission {
                owner: owner.clone(),
                refund: None,
                worker_session: Some(session.clone()),
                launch_handle: None,
            };
            runtime.spawn(async move {
                if release_handle(&host, handle).await {
                    let removed = owner
                        .pending
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .remove(&handle.0.0);
                    if removed.is_some() {
                        owner.refund_session(&session);
                    }
                } else {
                    owner.cleanup_failed.store(true, Ordering::Release);
                }
                drop(admission);
            });
        } else {
            // During final Drop no Arc owner can retain the reservation. The task
            // owns the Host handle, but shutdown can still prevent best-effort I/O.
            self.reserved.fetch_sub(1, Ordering::AcqRel);
            runtime.spawn(async move {
                if !release_handle(&host, handle).await {
                    tracing::warn!("process destructor cleanup was not acknowledged");
                }
            });
        }
    }
}
impl Drop for ProcessRegistry {
    fn drop(&mut self) {
        self.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microcrab_host_api::ShellPosition;

    #[test]
    fn process_retention_uses_its_own_cap_and_preserves_open_output() {
        for (process_cap, execution_cap) in [(2, 0), (0, 2)] {
            let registry = ProcessRegistry::detached(Limits {
                max_retained_processes: process_cap,
                max_retained_executions: execution_cap,
                ..Limits::default()
            });
            for id in 1..=4 {
                let closed = id != 4;
                let status = SessionProcessStatus {
                    pid: Some(id as u32),
                    state: SessionProcessState::Exited { code: 0 },
                    exit_code: Some(0),
                    closed,
                    cursor: ShellPosition::default(),
                    stdout_bytes: usize::from(!closed),
                    stderr_bytes: 0,
                    truncated: false,
                    elapsed_s: 1,
                };
                let projection = status.status_projection();
                assert_eq!(
                    projection.kind,
                    crate::runtime::execution::ExecutionKind::Process
                );
                assert!(!projection.is_pending());
                // Terminal production and closed output are independent facts.
                assert_eq!(projection.output_closed, closed);
                registry.contents.lock().unwrap().entries.insert(
                    ProcessId(id),
                    Arc::new(OwnedProcess {
                        redaction: super::super::super::InvocationRedaction::default(),
                        process_id: ProcessId(id),
                        tool_name: "shell".into(),
                        session_id: "detached".into(),
                        agent: "fixture".into(),
                        call_id: format!("call-{id}"),
                        registered_at_unix_ms: 0,
                        handle: ProcessHandle(microcrab_host_api::HandleId(id)),
                        pid: Some(id as u32),
                        capture: true,
                        private: false,
                        releasing: AtomicBool::new(false),
                        release_completion: Mutex::new(None),
                        bridged: AtomicBool::new(false),
                        stdout: Default::default(),
                        stderr: Default::default(),
                        status: Mutex::new(status),
                    }),
                );
            }
            registry.evict();
            let contents = registry.contents.lock().unwrap();
            assert_eq!(contents.entries.len(), process_cap + 1);
            assert!(contents.entries.contains_key(&ProcessId(4)));
            assert!(!contents.entries.contains_key(&ProcessId(1)));
            if process_cap == 2 {
                assert!(contents.entries.contains_key(&ProcessId(2)));
                assert!(contents.entries.contains_key(&ProcessId(3)));
            }
        }
    }

    #[test]
    fn projection_preserves_host_process_duration_and_names_registration_time() {
        for pid in [Some(321), None] {
            let registry = ProcessRegistry::detached(Limits::default());
            let status = SessionProcessStatus {
                pid,
                state: SessionProcessState::Running,
                exit_code: None,
                closed: false,
                cursor: ShellPosition::default(),
                stdout_bytes: 0,
                stderr_bytes: 0,
                truncated: false,
                elapsed_s: 47,
            };
            registry.contents.lock().unwrap().entries.insert(
                ProcessId(1),
                Arc::new(OwnedProcess {
                    redaction: super::super::super::InvocationRedaction::default(),
                    process_id: ProcessId(1),
                    tool_name: "shell".into(),
                    session_id: "detached".into(),
                    agent: "fixture".into(),
                    call_id: "invocation-1".into(),
                    registered_at_unix_ms: 1234,
                    handle: ProcessHandle(microcrab_host_api::HandleId(1)),
                    pid,
                    capture: true,
                    private: false,
                    releasing: AtomicBool::new(false),
                    release_completion: Mutex::new(None),
                    bridged: AtomicBool::new(false),
                    stdout: Default::default(),
                    stderr: Default::default(),
                    status: Mutex::new(status),
                }),
            );
            let view = registry.projection_scoped(None, true).unwrap();
            assert_eq!(view["1"]["process_id"], 1);
            assert!(view["1"].get("job_id").is_none());
            assert_eq!(view["1"]["elapsed_s"], 47);
            assert_eq!(view["1"]["tool_name"], "shell");
            assert_eq!(view["1"]["registered_at_unix_ms"], 1234);
            assert_eq!(view["1"]["call_id"], "invocation-1");
            assert!(view["1"].get("tool_id").is_none());
            assert!(view["1"].get("started_at_unix_ms").is_none());
            assert_eq!(
                registry.process_pid(ProcessHandle(microcrab_host_api::HandleId(1))),
                Some(pid)
            );
            assert_eq!(
                registry.process_pid(ProcessHandle(microcrab_host_api::HandleId(99))),
                None
            );
            match pid {
                Some(native) => assert_eq!(view["1"]["pid"], native),
                None => assert!(view["1"].get("pid").is_none()),
            }
        }
    }
}

#[cfg(test)]
#[path = "quota_tests.rs"]
mod quota_tests;
