//! Process launch observation, status polling, pipe streaming and scoped release.
use super::{
    ProcessControl, SessionProcessState, SessionProcessStatus,
    registry::{
        OwnedProcess, PendingProcess, ProcessId, ProcessRegistry, ProcessRelease,
        ProcessReleaseAttempt,
    },
};
use crate::Error;
use futures_util::{FutureExt, StreamExt};
use microcrab_host_api::{
    BoxStream, Bytes, ErrorCategory, Host, HostError, OpContext, PrivateShellRequest, ProcessApi,
    ShellApi, ShellCaptureStatus, ShellPosition, ShellRequest, ToolError,
    process::{ProcessHandle, ProcessSpec, ProcessState, Signal},
};
use std::{
    panic::AssertUnwindSafe,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

pub(super) enum Launch {
    Shell(ShellRequest),
    PrivateShell(PrivateShellRequest),
    Process(ProcessSpec),
    PrivateProcess(ProcessSpec),
}

#[derive(Default)]
pub(super) struct RawPipe {
    pub(super) stream: Option<BoxStream<Bytes>>,
    pub(super) pending: Bytes,
    pub(super) acquired: bool,
    pub(super) eof: bool,
}

/// Until a process receipt is accepted, cancellation/abort still owns cleanup.
pub(super) struct LaunchReceipt {
    pub(super) owner: Arc<ProcessRegistry>,
    pub(super) handle: Option<ProcessHandle>,
}

impl LaunchReceipt {
    pub(super) fn accept(mut self) -> ProcessHandle {
        self.handle.take().expect("receipt accepts once")
    }
}

impl Drop for LaunchReceipt {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.owner.abandon_process(handle);
        }
    }
}

pub(super) struct Admission {
    pub(super) owner: Arc<ProcessRegistry>,
    pub(super) refund: Option<String>,
    pub(super) worker_session: Option<String>,
    pub(super) launch_handle: Option<Arc<Mutex<Option<ProcessHandle>>>>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        if let Some(session) = &self.refund {
            let handle = self
                .launch_handle
                .as_ref()
                .and_then(|handle| *handle.lock().unwrap_or_else(|e| e.into_inner()));
            let retained = handle.is_some_and(|handle| {
                let pending = self
                    .owner
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&handle.0.0);
                pending || self.owner.owned_process(session, handle).is_some()
            });
            if !retained {
                self.owner.refund_session(session);
            }
        }
        if let Some(session) = &self.worker_session
            && let Some(budget) = self
                .owner
                .contents
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .get_mut(session)
        {
            budget.workers -= 1;
        }
        self.owner.reserved.fetch_sub(1, Ordering::AcqRel);
        self.owner.signal();
    }
}

impl ProcessRegistry {
    pub(super) async fn status(
        &self,
        host: &Arc<dyn Host>,
        handle: ProcessHandle,
        capture: bool,
    ) -> Result<SessionProcessStatus, Error> {
        let ctx = self.context(CancellationToken::new());
        let process = ProcessApi::status(host.as_ref(), &ctx, handle)
            .await
            .map_err(host_error)?;
        let (state, exit_code) = match process.state {
            ProcessState::Running => (SessionProcessState::Running, None),
            ProcessState::Failed { reason } => (SessionProcessState::Failed { reason }, None),
            ProcessState::Exited { status } => {
                let state = if status.signal == Some(Signal::Kill) {
                    SessionProcessState::Killed
                } else if let Some(code) = status.code {
                    if code == 0 {
                        SessionProcessState::Exited { code }
                    } else {
                        SessionProcessState::Failed {
                            reason: format!("process exited with code {code}"),
                        }
                    }
                } else {
                    SessionProcessState::Failed {
                        reason: format!("process exited with signal {:?}", status.signal),
                    }
                };
                (state, status.code)
            }
        };
        let capture = if capture {
            ShellApi::capture_status(host.as_ref(), &ctx, handle)
                .await
                .map_err(host_error)?
        } else {
            let consumed = self.local().into_iter().find(|process| process.handle == handle).is_some_and(|process| {
                let stdout = process.stdout.try_lock();
                let stderr = process.stderr.try_lock();
                matches!((stdout, stderr), (Ok(stdout), Ok(stderr)) if stdout.eof && stderr.eof && stdout.pending.is_empty() && stderr.pending.is_empty())
            });
            ShellCaptureStatus {
                closed: consumed && !matches!(state, SessionProcessState::Running),
                cursor: ShellPosition::default(),
                stdout_bytes: 0,
                stderr_bytes: 0,
                truncated: false,
            }
        };
        Ok(SessionProcessStatus {
            pid: process.pid,
            state,
            exit_code,
            closed: capture.closed,
            cursor: capture.cursor,
            stdout_bytes: capture.stdout_bytes,
            stderr_bytes: capture.stderr_bytes,
            truncated: capture.truncated,
            elapsed_s: process.elapsed_s,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Launch observation keeps immutable provenance, Host admission and pending cleanup ownership explicit"
    )]
    pub(super) async fn observe_launch(
        &self,
        session_id: &str,
        agent: &str,
        host: &Arc<dyn Host>,
        tool: &str,
        call_id: &str,
        request: Launch,
        cancellation: CancellationToken,
        pending: &mut Option<ProcessHandle>,
        launch_handle: &Mutex<Option<ProcessHandle>>,
        redaction: super::super::InvocationRedaction,
    ) -> Result<ProcessHandle, Error> {
        let admission_token = CancellationToken::new();
        let session_stopping = self
            .contents
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(session_id)
            .ok_or(Error::Closed)?
            .stopping
            .clone();
        let ctx = self.context(admission_token.clone());
        let capture = matches!(&request, Launch::Shell(_));
        let private = matches!(
            &request,
            Launch::PrivateShell(_) | Launch::PrivateProcess(_)
        );
        let spawn = async {
            match request {
                Launch::Shell(mut request) => {
                    request.output_bytes =
                        request.output_bytes.min(self.limits.output_buffer_bytes);
                    ShellApi::launch(host.as_ref(), &ctx, request).await
                }
                Launch::PrivateShell(request) => {
                    ShellApi::launch_private(host.as_ref(), &ctx, request).await
                }
                Launch::Process(spec) | Launch::PrivateProcess(spec) => {
                    ProcessApi::spawn(host.as_ref(), &ctx, spec).await
                }
            }
        };
        tokio::pin!(spawn);
        let handle = tokio::select! {
            biased;
            _ = self.stopping.cancelled() => { admission_token.cancel(); spawn.await },
            _ = session_stopping.cancelled() => { admission_token.cancel(); spawn.await },
            _ = cancellation.cancelled() => { admission_token.cancel(); spawn.await },
            result = &mut spawn => result,
        }
        .map_err(|error| redacted_host_error(error, &redaction))?;
        *pending = Some(handle);
        *launch_handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                handle.0.0,
                PendingProcess {
                    handle,
                    session: session_id.into(),
                },
            );
        if self.stopping.is_cancelled()
            || session_stopping.is_cancelled()
            || cancellation.is_cancelled()
        {
            return Err(Error::Cancelled);
        }
        // Subscribe before the first status so completion cannot fall between them.
        let changes = ProcessApi::watch(host.as_ref(), handle)
            .map_err(|error| redacted_host_error(error, &redaction))?;
        let status = redact_process_status(self.status(host, handle, capture).await?, &redaction);
        let id = ProcessId(handle.0.0);
        let process = Arc::new(OwnedProcess {
            redaction,
            process_id: id,
            tool_name: tool.into(),
            session_id: session_id.into(),
            agent: agent.into(),
            call_id: call_id.into(),
            registered_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            handle,
            pid: status.pid,
            capture,
            private,
            releasing: AtomicBool::new(false),
            release_completion: Mutex::new(None),
            bridged: AtomicBool::new(false),
            stdout: Default::default(),
            stderr: Default::default(),
            status: Mutex::new(status),
        });
        {
            let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
            if self.sealed.load(Ordering::Acquire)
                || contents
                    .sessions
                    .get(session_id)
                    .is_none_or(|budget| budget.sealed)
                || cancellation.is_cancelled()
            {
                return Err(Error::Cancelled);
            }
            if contents.entries.contains_key(&id) {
                return Err(Error::tool("duplicate Host process identity"));
            }
            contents.entries.insert(id, process.clone());
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&handle.0.0);
            pending.take();
        }
        self.watch(process, changes);
        self.signal();
        Ok(handle)
    }

    pub(super) fn watch(
        &self,
        process: Arc<OwnedProcess>,
        mut changes: tokio::sync::watch::Receiver<u64>,
    ) {
        let weak = self.self_ref.clone();
        let Some(host) = self.host.clone() else {
            return;
        };
        let stopping = self.stopping.clone();
        let span = tracing::info_span!(
            "process",
            tool_name = %process.tool_name,
            session_id = %process.session_id,
            process_id = process.process_id.0,
            pid = process.pid
        );
        tokio::spawn(
            async move {
                loop {
                    let Some(registry) = weak.upgrade() else {
                        break;
                    };
                    if registry.sealed.load(Ordering::Acquire)
                        || !registry
                            .local()
                            .iter()
                            .any(|entry| Arc::ptr_eq(entry, &process))
                    {
                        break;
                    }
                    if let Ok(status) = registry
                        .status(&host, process.handle, process.capture)
                        .await
                    {
                        registry.update(&process, status);
                    }
                    drop(registry);
                    tokio::select! {
                        biased;
                        _ = stopping.cancelled() => break,
                        result = changes.changed() => if result.is_err() { break; },
                    }
                }
            }
            .instrument(span),
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Process launch retains distinct Session, Agent, invocation, cancellation and redaction owners"
    )]
    pub(super) async fn launch_scoped(
        &self,
        session_id: &str,
        agent: &str,
        tool: &str,
        call_id: &str,
        request: Launch,
        cancellation: CancellationToken,
        redaction: super::super::InvocationRedaction,
    ) -> Result<ProcessHandle, Error> {
        let host = self
            .host
            .clone()
            .ok_or_else(|| Error::tool("Host process capability is unavailable"))?;
        let session_stopping = {
            let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
            if self.sealed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            let budget = contents
                .sessions
                .get_mut(session_id)
                .ok_or_else(|| Error::denied("unregistered process Session"))?;
            if budget.sealed {
                return Err(Error::Closed);
            }
            if budget.occupied >= budget.max_processes {
                return Err(Error::tool(
                    "process capacity reached; drain completed processes before starting another",
                ));
            }
            budget.occupied += 1;
            budget.workers += 1;
            self.reserved.fetch_add(1, Ordering::AcqRel);
            budget.stopping.clone()
        };
        let owner = self.registry();
        let launch_handle = Arc::new(Mutex::new(None));
        let mut admission = Admission {
            owner: owner.clone(),
            refund: Some(session_id.into()),
            worker_session: Some(session_id.into()),
            launch_handle: Some(launch_handle.clone()),
        };
        let token = cancellation.child_token();
        let _cancel = crate::utils::cancel::CancelOnDrop(token.clone());
        let (tool, call_id, session_id, agent) = (
            tool.to_owned(),
            call_id.to_owned(),
            session_id.to_owned(),
            agent.to_owned(),
        );
        let (sender, receiver) = oneshot::channel();
        tokio::spawn(async move {
            let mut pending = None;
            let observed = AssertUnwindSafe(owner.observe_launch(
                &session_id,
                &agent,
                &host,
                &tool,
                &call_id,
                request,
                token.clone(),
                &mut pending,
                &launch_handle,
                redaction.clone(),
            ))
            .catch_unwind()
            .await;
            let mut result =
                observed.unwrap_or_else(|_| Err(Error::tool("process launch worker panicked")));
            if let Some(handle) = pending {
                if release_handle(&host, handle).await {
                    owner
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&handle.0.0);
                } else {
                    owner.cleanup_failed.store(true, Ordering::Release);
                    admission.refund = None; // unresolved handle retains this Session's slot
                    result = Err(Error::tool("process startup containment cleanup failed"));
                }
            }
            // The receipt owns cleanup even after send succeeds: aborting before
            // the receiver observes it drops the guard inside the channel.
            if result.is_ok() {
                admission.refund = None; // published ownership now carries the slot
            }
            let result = result
                .map_err(|error| redaction.redact_error(error))
                .map(|handle| LaunchReceipt {
                    owner: owner.clone(),
                    handle: Some(handle),
                });
            drop(admission);
            let _ = sender.send(result);
        });
        let receipt = receiver
            .await
            .map_err(|_| Error::tool("process launch worker ended before returning a result"))??;
        // A scoped close may finish after publication while this caller has not
        // polled its receipt. Never return the handle already released by close.
        if cancellation.is_cancelled()
            || self.stopping.is_cancelled()
            || session_stopping.is_cancelled()
        {
            return Err(Error::Cancelled);
        }
        Ok(receipt.accept())
    }

    pub(super) fn abandon_process(&self, handle: ProcessHandle) {
        let removed = {
            let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
            let removed = contents.entries.remove(&ProcessId(handle.0.0));
            if let Some(process) = &removed {
                contents
                    .sessions
                    .get_mut(&process.session_id)
                    .expect("owned process has a registered Session")
                    .workers += 1;
                self.reserved.fetch_add(1, Ordering::AcqRel);
            }
            removed
        };
        if let Some(process) = removed {
            if let Some(host) = &self.host {
                self.release_detached(host.clone(), handle, process.session_id.clone());
            }
            self.signal();
        }
    }

    pub(super) fn owned_process(
        &self,
        session: &str,
        handle: ProcessHandle,
    ) -> Option<Arc<OwnedProcess>> {
        self.local()
            .into_iter()
            .find(|process| process.handle == handle && process.session_id == session)
    }

    pub(super) async fn release_process_scoped(
        &self,
        session: &str,
        handle: ProcessHandle,
        cancellation: CancellationToken,
    ) -> Result<(), Error> {
        if cancellation.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let owner = self.registry();
        let host = self
            .host
            .clone()
            .ok_or_else(|| Error::tool("Host process capability is unavailable"))?;
        let mut receiver = {
            let mut contents = self.contents.lock().unwrap_or_else(|e| e.into_inner());
            // Sealing prevents admission, while existing owners can still release.
            let process = contents
                .entries
                .get(&ProcessId(handle.0.0))
                .filter(|process| process.session_id == session)
                .ok_or_else(|| Error::denied("process belongs to another Session"))?
                .clone();
            let mut previous = process
                .release_completion
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(previous) = previous.as_ref()
                && previous.completion.borrow().is_none()
                && previous.completion.has_changed().is_ok()
            {
                previous.completion.clone()
            } else {
                let (sender, receiver) = tokio::sync::watch::channel(None);
                *previous = Some(ProcessRelease {
                    completion: receiver.clone(),
                });
                process.releasing.store(true, Ordering::Release);
                self.reserved.fetch_add(1, Ordering::AcqRel);
                contents
                    .sessions
                    .get_mut(session)
                    .expect("owned process has a registered Session")
                    .workers += 1;
                let admission = Admission {
                    owner: owner.clone(),
                    refund: None,
                    worker_session: Some(session.into()),
                    launch_handle: None,
                };
                let attempt = ProcessReleaseAttempt {
                    process: process.clone(),
                    completion: sender,
                };
                tokio::spawn(async move {
                    // Neither waiter cancellation nor timeout can erase this owner.
                    // Both guards are captured before spawn, including never-polled work.
                    let ctx = owner.context(CancellationToken::new());
                    let released =
                        AssertUnwindSafe(ProcessApi::release(host.as_ref(), &ctx, handle))
                            .catch_unwind()
                            .await;
                    let result = match released {
                        Ok(Ok(())) => {
                            let removed = owner
                                .contents
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .entries
                                .remove(&ProcessId(handle.0.0));
                            if let Some(process) = removed {
                                owner.refund_session(&process.session_id);
                            }
                            owner.signal();
                            Ok(())
                        }
                        Ok(Err(error)) => {
                            Err(redacted_host_error(error, &attempt.process.redaction)
                                .tool_diagnostic())
                        }
                        Err(_) => {
                            Err(Error::tool("process release worker panicked").tool_diagnostic())
                        }
                    };
                    let result = result.map_err(|diagnostic| {
                        attempt.process.redaction.redact_diagnostic(diagnostic)
                    });
                    if result.is_err() {
                        owner.cleanup_failed.store(true, Ordering::Release);
                    }
                    let completion = attempt.completion.clone();
                    drop(attempt);
                    drop(admission);
                    completion.send_replace(Some(result));
                });
                receiver
            }
        };
        loop {
            if let Some(result) = receiver.borrow_and_update().clone() {
                return result.map_err(Error::diagnostic);
            }
            receiver.changed().await.map_err(|_| {
                Error::tool("process release worker ended before returning a result")
            })?;
        }
    }

    pub(super) async fn read_pipe_scoped(
        &self,
        session: &str,
        handle: ProcessHandle,
        stderr: bool,
        max: usize,
        cancellation: CancellationToken,
    ) -> Result<Option<Bytes>, Error> {
        let process = self
            .owned_process(session, handle)
            .ok_or_else(|| Error::denied("process belongs to another Session"))?;
        if process.capture {
            return Err(host_error(HostError::new(
                ErrorCategory::Conflict,
                "shell capture owns process pipes",
            )));
        }
        if max == 0 || max > self.limits.max_tool_output_bytes.min(65_536) {
            return Err(Error::tool("process pipe read byte budget exceeded"));
        }
        let pipe = if stderr {
            &process.stderr
        } else {
            &process.stdout
        };
        let mut pipe = tokio::select! { biased; _ = cancellation.cancelled() => return Err(Error::Cancelled), pipe = pipe.lock() => pipe };
        if !pipe.acquired {
            let host = self
                .host
                .as_ref()
                .ok_or_else(|| Error::tool("Host process capability is unavailable"))?;
            pipe.stream = Some(
                if stderr {
                    ProcessApi::stderr(host.as_ref(), handle)
                } else {
                    ProcessApi::stdout(host.as_ref(), handle)
                }
                .map_err(host_error)?,
            );
            pipe.acquired = true;
        }
        while pipe.pending.is_empty() && !pipe.eof {
            let stream = pipe
                .stream
                .as_mut()
                .expect("acquired pipe has a stream until EOF");
            let next = tokio::select! { biased; _ = cancellation.cancelled() => return Err(Error::Cancelled), next = stream.next() => next };
            match next {
                Some(Ok(bytes)) => pipe.pending = bytes,
                Some(Err(error)) => return Err(host_error(error)),
                None => {
                    pipe.eof = true;
                    pipe.stream = None;
                }
            }
        }
        let output = if pipe.pending.is_empty() {
            None
        } else {
            let count = max.min(pipe.pending.len());
            Some(pipe.pending.split_to(count))
        };
        drop(pipe);
        // Never await after consuming bytes: an aborted caller must not lose a
        // chunk between extraction from retained pending bytes and its receipt.
        if output.is_none()
            && let Some(host) = &self.host
            && let Ok(status) = self.status(host, handle, false).await
        {
            self.update(&process, status);
        }
        Ok(output)
    }
}

pub(super) fn redact_process_status(
    mut status: SessionProcessStatus,
    redaction: &super::super::InvocationRedaction,
) -> SessionProcessStatus {
    if let SessionProcessState::Failed { reason } = &mut status.state {
        *reason = redaction.redact_text(reason);
    }
    status
}

pub(super) fn redacted_host_error(
    mut error: HostError,
    redaction: &super::super::InvocationRedaction,
) -> Error {
    let auto_reason = microcrab_protocol::diagnostic::sanitize(&error.message, 2048);
    let derived = error.public_reason.as_deref() == Some(auto_reason.as_str());
    error.message = redaction.redact_text(&error.message);
    error.public_reason = if derived {
        Some(microcrab_protocol::diagnostic::sanitize(
            &error.message,
            2048,
        ))
    } else {
        error
            .public_reason
            .map(|reason| redaction.redact_text(&reason))
    };
    redaction.redact_error(host_error(error))
}

pub(super) fn host_error(error: HostError) -> Error {
    Error::from_host_error(ToolError::Host(error))
}

pub(super) async fn release_handle(host: &Arc<dyn Host>, handle: ProcessHandle) -> bool {
    let ctx = OpContext::default();
    // Release owns kill/reap and retained-state cleanup by the Host contract.
    // A preliminary kill failure cannot invalidate its successful acknowledgement.
    let _ = AssertUnwindSafe(ProcessApi::kill_tree(host.as_ref(), &ctx, handle, true))
        .catch_unwind()
        .await;
    let released = AssertUnwindSafe(ProcessApi::release(host.as_ref(), &ctx, handle))
        .catch_unwind()
        .await;
    matches!(released, Ok(Ok(())))
}
