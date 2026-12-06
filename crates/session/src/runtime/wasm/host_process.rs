//! Concurrent `microcrab:host/process@0.2.0` adapter.
//! Runtime validates invocation admission, per-call budgets, private-capture isolation
//! and Session ownership; Host owns process execution and pipe frames.

use super::{
    ImportFailure, RuntimeState, ToolContext,
    microcrab::host::{process, types},
};
use microcrab_host_api::{
    self as host, OpContext,
    process::{ProcessHandle, ProcessState, ProcessStatus},
};
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use wasmtime::component::{Accessor, HasData, Linker};

pub(super) struct HostProcessData;

impl HasData for HostProcessData {
    type Data<'a> = &'a mut RuntimeState;
}

pub(super) fn add_to_linker(linker: &mut Linker<RuntimeState>) -> wasmtime::Result<()> {
    process::add_to_linker::<_, HostProcessData>(linker, |state| state)
}

pub(super) fn supported_operation(name: &str) -> bool {
    matches!(
        name,
        "process.spawn"
            | "process.status"
            | "process.wait"
            | "process.wait-for-state"
            | "process.signal"
            | "process.kill-tree"
            | "process.stdout"
            | "process.stderr"
            | "process.write-stdin"
            | "process.close-stdin"
            | "process.resize-pty"
            | "process.release"
    )
}

pub(super) fn private_process_supported(host: &dyn host::Host) -> bool {
    [
        "process.spawn",
        "process.stdout",
        "process.stderr",
        "process.watch",
        "process.status",
        "process.wait",
        "process.close-stdin",
        "process.kill-tree",
        "process.release",
    ]
    .into_iter()
    .all(|operation| host.supports(operation))
}

const SESSION_DIAGNOSTIC: &str = "Runtime process diagnostic";

pub(super) fn private_error(
    category: types::ErrorCategory,
    message: &str,
) -> ImportFailure<types::HostError> {
    ImportFailure::local(types::HostError {
        category,
        retryable: false,
        message: message.into(),
    })
}

pub(super) fn error(
    category: types::ErrorCategory,
    reason: &'static str,
) -> ImportFailure<types::HostError> {
    let mut failure = private_error(category, reason);
    let mut safe = diagnostic(&failure);
    safe.reason = Some(crate::observation::diagnostics::SafeDiagnosticReason::new(
        reason,
    ));
    failure.message = super::encode_diagnostic(&safe);
    failure
}

fn diagnostic(failure: &types::HostError) -> crate::observation::diagnostics::ToolDiagnostic {
    use crate::observation::diagnostics::{
        DiagnosticCode as C, DiagnosticLayer as L, DiagnosticPhase as P, ToolDiagnostic,
    };
    if let Some(safe) = super::decode_diagnostic(&failure.message) {
        return safe;
    }
    let code = match failure.category {
        types::ErrorCategory::NotFound => C::NotFound,
        types::ErrorCategory::Permission => C::PermissionDenied,
        types::ErrorCategory::Timeout => C::Timeout,
        types::ErrorCategory::Cancelled => C::Cancelled,
        types::ErrorCategory::Conflict => C::Conflict,
        types::ErrorCategory::Unsupported => C::Unsupported,
        types::ErrorCategory::Io => C::Io,
    };
    ToolDiagnostic::new(code, L::Host, P::HostOperation)
}

fn map_category(category: host::ErrorCategory) -> types::ErrorCategory {
    match category {
        host::ErrorCategory::NotFound => types::ErrorCategory::NotFound,
        host::ErrorCategory::Permission => types::ErrorCategory::Permission,
        host::ErrorCategory::Timeout => types::ErrorCategory::Timeout,
        host::ErrorCategory::Cancelled => types::ErrorCategory::Cancelled,
        host::ErrorCategory::Conflict => types::ErrorCategory::Conflict,
        host::ErrorCategory::Unsupported => types::ErrorCategory::Unsupported,
        host::ErrorCategory::Io => types::ErrorCategory::Io,
    }
}

pub(super) fn host_error(source: host::HostError) -> ImportFailure<types::HostError> {
    let category = map_category(source.category);
    let mut result = private_error(category, &source.message);
    if source.public_reason.as_deref() == Some(SESSION_DIAGNOSTIC)
        && source.message.len() <= super::MAX_DIAGNOSTIC_CARRIER_BYTES
        && source.message.starts_with("tool_diagnostic:")
    {
        result.message = source.message;
    } else if let Some(reason) = source.public_reason.as_deref() {
        let mut safe = diagnostic(&private_error(category, ""));
        safe.reason = Some(crate::observation::diagnostics::SafeDiagnosticReason::new(
            reason,
        ));
        result.message = super::encode_diagnostic(&safe);
    } else if result.message.starts_with("tool_diagnostic:") {
        result.message.insert_str(0, "Host: ");
    }
    result.retryable = source.retryable;
    result.authoritative = false;
    result
}

fn session_error(source: crate::Error) -> ImportFailure<types::HostError> {
    let authoritative = !matches!(&source, crate::Error::Diagnostic(_));
    use crate::observation::diagnostics::DiagnosticCode as C;
    let safe = source.tool_diagnostic();
    let category = match safe.code {
        C::Cancelled => types::ErrorCategory::Cancelled,
        C::Timeout => types::ErrorCategory::Timeout,
        C::PermissionDenied => types::ErrorCategory::Permission,
        C::NotFound => types::ErrorCategory::NotFound,
        C::Unsupported => types::ErrorCategory::Unsupported,
        C::Conflict | C::InvalidArgument | C::PathOutsideRoot => types::ErrorCategory::Conflict,
        _ => types::ErrorCategory::Io,
    };
    let wire = types::HostError {
        category,
        retryable: safe.retryable.unwrap_or(false),
        message: super::encode_diagnostic(&safe),
    };
    ImportFailure {
        wire,
        authoritative,
    }
}

fn tool_error(source: host::ToolError) -> host::HostError {
    use host::ErrorCategory as C;
    let message = source.to_string();
    let reason = source.public_reason().map(str::to_owned);
    let category = match source {
        host::ToolError::Host(source) => return source,
        host::ToolError::Io(source) => return source.into(),
        host::ToolError::Unsupported(_) => C::Unsupported,
        host::ToolError::Cancelled => C::Cancelled,
        host::ToolError::Timeout | host::ToolError::OperationDeadline => C::Timeout,
        host::ToolError::PathOutsideRoot | host::ToolError::CwdOutsideRoot => C::Conflict,
        host::ToolError::FileConflict | host::ToolError::WorkspaceConflict => C::Conflict,
        _ => C::Io,
    };
    let mut err = host::HostError::new(category, message);
    err.public_reason = reason;
    err
}

pub(super) fn normalization_error(
    source: host::ToolError,
    diagnostic_out: &mut Option<(crate::observation::diagnostics::ToolDiagnostic, String)>,
) -> ImportFailure<types::HostError> {
    if matches!(
        source,
        host::ToolError::PathOutsideRoot | host::ToolError::CwdOutsideRoot
    ) {
        let safe = crate::Error::from_host_error(source).tool_diagnostic();
        let message = safe.summary().to_owned();
        *diagnostic_out = Some((safe, message.clone()));
        return ImportFailure::local(types::HostError {
            category: types::ErrorCategory::Conflict,
            retryable: false,
            message,
        });
    }
    host_error(tool_error(source))
}

fn invocation_context(
    invocation: Option<&ToolContext>,
    cancellation: CancellationToken,
) -> Result<(OpContext, ToolContext), ImportFailure<types::HostError>> {
    let invocation = invocation.ok_or_else(|| {
        error(
            types::ErrorCategory::Permission,
            "Host resources require an authorized invocation",
        )
    })?;
    invocation.ensure_admitted(None).map_err(|source| {
        private_error(
            if matches!(source, crate::policy::PermissionError::Cancelled) {
                types::ErrorCategory::Cancelled
            } else {
                types::ErrorCategory::Permission
            },
            source.public_reason(),
        )
    })?;
    let snapshot = invocation.state.snapshot();
    let op = OpContext {
        deadline: None,
        cancel: cancellation,
        trace_id: format!(
            "{}:{}:{}:{}",
            snapshot.epoch_id,
            snapshot
                .turn_id
                .map_or_else(|| "none".into(), |id| id.to_string()),
            snapshot
                .round_id
                .map_or_else(|| "none".into(), |id| id.to_string()),
            invocation.call_id
        ),
        principal: invocation.processes.session_id().into(),
    };
    Ok((op, invocation.clone()))
}

pub(super) struct PreparedOp {
    pub(super) backend: Arc<dyn host::Host>,
    pub(super) invocation: ToolContext,
    pub(super) context: OpContext,
    pub(super) epoch: CancellationToken,
    pub(super) started: Instant,
}

pub(super) fn begin_state(
    state: &mut RuntimeState,
    input_bytes: usize,
) -> Result<PreparedOp, ImportFailure<types::HostError>> {
    state.operation_diagnostic = None;
    state.operation_diagnostic_authoritative = false;
    if state.operation_cancelled
        || state.cancellation.is_cancelled()
        || state.epoch_cancellation.is_cancelled()
    {
        return Err(error(
            types::ErrorCategory::Cancelled,
            "Host resource operation cancelled",
        ));
    }
    let started = Instant::now();
    if started >= state.deadline {
        return Err(error(
            types::ErrorCategory::Timeout,
            "WASM wall deadline exceeded",
        ));
    }
    let (context, invocation) =
        invocation_context(state.tool_context.as_ref(), state.cancellation.child_token())?;
    if state.operation_scope.is_none() {
        return Err(error(
            types::ErrorCategory::Permission,
            "Host invocation scope absent",
        ));
    }
    context.check().map_err(host_error)?;
    crate::budget::check(
        crate::LimitKind::HostOperations,
        1,
        usize::from(state.operation_calls_remaining),
    )
    .and_then(|()| {
        crate::budget::check(
            crate::LimitKind::ToolArguments,
            input_bytes,
            state.input_bytes_remaining,
        )
    })
    .map_err(|_| error(types::ErrorCategory::Io, "Host invocation budget exceeded"))?;
    state.operation_calls_remaining -= 1;
    state.input_bytes_remaining -= input_bytes;
    let backend = state
        .host
        .clone()
        .ok_or_else(|| error(types::ErrorCategory::Unsupported, "Host unavailable"))?;
    Ok(PreparedOp {
        backend,
        invocation,
        context,
        epoch: state.epoch_cancellation.clone(),
        started,
    })
}

pub(super) fn record_finish<T>(
    state: &mut RuntimeState,
    elapsed: Duration,
    normalization_diagnostic: Option<(crate::observation::diagnostics::ToolDiagnostic, String)>,
    result: Result<T, ImportFailure<types::HostError>>,
) -> Result<T, types::HostError> {
    state.deadline += elapsed;
    if let Some(norm) = normalization_diagnostic {
        state.operation_diagnostic = Some(norm);
    }
    if let Err(failure) = &result {
        state.operation_diagnostic_authoritative = failure.authoritative;
        use crate::observation::diagnostics::{DiagnosticCode as C, DiagnosticOperation};
        let mut diag = state
            .operation_diagnostic
            .take()
            .map(|(d, _)| d)
            .filter(|d| d.code == C::PathOutsideRoot)
            .unwrap_or_else(|| diagnostic(failure));
        diag.operation = Some(DiagnosticOperation::Resource);
        if state.known_write_committed {
            diag.effects = crate::observation::diagnostics::EffectKnowledge::Committed;
        }
        diag.retryable = Some(failure.retryable);
        if diag.code == C::PathOutsideRoot {
            state
                .confinement_diagnostic
                .get_or_insert_with(|| diag.clone());
        }
        state.operation_diagnostic = Some((diag, failure.wire.message.clone()));
        if failure.wire.category == types::ErrorCategory::Cancelled {
            state.operation_cancelled = true;
        }
    } else {
        state.operation_diagnostic = None;
        state.operation_diagnostic_authoritative = false;
    }
    result.map_err(|failure| failure.wire)
}

pub(super) fn record_failure_immediate<T>(
    state: &mut RuntimeState,
    result: Result<T, ImportFailure<types::HostError>>,
) -> Result<T, types::HostError> {
    record_finish(state, Duration::ZERO, None, result)
}

fn checked(
    state: &RuntimeState,
    handle: &process::ProcessHandle,
) -> Result<ProcessHandle, ImportFailure<types::HostError>> {
    let handle_id = ProcessHandle(host::HandleId(handle.id));
    let invocation = state
        .tool_context
        .as_ref()
        .ok_or_else(|| error(types::ErrorCategory::Permission, "Invocation absent"))?;
    if !invocation.processes.owns_process(handle_id)
        || invocation.processes.process_pid(handle_id) != Some(handle.pid)
    {
        return Err(error(
            types::ErrorCategory::Permission,
            "Process handle does not belong to this Session",
        ));
    }
    Ok(handle_id)
}

fn process_spec_bytes(spec: &process::ProcessSpec) -> usize {
    let arguments = spec.args.iter().fold(0usize, |bytes, argument| {
        bytes.saturating_add(argument.len()).saturating_add(8)
    });
    let environment = spec.env.iter().fold(0usize, |bytes, (key, value)| {
        bytes
            .saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(16)
    });
    spec.program
        .len()
        .saturating_add(arguments)
        .saturating_add(environment)
        .saturating_add(spec.cwd.as_ref().map_or(0, String::len))
        .saturating_add(32)
}

fn validate_spec(spec: &process::ProcessSpec) -> Result<(), ImportFailure<types::HostError>> {
    if spec.program.is_empty() || spec.program.contains('\0') {
        return Err(error(
            types::ErrorCategory::Conflict,
            "Process program must be nonempty without NUL",
        ));
    }
    if let Some(cwd) = &spec.cwd
        && (cwd.is_empty() || cwd.contains('\0'))
    {
        return Err(error(
            types::ErrorCategory::Conflict,
            "Process cwd must be nonempty without NUL",
        ));
    }
    if spec.args.iter().any(|arg| arg.contains('\0'))
        || spec
            .env
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains('\0') || v.contains('\0'))
    {
        return Err(error(
            types::ErrorCategory::Conflict,
            "Process args and env must not contain NUL",
        ));
    }
    Ok(())
}

fn signal_from(value: process::ProcessSignal) -> host::process::Signal {
    use host::process::Signal as N;
    match value {
        process::ProcessSignal::Term => N::Term,
        process::ProcessSignal::Kill => N::Kill,
        process::ProcessSignal::Int => N::Int,
        process::ProcessSignal::Hup => N::Hup,
        process::ProcessSignal::Usr1 => N::Usr1,
        process::ProcessSignal::Usr2 => N::Usr2,
    }
}

fn exit_status(value: host::process::ExitStatus) -> process::ExitStatus {
    use host::process::Signal as N;
    process::ExitStatus {
        code: value.code,
        signal: value.signal.map(|s| match s {
            N::Term => process::ProcessSignal::Term,
            N::Kill => process::ProcessSignal::Kill,
            N::Int => process::ProcessSignal::Int,
            N::Hup => process::ProcessSignal::Hup,
            N::Usr1 => process::ProcessSignal::Usr1,
            N::Usr2 => process::ProcessSignal::Usr2,
        }),
    }
}

fn status_value(value: ProcessStatus) -> process::ProcessStatus {
    process::ProcessStatus {
        pid: value.pid,
        elapsed_s: value.elapsed_s as f64,
        state: match value.state {
            ProcessState::Running => process::ProcessState::Running,
            ProcessState::Exited { status } => process::ProcessState::Exited(exit_status(status)),
            ProcessState::Failed { reason } => process::ProcessState::Failed(
                microcrab_protocol::diagnostic::sanitize(&reason, 2048),
            ),
        },
    }
}

fn output_limit(state: &RuntimeState, requested: u32) -> usize {
    let limit = state
        .tool_context
        .as_ref()
        .map_or(0, |c| c.state.snapshot().limits.output_buffer_bytes);
    usize::try_from(requested)
        .unwrap_or(usize::MAX)
        .min(limit)
        .min(state.output_bytes_remaining.saturating_sub(128))
        .min(65_536)
}

impl process::Host for RuntimeState {}

impl<T: Send> process::HostWithStore<T> for HostProcessData {
    async fn spawn(
        accessor: &Accessor<T, Self>,
        spec: process::ProcessSpec,
    ) -> Result<process::ProcessHandle, types::HostError> {
        let is_private = matches!(spec.capture, process::CaptureMode::PrivateBytes);
        let (prep, private_mime, cwd_str, native_spec) = accessor.with(
            |mut store| -> Result<_, types::HostError> {
                let state = store.get();
                let fail = |state: &mut RuntimeState, f: ImportFailure<types::HostError>| {
                    record_failure_immediate::<()>(state, Err(f)).unwrap_err()
                };
                if let Err(err) = validate_spec(&spec) {
                    return Err(fail(state, err));
                }
                let private_mime = if is_private {
                    if spec.detach_descendants {
                        return Err(fail(
                            state,
                            error(
                                types::ErrorCategory::Conflict,
                                "Private capture does not support detached descendants",
                            ),
                        ));
                    }
                    if spec.pty.is_some() {
                        return Err(fail(
                            state,
                            error(
                                types::ErrorCategory::Conflict,
                                "Private capture does not support PTY",
                            ),
                        ));
                    }
                    if !state
                        .host
                        .as_ref()
                        .is_some_and(|h| private_process_supported(h.as_ref()))
                    {
                        return Err(fail(
                            state,
                            error(
                                types::ErrorCategory::Unsupported,
                                "Private process capture is unavailable on this Host",
                            ),
                        ));
                    }
                    let Some(invocation) = state.tool_context.as_ref() else {
                        return Err(fail(
                            state,
                            error(types::ErrorCategory::Permission, "Invocation absent"),
                        ));
                    };
                    if !invocation.subject.is_tool() {
                        Some("application/octet-stream".into())
                    } else {
                        let Ok(admitted) = invocation.admitted_arguments() else {
                            return Err(fail(
                                state,
                                error(
                                    types::ErrorCategory::Permission,
                                    "Private capture requires admitted arguments",
                                ),
                            ));
                        };
                        if admitted.get("capture").and_then(Value::as_str) != Some("private") {
                            return Err(fail(
                                state,
                                error(
                                    types::ErrorCategory::Permission,
                                    "Private capture was not admitted",
                                ),
                            ));
                        }
                        let Some(mime) = admitted
                            .get("media_type")
                            .and_then(Value::as_str)
                            .filter(|m| microcrab_agent_types::is_capture_mime(m))
                            .map(str::to_owned)
                        else {
                            return Err(fail(
                                state,
                                error(
                                    types::ErrorCategory::Permission,
                                    "Private capture requires an admitted canonical media_type",
                                ),
                            ));
                        };
                        Some(mime)
                    }
                } else {
                    None
                };
                let bytes = process_spec_bytes(&spec);
                let prep = match begin_state(state, bytes) {
                    Ok(p) => p,
                    Err(err) => return Err(fail(state, err)),
                };
                let cwd_str = spec.cwd.as_deref().unwrap_or(".").to_owned();
                let native_spec = host::process::ProcessSpec {
                    program: spec.program,
                    args: spec.args,
                    cwd: spec.cwd.map(Into::into),
                    env: spec.env.into_iter().collect(),
                    pty: spec.pty.map(|s| host::process::PtySize {
                        rows: s.rows,
                        cols: s.cols,
                    }),
                    detach_descendants: spec.detach_descendants,
                };
                Ok((prep, private_mime, cwd_str, native_spec))
            },
        )?;

        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let mut normalization_diagnostic = None;
        let mut attempted_spawn = false;
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process spawn cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process spawn cancelled")),
            work = async {
                prep.backend
                    .normalize_resource(cwd_str.clone().into(), prep.context.cancel.clone())
                    .await
                    .map_err(|source| normalization_error(source, &mut normalization_diagnostic))?;
                attempted_spawn = true;
                let launched = if private_mime.is_some() {
                    prep.invocation
                        .processes
                        .launch_private_process(
                            &prep.invocation.tool,
                            &prep.invocation.call_id,
                            native_spec,
                            prep.context.cancel.clone(),
                        )
                        .await
                } else {
                    prep.invocation
                        .processes
                        .launch_process(
                            &prep.invocation.tool,
                            &prep.invocation.call_id,
                            native_spec,
                            prep.context.cancel.clone(),
                        )
                        .await
                };
                launched.map_err(session_error)
            } => work,
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| {
            let state = store.get();
            if attempted_spawn && res.is_err() {
                state.process_launch_uncertain = true;
            }
            let out = match res {
                Ok(handle) => {
                    if let Some(mime) = private_mime {
                        state.private_process_grants.insert(handle.0.0, mime);
                        Ok(process::ProcessHandle {
                            id: handle.0.0,
                            pid: None,
                        })
                    } else {
                        state.process_grants.insert(
                            handle.0.0,
                            (vec![cwd_str], serde_json::json!({"operation": "process.spawn"})),
                        );
                        let pid = prep
                            .invocation
                            .processes
                            .process_pid(handle)
                            .ok_or_else(|| {
                                error(types::ErrorCategory::Io, "Process receipt absent")
                            });
                        pid.map(|pid| process::ProcessHandle {
                            id: handle.0.0,
                            pid,
                        })
                    }
                }
                Err(err) => Err(err),
            };
            record_finish(state, elapsed, normalization_diagnostic, out)
        })
    }

    async fn status(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
    ) -> Result<process::ProcessStatus, types::HostError> {
        observe(accessor, h, None).await
    }

    async fn wait_for_state(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
        yield_ms: u64,
    ) -> Result<process::ProcessStatus, types::HostError> {
        observe(accessor, h, Some(yield_ms)).await
    }

    async fn wait(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
    ) -> Result<process::ExitStatus, types::HostError> {
        let (prep, native) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let native = checked(state, &h)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, 16)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, native))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process wait cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process wait cancelled")),
            work = prep.backend.wait(&prep.context, native) => work.map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| {
            record_finish(store.get(), elapsed, None, res.map(exit_status))
        })
    }

    async fn release(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
    ) -> Result<(), types::HostError> {
        let (prep, native) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let native = checked(state, &h)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, 24)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, native))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process release cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process release cancelled")),
            work = prep.invocation.processes.release_process(native, prep.context.cancel.clone()) => work.map_err(session_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| {
            let state = store.get();
            if res.is_ok() {
                state.process_grants.remove(&h.id);
                state.borrowed_processes.remove(&h.id);
            }
            record_finish(state, elapsed, None, res)
        })
    }

    async fn signal(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
        sig: process::ProcessSignal,
    ) -> Result<(), types::HostError> {
        control(accessor, h, Some(sig), false).await
    }

    async fn kill_tree(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
        force: bool,
    ) -> Result<(), types::HostError> {
        control(accessor, h, None, force).await
    }

    async fn read_stdout(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
        max: u32,
    ) -> Result<Option<Vec<u8>>, types::HostError> {
        read_pipe(accessor, h, max, false).await
    }

    async fn read_stderr(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
        max: u32,
    ) -> Result<Option<Vec<u8>>, types::HostError> {
        read_pipe(accessor, h, max, true).await
    }

    async fn write_stdin(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
        data: Vec<u8>,
    ) -> Result<u32, types::HostError> {
        let size = data.len();
        let (prep, native) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let native = checked(state, &h)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, size.saturating_add(24))
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, native))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process stdin write cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process stdin write cancelled")),
            work = async {
                prep.backend
                    .write_stdin(&prep.context, native, host::Bytes::from(data))
                    .await
                    .map_err(host_error)?;
                u32::try_from(size)
                    .map_err(|_| error(types::ErrorCategory::Conflict, "stdin size exceeds wire range"))
            } => work,
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
    }

    async fn close_stdin(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
    ) -> Result<(), types::HostError> {
        let (prep, native) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let native = checked(state, &h)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, 24)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, native))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process stdin close cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process stdin close cancelled")),
            work = prep.backend.close_stdin(&prep.context, native) => work.map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
    }

    async fn resize_pty(
        accessor: &Accessor<T, Self>,
        h: process::ProcessHandle,
        rows: u16,
        cols: u16,
    ) -> Result<(), types::HostError> {
        let (prep, native) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let native = checked(state, &h)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, 24)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, native))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host PTY resize cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host PTY resize cancelled")),
            work = prep.backend.resize_pty(&prep.context, native, rows, cols) => work.map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
    }
}

async fn observe<T: Send>(
    accessor: &Accessor<T, HostProcessData>,
    handle: process::ProcessHandle,
    duration: Option<u64>,
) -> Result<process::ProcessStatus, types::HostError> {
    let (prep, native) = accessor.with(|mut store| -> Result<_, types::HostError> {
        let state = store.get();
        let native = checked(state, &handle)
            .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
        if duration.is_some_and(|ms| ms > 60_000) {
            return Err(record_failure_immediate::<()>(
                state,
                Err(error(
                    types::ErrorCategory::Conflict,
                    "yield_ms must be 0..=60000",
                )),
            )
            .unwrap_err());
        }
        let prep = begin_state(state, 24)
            .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
        Ok((prep, native))
    })?;
    let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
    let res = tokio::select! { biased;
        _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process observation cancelled")),
        _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process observation cancelled")),
        work = async {
            let mut changes = if duration.is_some() {
                Some(prep.backend.watch(native).map_err(host_error)?)
            } else {
                None
            };
            let mut value = prep.backend.status(&prep.context, native).await.map_err(host_error)?;
            if let Some(ms) = duration {
                let end = tokio::time::Instant::now() + Duration::from_millis(ms);
                while matches!(value.state, ProcessState::Running) {
                    tokio::select! { biased;
                        _ = prep.epoch.cancelled() => return Err(error(types::ErrorCategory::Cancelled, "Process observation cancelled")),
                        _ = prep.context.cancel.cancelled() => return Err(error(types::ErrorCategory::Cancelled, "Process observation cancelled")),
                        _ = tokio::time::sleep_until(end) => break,
                        changed = changes.as_mut().expect("watch subscribed before status").changed() => {
                            if changed.is_err() {
                                return Err(error(types::ErrorCategory::Io, "Process observation closed"));
                            }
                        }
                    }
                    value = prep.backend.status(&prep.context, native).await.map_err(host_error)?;
                }
            }
            Ok(value)
        } => work,
    };
    let elapsed = prep.started.elapsed();
    accessor.with(|mut store| record_finish(store.get(), elapsed, None, res.map(status_value)))
}

async fn control<T: Send>(
    accessor: &Accessor<T, HostProcessData>,
    handle: process::ProcessHandle,
    sig: Option<process::ProcessSignal>,
    force: bool,
) -> Result<(), types::HostError> {
    let (prep, native) = accessor.with(|mut store| -> Result<_, types::HostError> {
        let state = store.get();
        let native = checked(state, &handle)
            .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
        let prep = begin_state(state, 24)
            .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
        Ok((prep, native))
    })?;
    let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
    let res = tokio::select! { biased;
        _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process control cancelled")),
        _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process control cancelled")),
        work = async {
            if let Some(s) = sig {
                prep.backend
                    .signal(&prep.context, native, signal_from(s))
                    .await
                    .map_err(host_error)
            } else {
                prep.backend
                    .kill_tree(&prep.context, native, force)
                    .await
                    .map_err(host_error)
            }
        } => work,
    };
    let elapsed = prep.started.elapsed();
    accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
}

async fn read_pipe<T: Send>(
    accessor: &Accessor<T, HostProcessData>,
    handle: process::ProcessHandle,
    max: u32,
    stderr: bool,
) -> Result<Option<Vec<u8>>, types::HostError> {
    let (prep, native, limit) = accessor.with(|mut store| -> Result<_, types::HostError> {
        let state = store.get();
        let native = checked(state, &handle)
            .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
        let limit = output_limit(state, max);
        if limit == 0 {
            return Err(record_failure_immediate::<()>(
                state,
                Err(error(
                    types::ErrorCategory::Io,
                    "Pipe response budget exhausted",
                )),
            )
            .unwrap_err());
        }
        let prep = begin_state(state, 24)
            .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
        Ok((prep, native, limit))
    })?;
    let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
    let res = tokio::select! { biased;
        _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process pipe read cancelled")),
        _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host process pipe read cancelled")),
        work = prep.invocation.processes.read_process_pipe(native, stderr, limit, prep.context.cancel.clone()) => work.map_err(session_error),
    };
    let elapsed = prep.started.elapsed();
    accessor.with(|mut store| {
        let state = store.get();
        if let Ok(Some(bytes)) = &res {
            state.output_bytes_remaining =
                state.output_bytes_remaining.saturating_sub(bytes.len());
        }
        record_finish(state, elapsed, None, res)
    })
}
