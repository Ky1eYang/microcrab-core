//! Foreground store lifecycle, invocation scoping, cleanup and recovery guards.
use super::*;

pub(super) struct RuntimeState {
    pub(super) limits: StoreLimits,
    pub(super) host: Option<Arc<dyn Host>>,
    // Binding exists only during an authorized call and is cleared before idle.
    pub(super) binding: Option<SessionBinding>,
    pub(super) tool_context: Option<ToolContext>,
    pub(super) operation_scope: Option<(String, Value)>,
    pub(super) references: Option<references::Ingress>,
    pub(super) framed_content: Option<framed::Content>,
    pub(super) mutation_scope: Option<MutationScope>,
    pub(super) round_snapshot: Option<crate::runtime::round_snapshot::RoundSnapshotHandle>,
    pub(super) staged_round_vars:
        Option<Arc<Mutex<crate::runtime::round_snapshot::StagedRoundVars>>>,
    pub(super) staged_wake: Option<Arc<Mutex<Option<crate::runtime::lifecycle::StagedWakeIntent>>>>,
    pub(super) turn_completion_facts: Option<crate::runtime::lifecycle::TurnCompletionFacts>,
    pub(super) slash_batch_facts: Option<crate::runtime::slash::SlashBatchFacts>,
    pub(super) script_profile: script::ScriptProfile,
    pub(super) slash_read_only: bool,
    // Handles minted by the current authorized process execution only.
    pub(super) borrowed_processes: HashSet<u64>,
    // Normalized creation metadata follows handles for cleanup/output transfer.
    // It grants no authority; every import validates the invocation proof.
    pub(super) admitted_process_scope: Option<(Vec<String>, Value)>,
    pub(super) process_launch_uncertain: bool,
    pub(super) process_grants: HashMap<u64, (Vec<String>, Value)>,
    pub(super) private_process_grants: HashMap<u64, String>,
    // Root confinement is authoritative even when guest code catches its ABI error.
    pub(super) confinement_diagnostic: Option<crate::observation::diagnostics::ToolDiagnostic>,
    pub(super) operation_cancelled: bool,
    pub(super) operation_diagnostic_authoritative: bool,
    pub(super) operation_diagnostic:
        Option<(crate::observation::diagnostics::ToolDiagnostic, String)>,
    pub(super) known_write_committed: bool,
    pub(super) host_info_json: Arc<Result<String, String>>,
    pub(super) runtime: Option<tokio::runtime::Handle>,
    pub(super) runtime_persistent: Option<tokio::runtime::Handle>,
    pub(super) idle_background: bool,
    pub(super) cancellation: CancellationToken,
    pub(super) epoch_cancellation: CancellationToken,
    pub(super) deadline: Instant,
    pub(super) max_input_bytes: usize,
    pub(super) max_output_bytes: usize,
    // Shared invocation bounds permit pagination and file handle ops.
    // Discovery and instantiation have no operation context or allowance.
    pub(super) fs_handles: host_fs::FsHandles,
    pub(super) net_sockets: HashMap<u64, Arc<host_net::NetSocketScope>>,
    pub(super) invocation_net_sockets: Vec<u64>,
    pub(super) net_listeners: HashMap<u64, Arc<host_net::NetSocketScope>>,
    pub(super) invocation_net_listeners: Vec<u64>,
    pub(super) net_udp_sockets: HashMap<u64, Arc<host_net::NetSocketScope>>,
    pub(super) invocation_net_udp_sockets: Vec<u64>,
    pub(super) active_stream_cancels: Vec<CancellationToken>,
    pub(super) operation_calls_remaining: u8,
    pub(super) input_bytes_remaining: usize,
    pub(super) output_bytes_remaining: usize,
}

impl Drop for RuntimeState {
    fn drop(&mut self) {
        for cancel in self.active_stream_cancels.drain(..) {
            cancel.cancel();
        }
        let remaining_sockets: Vec<(u64, Arc<host_net::NetSocketScope>)> =
            self.net_sockets.drain().collect();
        let remaining_listeners: Vec<(u64, Arc<host_net::NetSocketScope>)> =
            self.net_listeners.drain().collect();
        let remaining_udp: Vec<(u64, Arc<host_net::NetSocketScope>)> =
            self.net_udp_sockets.drain().collect();
        for (_, scope) in remaining_sockets
            .iter()
            .chain(remaining_listeners.iter())
            .chain(remaining_udp.iter())
        {
            scope.cancel.cancel();
        }
        let runtime = self
            .runtime_persistent
            .clone()
            .or_else(|| self.runtime.clone());
        if let Some(runtime) = runtime
            && (!remaining_sockets.is_empty()
                || !remaining_listeners.is_empty()
                || !remaining_udp.is_empty())
        {
            runtime.spawn(async move {
                for (id, scope) in remaining_sockets {
                    let handle =
                        microcrab_host_api::net::SocketHandle(microcrab_host_api::HandleId(id));
                    let ctx = microcrab_host_api::OpContext {
                        deadline: None,
                        cancel: CancellationToken::new(),
                        trace_id: scope.trace_id.clone(),
                        principal: scope.principal.clone(),
                    };
                    let _ = scope.backend.close_socket(&ctx, handle).await;
                }
                for (id, scope) in remaining_listeners {
                    let handle =
                        microcrab_host_api::net::ListenerHandle(microcrab_host_api::HandleId(id));
                    let ctx = microcrab_host_api::OpContext {
                        deadline: None,
                        cancel: CancellationToken::new(),
                        trace_id: scope.trace_id.clone(),
                        principal: scope.principal.clone(),
                    };
                    let _ = scope.backend.close_listener(&ctx, handle).await;
                }
                for (id, scope) in remaining_udp {
                    let handle =
                        microcrab_host_api::net::UdpSocketHandle(microcrab_host_api::HandleId(id));
                    let ctx = microcrab_host_api::OpContext {
                        deadline: None,
                        cancel: CancellationToken::new(),
                        trace_id: scope.trace_id.clone(),
                        principal: scope.principal.clone(),
                    };
                    let _ = scope.backend.close_udp(&ctx, handle).await;
                }
            });
        }
    }
}

impl RuntimeState {
    pub(super) fn has_mutation_outcome(&self) -> bool {
        self.known_write_committed
    }
    pub(super) fn confinement_failure(&self) -> Option<Error> {
        let mut diagnostic = self.confinement_diagnostic.clone()?;
        if self.known_write_committed {
            diagnostic.effects = crate::observation::diagnostics::EffectKnowledge::Committed;
        }
        Some(Error::diagnostic(diagnostic))
    }
}

pub(super) struct Instance {
    pub(super) store: Store<RuntimeState>,
    pub(super) component_instance: wasmtime::component::Instance,
    pub(super) bindings: GuestBindings,
    pub(super) poisoned: bool,
    pub(super) failure_evidence: Option<FailureEvidence>,
    pub(super) recovery_cleanup: Option<RecoveryCleanup>,
}

/// Exact scope abandoned by an established trap. The Execution Registry and
/// Process Registry retain cleanup authority if this bounded join fails.
pub(super) struct ExecutionCleanup {
    pub(super) registry: std::sync::Weak<crate::runtime::execution::ExecutionRegistry>,
    pub(super) id: crate::runtime::execution::ExecutionId,
}

impl ExecutionCleanup {
    pub(super) fn capture(context: &ToolContext) -> Option<Self> {
        Some(Self {
            registry: std::sync::Weak::clone(&Arc::downgrade(&context.state.executions())),
            id: context.execution_id?,
        })
    }

    pub(super) async fn acknowledge(&self) -> Result<(), Error> {
        let registry = self.registry.upgrade().ok_or(Error::Closed)?;
        registry.cleanup_controller(self.id).await
    }
}

pub(super) struct RecoveryCleanup {
    pub(super) execution: ExecutionCleanup,
    pub(super) processes: Arc<dyn crate::runtime::execution::process::ProcessControl>,
    pub(super) handles: Vec<u64>,
    pub(super) process_launch_uncertain: bool,
    pub(super) redaction: crate::runtime::execution::InvocationRedaction,
    pub(super) timeout: Duration,
}

impl RecoveryCleanup {
    pub(super) fn capture(state: &RuntimeState) -> Option<Self> {
        let context = state.tool_context.as_ref()?;
        Some(Self {
            execution: ExecutionCleanup::capture(context)?,
            processes: context.processes.clone(),
            handles: state
                .process_grants
                .keys()
                .filter(|id| !state.borrowed_processes.contains(id))
                .chain(state.private_process_grants.keys())
                .copied()
                .collect(),
            process_launch_uncertain: state.process_launch_uncertain,
            redaction: context.redaction_handle(),
            timeout: Duration::from_millis(context.state.snapshot().limits.lifecycle_timeout_ms),
        })
    }

    pub(super) async fn acknowledge(&self, epoch_ended: &CancellationToken) -> bool {
        tokio::select! {
            biased;
            _ = epoch_ended.cancelled() => false,
            result = tokio::time::timeout(self.timeout, async {
                let processes = async {
                    let mut acknowledged = true;
                    for &id in &self.handles {
                        let handle = microcrab_host_api::process::ProcessHandle(microcrab_host_api::HandleId(id));
                        if (self.processes.owns_process(handle)
                            || self.processes.owns_private_process(handle))
                            && let Err(error) = self.processes.release_process(handle, CancellationToken::new()).await
                            && (self.processes.owns_process(handle)
                                || self.processes.owns_private_process(handle))
                        {
                            report_untransferred_process_cleanup_failure(&error, &self.redaction);
                            acknowledged = false;
                        }
                    }
                    acknowledged
                };
                let (processes, execution) = tokio::join!(processes, self.execution.acknowledge());
                processes && execution.is_ok() && !self.process_launch_uncertain
            }) => result.unwrap_or(false),
        }
    }
}

pub(super) fn report_untransferred_process_cleanup_failure(
    error: &Error,
    redaction: &crate::runtime::execution::InvocationRedaction,
) {
    let reason = redaction.redact_text(&error.diagnostic_reason());
    tracing::warn!(
        target: "microcrab_session::runtime::wasm",
        reason = %reason,
        "Untransferred WASM process cleanup failed"
    );
}

pub(super) fn clear_foreground_state(state: &mut RuntimeState) {
    state.script_profile = script::ScriptProfile::Standard;
    state.slash_read_only = false;
    state.framed_content = None;
    state.fs_handles.detach();
    let orphaned_sockets: Vec<(u64, Arc<host_net::NetSocketScope>)> = state
        .invocation_net_sockets
        .drain(..)
        .filter_map(|id| state.net_sockets.remove(&id).map(|scope| (id, scope)))
        .collect();
    let orphaned_listeners: Vec<(u64, Arc<host_net::NetSocketScope>)> = state
        .invocation_net_listeners
        .drain(..)
        .filter_map(|id| state.net_listeners.remove(&id).map(|scope| (id, scope)))
        .collect();
    let orphaned_udp: Vec<(u64, Arc<host_net::NetSocketScope>)> = state
        .invocation_net_udp_sockets
        .drain(..)
        .filter_map(|id| state.net_udp_sockets.remove(&id).map(|scope| (id, scope)))
        .collect();
    for (_, scope) in orphaned_sockets
        .iter()
        .chain(orphaned_listeners.iter())
        .chain(orphaned_udp.iter())
    {
        scope.cancel.cancel();
    }
    if let Some(runtime) = state
        .runtime_persistent
        .clone()
        .or_else(|| state.runtime.clone())
        && (!orphaned_sockets.is_empty()
            || !orphaned_listeners.is_empty()
            || !orphaned_udp.is_empty())
    {
        runtime.spawn(async move {
            for (id, scope) in orphaned_sockets {
                let handle =
                    microcrab_host_api::net::SocketHandle(microcrab_host_api::HandleId(id));
                let ctx = microcrab_host_api::OpContext {
                    deadline: None,
                    cancel: CancellationToken::new(),
                    trace_id: scope.trace_id.clone(),
                    principal: scope.principal.clone(),
                };
                let _ = scope.backend.close_socket(&ctx, handle).await;
            }
            for (id, scope) in orphaned_listeners {
                let handle =
                    microcrab_host_api::net::ListenerHandle(microcrab_host_api::HandleId(id));
                let ctx = microcrab_host_api::OpContext {
                    deadline: None,
                    cancel: CancellationToken::new(),
                    trace_id: scope.trace_id.clone(),
                    principal: scope.principal.clone(),
                };
                let _ = scope.backend.close_listener(&ctx, handle).await;
            }
            for (id, scope) in orphaned_udp {
                let handle =
                    microcrab_host_api::net::UdpSocketHandle(microcrab_host_api::HandleId(id));
                let ctx = microcrab_host_api::OpContext {
                    deadline: None,
                    cancel: CancellationToken::new(),
                    trace_id: scope.trace_id.clone(),
                    principal: scope.principal.clone(),
                };
                let _ = scope.backend.close_udp(&ctx, handle).await;
            }
        });
    }
    state.binding = None;
    state.tool_context = None;
    state.operation_scope = None;
    state.references = None;
    state.mutation_scope = None;
    state.round_snapshot = None;
    state.staged_round_vars = None;
    state.staged_wake = None;
    state.turn_completion_facts = None;
    state.slash_batch_facts = None;
    state.process_grants.clear();
    state.private_process_grants.clear();
    state.admitted_process_scope = None;
    state.process_launch_uncertain = false;
    state.borrowed_processes.clear();
    state.confinement_diagnostic = None;
    state.operation_cancelled = false;
    state.operation_diagnostic = None;
    state.operation_diagnostic_authoritative = false;
    state.known_write_committed = false;
    state.runtime = None;
    state.operation_calls_remaining = 0;
    state.input_bytes_remaining = 0;
    state.output_bytes_remaining = 0;
    state.cancellation = CancellationToken::new();
}

#[expect(
    clippy::too_many_arguments,
    reason = "Foreground guest calls carry distinct execution and epoch cancellation plus independently optional Session capabilities"
)]
pub(super) fn prepare_foreground_store(
    compiled: &Compiled,
    mut store: wasmtime::StoreContextMut<'_, RuntimeState>,
    cancellation: CancellationToken,
    epoch_cancellation: CancellationToken,
    deadline: Instant,
    runtime: Option<tokio::runtime::Handle>,
    binding: Option<SessionBinding>,
    tool_context: Option<ToolContext>,
    operation_scope: Option<(String, Value)>,
) -> Result<(), Error> {
    {
        let state = store.data_mut();
        {
            let runtime = state.runtime.clone();
            let mut deadline = state.deadline;
            let res = state.fs_handles.cleanup(runtime.as_ref(), &mut deadline);
            state.deadline = deadline;
            res?;
        }
        state.idle_background = false;
        state.cancellation = cancellation;
        state.epoch_cancellation = epoch_cancellation;
        state.deadline = deadline;
    }
    store.set_epoch_deadline(1);
    {
        let state = store.data_mut();
        if runtime.is_some() && state.runtime_persistent.is_none() {
            state.runtime_persistent = runtime.clone();
        }
        state.runtime = runtime;
        state.binding = binding;
        if let Some(invocation) = &tool_context {
            state.host_info_json = invocation.state.wasm_instances().host_info(compiled);
        }
        state.tool_context = tool_context;
        state.operation_scope = operation_scope;
        state.references = None;
        state.mutation_scope = None;
        state.round_snapshot = None;
        state.staged_round_vars = None;
        state.staged_wake = None;
        state.turn_completion_facts = None;
        state.slash_batch_facts = None;
        state.script_profile = compiled.script_profile;
        state.slash_read_only = false;
        state.process_grants.clear();
        state.private_process_grants.clear();
        state.admitted_process_scope = None;
        state.process_launch_uncertain = false;
        state.borrowed_processes.clear();
        state.invocation_net_sockets.clear();
        state.confinement_diagnostic = None;
        state.operation_cancelled = false;
        state.operation_diagnostic = None;
        state.operation_diagnostic_authoritative = false;
        state.known_write_committed = false;
        state.operation_calls_remaining = if state.tool_context.is_some() { 240 } else { 0 };
        state.input_bytes_remaining = compiled.limits.max_input_bytes;
        state.output_bytes_remaining = compiled.limits.max_output_bytes;
    }
    store.set_hostcall_fuel(compiled.limits.max_output_bytes);
    Ok(())
}

pub(super) fn settle_foreground_store<T>(
    compiled: &Compiled,
    mut store: wasmtime::StoreContextMut<'_, RuntimeState>,
    _boundary: &EvidenceBoundary,
    cancellation: &CancellationToken,
    epoch_cancellation: &CancellationToken,
    result: Result<T, Error>,
    guest_failed: bool,
) -> (Result<T, Error>, actor::ActorOutcomeMeta) {
    let mut failure_evidence = result.as_ref().err().and_then(FailureEvidence::from_error);
    let mut poisoned = failure_evidence.is_some();
    if failure_evidence.is_some()
        && store
            .data()
            .tool_context
            .as_ref()
            .is_some_and(|context| context.subject.is_tool())
        && let Some(recovery_cleanup) = RecoveryCleanup::capture(store.data())
    {
        let settled = if epoch_cancellation.is_cancelled()
            || (cancellation.is_cancelled() && !store.data().has_mutation_outcome())
        {
            Err(Error::Cancelled)
        } else {
            result
        };
        return (
            settled,
            actor::ActorOutcomeMeta {
                init_ready: false,
                poisoned: true,
                failure_evidence,
                recovery_cleanup: Some(recovery_cleanup),
            },
        );
    }

    let fs_cleanup = {
        let state = store.data_mut();
        let runtime = state.runtime.clone();
        let mut deadline = state.deadline;
        let res = state.fs_handles.cleanup(runtime.as_ref(), &mut deadline);
        state.deadline = deadline;
        res
    };
    let processes_cleanup = lifecycle::cleanup_init_processes(store.data_mut());
    let cleanup = fs_cleanup.and(processes_cleanup);
    let cleanup_succeeded = cleanup.is_ok();
    let result = match (result, cleanup) {
        (_, Err(error)) | (Err(error), Ok(())) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    };
    failure_evidence = result.as_ref().err().and_then(FailureEvidence::from_error);
    poisoned |= failure_evidence.is_some() || matches!(&result, Err(Error::Wasm(_)));
    let meta = actor::ActorOutcomeMeta {
        init_ready: false,
        poisoned,
        failure_evidence,
        recovery_cleanup: None,
    };

    if epoch_cancellation.is_cancelled()
        || (cancellation.is_cancelled() && !store.data().has_mutation_outcome())
    {
        return (Err(Error::Cancelled), meta);
    }
    let state = store.data();
    if state.operation_scope.is_some() && state.operation_cancelled && !state.has_mutation_outcome()
    {
        return (Err(Error::Cancelled), meta);
    }
    if Instant::now() >= state.deadline {
        use crate::observation::diagnostics::{
            DiagnosticCode, DiagnosticLayer, DiagnosticPhase, ToolDiagnostic, WasmFailure,
        };
        if poisoned && let Err(error) = result {
            return (Err(error), meta);
        }
        let mut diagnostic = ToolDiagnostic::new(
            DiagnosticCode::Timeout,
            DiagnosticLayer::Runtime,
            DiagnosticPhase::GuestExecution,
        );
        diagnostic.wasm_failure = Some(WasmFailure::WallDeadline {
            wall_timeout_ms: Some(compiled.limits.timeout_ms),
        });
        diagnostic.effective_timeout_ms = Some(compiled.limits.timeout_ms);
        return (Err(Error::diagnostic(diagnostic)), meta);
    }
    if cleanup_succeeded && let Some(error) = state.confinement_failure() {
        return (Err(error), meta);
    }
    let effective_failure = result.is_err() || guest_failed;
    if cleanup_succeeded
        && !(state.has_mutation_outcome() && !effective_failure)
        && !poisoned
        && let Some((diagnostic, _)) = &state.operation_diagnostic
        && (effective_failure
            || state.operation_diagnostic_authoritative
            || diagnostic.code == crate::observation::diagnostics::DiagnosticCode::PathOutsideRoot)
        && (diagnostic.reason.is_some()
            || diagnostic.code == crate::observation::diagnostics::DiagnosticCode::PathOutsideRoot)
    {
        let mut diagnostic = diagnostic.clone();
        if state.known_write_committed {
            diagnostic.effects = crate::observation::diagnostics::EffectKnowledge::Committed;
        }
        return (Err(Error::diagnostic(diagnostic)), meta);
    }
    (result, meta)
}

/// A cached store must never retain the Session (or its command endpoint) while
/// idle. This guard also runs if a Host implementation unwinds on the worker.
pub(super) struct InvocationScope<'a>(pub(super) &'a mut Instance);
impl Drop for InvocationScope<'_> {
    fn drop(&mut self) {
        let state = self.0.store.data_mut();
        state.fs_handles.detach();
        if self.0.recovery_cleanup.is_none()
            && let (Some(runtime), Some(context)) = (&state.runtime, &state.tool_context)
        {
            let processes = context.processes.clone();
            let handles: Vec<_> = state
                .process_grants
                .keys()
                .filter(|id| !state.borrowed_processes.contains(id))
                .chain(state.private_process_grants.keys())
                .copied()
                .collect();
            if !handles.is_empty() {
                let redaction = context.redaction_handle();
                runtime.spawn(async move {
                    for id in handles {
                        let handle = microcrab_host_api::process::ProcessHandle(
                            microcrab_host_api::HandleId(id),
                        );
                        if (processes.owns_process(handle)
                            || processes.owns_private_process(handle))
                            && let Err(error) = processes
                                .release_process(handle, CancellationToken::new())
                                .await
                        {
                            report_untransferred_process_cleanup_failure(&error, &redaction);
                        }
                    }
                });
            }
        }
        clear_foreground_state(state);
    }
}
