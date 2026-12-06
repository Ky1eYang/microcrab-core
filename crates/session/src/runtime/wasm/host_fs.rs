//! Synchronous `microcrab:host/fs@0.2.0` adapter backed by full `FsApi`.
//! Enforces invocation admission, per-call budgets, path normalization diagnostics,
//! and automatic `ExecutionController` cleanup for open file handles.

use super::{
    ImportFailure, RuntimeState,
    host_process::{
        begin_state, error, host_error, normalization_error, private_error,
        record_failure_immediate, record_finish,
    },
    microcrab::host::{fs, fs_async, types},
};
use crate::runtime::execution::ExecutionController;
use microcrab_host_api::{self as host, FsApi};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Instant, UNIX_EPOCH},
};
use tokio::sync::oneshot;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use wasmtime::StoreContextMut;
use wasmtime::component::{
    Accessor, Destination, FutureReader, HasData, HasSelf, Linker, StreamProducer, StreamReader,
    StreamResult, VecBuffer,
};

const MAX_READ_CHUNK_BYTES: usize = 1024 * 1024;
const MAX_WRITE_CHUNK_BYTES: usize = 1024 * 1024;

pub(super) fn supported_operation(name: &str) -> bool {
    matches!(
        name,
        "filesystem.stat"
            | "filesystem.list"
            | "filesystem.open"
            | "filesystem.read"
            | "filesystem.write"
            | "filesystem.fsync"
            | "filesystem.close"
            | "filesystem.mkdir"
            | "filesystem.rename"
            | "filesystem.remove"
            | "filesystem.atomic-write"
    )
}

pub(super) fn supported_async_operation(name: &str) -> bool {
    matches!(name, "filesystem.list")
}

pub(super) struct HostFsData;

impl HasData for HostFsData {
    type Data<'a> = &'a mut RuntimeState;
}

pub(super) fn add_to_linker(linker: &mut Linker<RuntimeState>) -> wasmtime::Result<()> {
    fs::add_to_linker::<_, HasSelf<RuntimeState>>(linker, |state| state)
}

pub(super) fn add_async_to_linker(linker: &mut Linker<RuntimeState>) -> wasmtime::Result<()> {
    fs_async::add_to_linker::<_, HostFsData>(linker, |state| state)
}

struct OpenEntry {
    handle: host::filesystem::FileHandle,
    path: String,
    writable: bool,
    context: host::OpContext,
    backend: Arc<dyn host::Host>,
}

struct FsPreparedOp {
    backend: Arc<dyn host::Host>,
    context: host::OpContext,
    epoch: CancellationToken,
    started: Instant,
    mutation_scope: Option<super::MutationScope>,
}

fn mutation_scope_error(error: crate::Error) -> ImportFailure<types::HostError> {
    let detail = error.diagnostic_reason();
    let (category, diag_code) = match &error {
        crate::Error::Cancelled => (
            types::ErrorCategory::Cancelled,
            crate::observation::diagnostics::DiagnosticCode::Cancelled,
        ),
        crate::Error::Denied(_) => (
            types::ErrorCategory::Permission,
            crate::observation::diagnostics::DiagnosticCode::PermissionDenied,
        ),
        crate::Error::Limit(_) => (
            types::ErrorCategory::Io,
            crate::observation::diagnostics::DiagnosticCode::Io,
        ),
        _ => (
            types::ErrorCategory::Conflict,
            crate::observation::diagnostics::DiagnosticCode::Conflict,
        ),
    };
    let mut out = private_error(category, &detail);
    let mut safe = crate::observation::diagnostics::ToolDiagnostic::new(
        diag_code,
        crate::observation::diagnostics::DiagnosticLayer::Host,
        crate::observation::diagnostics::DiagnosticPhase::HostOperation,
    );
    safe.reason = Some(crate::observation::diagnostics::SafeDiagnosticReason::new(
        &detail,
    ));
    out.message = super::encode_diagnostic(&safe);
    out
}

fn receipt_status(category: types::ErrorCategory) -> crate::runtime::journal::HostEffectStatus {
    match category {
        types::ErrorCategory::NotFound
        | types::ErrorCategory::Permission
        | types::ErrorCategory::Conflict
        | types::ErrorCategory::Unsupported => crate::runtime::journal::HostEffectStatus::Failed,
        types::ErrorCategory::Io
        | types::ErrorCategory::Timeout
        | types::ErrorCategory::Cancelled => crate::runtime::journal::HostEffectStatus::Uncertain,
    }
}

fn begin_fs_op(
    state: &mut RuntimeState,
    input_bytes: usize,
) -> Result<FsPreparedOp, ImportFailure<types::HostError>> {
    if state.tool_context.is_none()
        && let Some(scope) = state.mutation_scope.clone().filter(|s| s.is_travel())
    {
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
        let context = host::OpContext {
            deadline: None,
            cancel: state.cancellation.child_token(),
            trace_id: scope.invocation().call_id,
            principal: scope.owner().session().to_owned(),
        };
        return Ok(FsPreparedOp {
            backend,
            context,
            epoch: state.epoch_cancellation.clone(),
            started,
            mutation_scope: Some(scope),
        });
    }
    let prep = begin_state(state, input_bytes)?;
    Ok(FsPreparedOp {
        backend: prep.backend,
        context: prep.context,
        epoch: prep.epoch,
        started: prep.started,
        mutation_scope: state.mutation_scope.clone(),
    })
}

struct FsOwner {
    cancellation: CancellationToken,
    entries: tokio::sync::Mutex<HashMap<u64, OpenEntry>>,
}

impl Drop for FsOwner {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

impl FsOwner {
    async fn close_id(&self, id: u64) -> Result<(), host::HostError> {
        let mut entries = self.entries.lock().await;
        let entry = entries.get(&id).ok_or_else(|| {
            host::HostError::new(
                host::ErrorCategory::Permission,
                "file handle is foreign, expired or closed",
            )
        })?;
        let cleanup_ctx = host::OpContext {
            deadline: None,
            cancel: CancellationToken::new(),
            ..entry.context.clone()
        };
        FsApi::close(entry.backend.as_ref(), &cleanup_ctx, entry.handle).await?;
        entry.context.cancel.cancel();
        entries.remove(&id);
        Ok(())
    }
}

#[async_trait::async_trait]
impl ExecutionController for FsOwner {
    async fn cancel(&self, _: CancellationToken) -> Result<(), crate::Error> {
        self.cancellation.cancel();
        Ok(())
    }

    async fn release(&self, _: CancellationToken) -> Result<(), crate::Error> {
        self.cancellation.cancel();
        let mut entries = self.entries.lock().await;
        let ids: Vec<_> = entries.keys().copied().collect();
        let mut first = None;
        for id in ids {
            let entry = entries
                .get(&id)
                .expect("identity selected under the same owner gate");
            let cleanup_ctx = host::OpContext {
                deadline: None,
                cancel: CancellationToken::new(),
                ..entry.context.clone()
            };
            match FsApi::close(entry.backend.as_ref(), &cleanup_ctx, entry.handle).await {
                Ok(()) => {
                    entry.context.cancel.cancel();
                    entries.remove(&id);
                }
                Err(source) => {
                    first.get_or_insert_with(|| {
                        crate::Error::from_host_error(host::ToolError::Host(source))
                    });
                }
            }
        }
        first.map_or(Ok(()), Err)
    }
}

pub(super) struct FsHandles {
    owner: Option<Arc<FsOwner>>,
    next: u64,
}

impl Default for FsHandles {
    fn default() -> Self {
        Self {
            owner: None,
            next: 1,
        }
    }
}

impl FsHandles {
    pub(super) fn detach(&mut self) {
        if let Some(owner) = self.owner.take() {
            owner.cancellation.cancel();
        }
    }

    pub(super) fn cleanup(&mut self, runtime: Option<&tokio::runtime::Handle>, deadline: &mut Instant) -> Result<(), crate::Error> {
        let Some(owner) = self.owner.take() else {
            return Ok(());
        };
        let Some(runtime) = runtime else {
            owner.cancellation.cancel();
            return Ok(());
        };
        let started = Instant::now();
        let result = super::block_on_host(runtime, owner.release(CancellationToken::new()));
        *deadline += started.elapsed();
        result
    }
}

impl Drop for FsHandles {
    fn drop(&mut self) {
        self.detach();
    }
}

fn is_init_phase(state: &RuntimeState) -> bool {
    state.tool_context.as_ref().is_some_and(|ctx| {
        matches!(
            ctx.subject,
            crate::policy::InvocationSubject::AgentInit { .. }
        )
    })
}

fn ensure_owner(state: &mut RuntimeState) -> Result<Arc<FsOwner>, ImportFailure<types::HostError>> {
    if let Some(owner) = &state.fs_handles.owner {
        return Ok(owner.clone());
    }
    let init_mode = is_init_phase(state);
    let travel_mode = state
        .tool_context
        .is_none()
        && state.mutation_scope.as_ref().is_some_and(|s| s.is_travel());
    if !travel_mode && !init_mode && state.tool_context.is_none() {
        return Err(error(
            types::ErrorCategory::Permission,
            "file cleanup requires an admitted invocation",
        ));
    }
    let owner = Arc::new(FsOwner {
        cancellation: state.cancellation.child_token(),
        entries: Default::default(),
    });
    if !init_mode && let Some(context) = state.tool_context.as_ref() {
        context
            .retain_cleanup(owner.clone())
            .map_err(|source| private_error(types::ErrorCategory::Io, &source.to_string()))?;
    }
    state.fs_handles.owner = Some(owner.clone());
    Ok(owner)
}

fn validate_path(path: &str) -> Result<(), ImportFailure<types::HostError>> {
    let reason = if path.is_empty() {
        Some("Host resource path must not be empty")
    } else if path.len() > 4096 {
        Some("Host resource path exceeds 4096 bytes")
    } else if path.contains('\0') {
        Some("Host resource path contains a NUL byte")
    } else {
        None
    };
    if let Some(reason) = reason {
        return Err(error(types::ErrorCategory::Permission, reason));
    }
    Ok(())
}

fn runtime_handle(
    state: &RuntimeState,
) -> Result<tokio::runtime::Handle, ImportFailure<types::HostError>> {
    state.runtime.clone().ok_or_else(|| {
        error(
            types::ErrorCategory::Unsupported,
            "Host runtime unavailable",
        )
    })
}

fn map_file_kind(kind: host::filesystem::FileKind) -> fs::FileKind {
    match kind {
        host::filesystem::FileKind::File => fs::FileKind::File,
        host::filesystem::FileKind::Directory => fs::FileKind::Directory,
        host::filesystem::FileKind::Symlink => fs::FileKind::Symlink,
        host::filesystem::FileKind::Other => fs::FileKind::Other,
    }
}

fn map_open_flags(flags: fs::OpenFlags) -> host::filesystem::OpenOptions {
    host::filesystem::OpenOptions {
        read: flags.contains(fs::OpenFlags::READ),
        write: flags.contains(fs::OpenFlags::WRITE),
        create: flags.contains(fs::OpenFlags::CREATE),
        truncate: flags.contains(fs::OpenFlags::TRUNCATE),
        append: flags.contains(fs::OpenFlags::APPEND),
        exclusive: flags.contains(fs::OpenFlags::EXCLUSIVE),
    }
}

impl fs_async::Host for RuntimeState {}

struct ListStreamProducer {
    stream: host::BoxStream<Vec<host::filesystem::ListBatchEntry>>,
    pending: Option<Vec<fs_async::ListEntry>>,
    terminal_tx: Option<oneshot::Sender<Result<(), types::HostError>>>,
    cancel: CancellationToken,
    epoch: CancellationToken,
    epoch_fut: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl ListStreamProducer {
    fn new(
        stream: host::BoxStream<Vec<host::filesystem::ListBatchEntry>>,
        terminal_tx: oneshot::Sender<Result<(), types::HostError>>,
        cancel: CancellationToken,
        epoch: CancellationToken,
    ) -> Self {
        let epoch_fut = Box::pin(epoch.clone().cancelled_owned());
        Self {
            stream,
            pending: None,
            terminal_tx: Some(terminal_tx),
            cancel,
            epoch,
            epoch_fut,
        }
    }

    fn finish_terminal(&mut self, outcome: Result<(), types::HostError>) {
        if let Some(tx) = self.terminal_tx.take() {
            let _ = tx.send(outcome);
        }
    }
}

impl Drop for ListStreamProducer {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.finish_terminal(Ok(()));
    }
}

impl<D> StreamProducer<D> for ListStreamProducer {
    type Item = fs_async::ListEntry;
    type Buffer = VecBuffer<Self::Item>;

    fn poll_produce<'a>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<'a, D>,
        mut dst: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let me = self.get_mut();
        if me.epoch.is_cancelled() || me.epoch_fut.as_mut().poll(cx).is_ready() {
            me.cancel.cancel();
            me.finish_terminal(Err(error(
                types::ErrorCategory::Cancelled,
                "Host fs.list cancelled",
            )
            .wire));
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        let remaining = dst.remaining(&mut store);
        if let Some(batch) = me.pending.take() {
            if remaining == Some(0) {
                me.pending = Some(batch);
                return Poll::Ready(Ok(StreamResult::Completed));
            }
            dst.set_buffer(batch.into());
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        loop {
            match me.stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(entries))) => {
                    if entries.is_empty() {
                        continue;
                    }
                    let converted: Vec<fs_async::ListEntry> = entries
                        .into_iter()
                        .map(|entry| fs_async::ListEntry {
                            root_index: entry.root_index,
                            name: entry.name,
                            kind: map_file_kind(entry.kind),
                        })
                        .collect();
                    if remaining == Some(0) {
                        me.pending = Some(converted);
                    } else {
                        dst.set_buffer(converted.into());
                    }
                    return Poll::Ready(Ok(StreamResult::Completed));
                }
                Poll::Ready(Some(Err(err))) => {
                    let wire = host_error(err).wire;
                    me.finish_terminal(Err(wire));
                    return Poll::Ready(Ok(StreamResult::Dropped));
                }
                Poll::Ready(None) => {
                    me.finish_terminal(Ok(()));
                    return Poll::Ready(Ok(StreamResult::Dropped));
                }
                Poll::Pending => {
                    return if finish {
                        Poll::Ready(Ok(StreamResult::Cancelled))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

impl<T: Send> fs_async::HostWithStore<T> for HostFsData {
    async fn list(
        accessor: &Accessor<T, Self>,
        paths: Vec<String>,
        opts: fs_async::ListStreamOptions,
    ) -> Result<fs_async::ListStream, types::HostError> {
        let total_bytes = paths.iter().map(|p| p.len()).sum::<usize>().saturating_add(32);
        let prep = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let prep = begin_fs_op(state, total_bytes)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            if paths.is_empty() || paths.len() > 256 {
                return Err(record_finish::<()>(
                    state,
                    prep.started.elapsed(),
                    None,
                    Err(error(
                        types::ErrorCategory::Conflict,
                        "fs-async.list requires 1..=256 root paths",
                    )),
                )
                .unwrap_err());
            }
            for path in &paths {
                if let Err(err) = validate_path(path) {
                    return Err(record_finish::<()>(state, prep.started.elapsed(), None, Err(err)).unwrap_err());
                }
            }
            Ok(prep)
        })?;

        let stream_cancel = prep.context.cancel.clone();
        let cancel_on_drop = stream_cancel.clone().drop_guard();
        let mut norm_diag = None;
        let options = host::filesystem::ListOptions {
            recursive: opts.recursive,
            include_hidden: opts.include_hidden,
            depth: opts.depth,
        };
        let batch_size = opts
            .batch_size
            .map_or(128usize, |n| usize::try_from(n).unwrap_or(128))
            .clamp(1, 512);

        let stream_res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.list cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.list cancelled")),
            result = async {
                let mut actual_paths = Vec::with_capacity(paths.len());
                for path in paths {
                    let actual = prep
                        .backend
                        .normalize_resource(path.into(), prep.context.cancel.clone())
                        .await
                        .map_err(|source| normalization_error(source, &mut norm_diag))?;
                    if let Some(scope) = prep.mutation_scope.as_ref().filter(|s| s.is_travel()) {
                        scope.check_travel_path(&actual).map_err(mutation_scope_error)?;
                    }
                    actual_paths.push(PathBuf::from(actual));
                }
                FsApi::list_stream(
                    prep.backend.as_ref(),
                    &prep.context,
                    actual_paths,
                    options,
                    batch_size,
                )
                .await
                .map_err(host_error)
            } => result,
        };

        let elapsed = prep.started.elapsed();
        let stream = match stream_res {
            Ok(stream) => stream,
            Err(err) => {
                return Err(accessor
                    .with(|mut store| record_finish::<()>(store.get(), elapsed, norm_diag, Err(err)))
                    .unwrap_err());
            }
        };

        cancel_on_drop.disarm();
        let (terminal_tx, terminal_rx) = oneshot::channel::<Result<(), types::HostError>>();
        let producer = ListStreamProducer::new(stream, terminal_tx, stream_cancel, prep.epoch);
        accessor.with(|mut store| {
            record_finish(store.get(), elapsed, norm_diag, Ok(()))?;
            let entries = StreamReader::new(&mut store, producer).map_err(|_err| {
                error(
                    types::ErrorCategory::Io,
                    "failed to allocate Host fs.list stream",
                )
                .wire
            })?;
            let terminal = FutureReader::new(&mut store, async move {
                let outcome = match terminal_rx.await {
                    Ok(res) => res,
                    Err(_) => {
                        Err(error(types::ErrorCategory::Cancelled, "Host fs.list closed").wire)
                    }
                };
                Ok::<_, wasmtime::Error>(outcome)
            })
            .map_err(|_err| {
                error(
                    types::ErrorCategory::Io,
                    "failed to allocate Host fs.list future",
                )
                .wire
            })?;
            Ok(fs_async::ListStream { entries, terminal })
        })
    }
}

impl fs::Host for RuntimeState {
    fn stat(&mut self, path: String) -> Result<fs::FileMeta, types::HostError> {
        let prep = begin_fs_op(self, path.len().saturating_add(16))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if let Err(err) = validate_path(&path) {
            return record_finish(self, prep.started.elapsed(), None, Err(err));
        }
        let Ok(runtime) = runtime_handle(self) else {
            return record_finish(
                self,
                prep.started.elapsed(),
                None,
                Err(error(types::ErrorCategory::Unsupported, "Host runtime unavailable")),
            );
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let mut norm_diag = None;
        let res = super::block_on_host(&runtime, async {
            tokio::select! { biased;
                _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.stat cancelled")),
                _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.stat cancelled")),
                result = async {
                    let actual = prep.backend.normalize_resource(path.into(), prep.context.cancel.clone())
                        .await
                        .map_err(|source| normalization_error(source, &mut norm_diag))?;
                    if let Some(scope) = prep.mutation_scope.as_ref().filter(|s| s.is_travel()) {
                        scope.check_travel_path(&actual).map_err(mutation_scope_error)?;
                    }
                    FsApi::stat(prep.backend.as_ref(), &prep.context, Path::new(&actual))
                        .await
                        .map_err(host_error)
                } => result,
            }
        })
        .map(|meta| fs::FileMeta {
            kind: map_file_kind(meta.kind),
            size: meta.size,
            modified_ms: meta
                .modified
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .and_then(|duration| u64::try_from(duration.as_millis()).ok()),
        });
        record_finish(self, prep.started.elapsed(), norm_diag, res)
    }

    fn list(
        &mut self,
        path: String,
        opts: fs::ListOptions,
    ) -> Result<Vec<fs::DirEntry>, types::HostError> {
        let prep = begin_fs_op(self, path.len().saturating_add(16))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if let Err(err) = validate_path(&path) {
            return record_finish(self, prep.started.elapsed(), None, Err(err));
        }
        let Ok(runtime) = runtime_handle(self) else {
            return record_finish(
                self,
                prep.started.elapsed(),
                None,
                Err(error(types::ErrorCategory::Unsupported, "Host runtime unavailable")),
            );
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let mut norm_diag = None;
        let options = host::filesystem::ListOptions {
            recursive: opts.recursive,
            include_hidden: opts.include_hidden,
            depth: None,
        };
        let res = super::block_on_host(&runtime, async {
            tokio::select! { biased;
                _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.list cancelled")),
                _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.list cancelled")),
                result = async {
                    let actual = prep.backend.normalize_resource(path.into(), prep.context.cancel.clone())
                        .await
                        .map_err(|source| normalization_error(source, &mut norm_diag))?;
                    if let Some(scope) = prep.mutation_scope.as_ref().filter(|s| s.is_travel()) {
                        scope.check_travel_path(&actual).map_err(mutation_scope_error)?;
                    }
                    FsApi::list(prep.backend.as_ref(), &prep.context, Path::new(&actual), options)
                        .await
                        .map_err(host_error)
                } => result,
            }
        })
        .map(|entries| {
            entries
                .into_iter()
                .map(|entry| fs::DirEntry {
                    name: entry.name,
                    kind: map_file_kind(entry.kind),
                })
                .collect()
        });
        record_finish(self, prep.started.elapsed(), norm_diag, res)
    }

    fn open(&mut self, path: String, flags: fs::OpenFlags) -> Result<fs::FileHandle, types::HostError> {
        let mut prep = begin_fs_op(self, path.len().saturating_add(16))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if let Err(err) = validate_path(&path) {
            return record_finish(self, prep.started.elapsed(), None, Err(err));
        }
        let options = map_open_flags(flags);
        let writable = options.write || options.create || options.truncate || options.append;
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let owner = match ensure_owner(self) {
            Ok(owner) => owner,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let id = self.fs_handles.next;
        let Some(next) = id.checked_add(1) else {
            return record_finish(
                self,
                prep.started.elapsed(),
                None,
                Err(error(types::ErrorCategory::Io, "file handle identities exhausted")),
            );
        };
        // Open handle lifetime outlives the individual open call's cancellation token.
        prep.context.cancel = CancellationToken::new();
        let guard = prep.context.cancel.clone().drop_guard();
        let mut norm_diag = None;
        let res = super::block_on_host(&runtime, async {
            let mut entries = owner.entries.lock().await;
            let (actual, handle) = tokio::select! { biased;
                _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.open cancelled")),
                _ = owner.cancellation.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.open cancelled")),
                _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.open cancelled")),
                result = async {
                    let actual = prep.backend.normalize_resource(path.into(), prep.context.cancel.clone())
                        .await
                        .map_err(|source| normalization_error(source, &mut norm_diag))?;
                    if let Some(scope) = &prep.mutation_scope {
                        if writable {
                            scope
                                .check_write_permitted(std::slice::from_ref(&actual))
                                .map_err(mutation_scope_error)?;
                        } else if scope.is_travel() {
                            scope
                                .check_travel_path(&actual)
                                .map_err(mutation_scope_error)?;
                        }
                    }
                    let handle = FsApi::open(prep.backend.as_ref(), &prep.context, Path::new(&actual), options)
                        .await
                        .map_err(host_error)?;
                    Ok((actual, handle))
                } => result,
            }?;
            entries.insert(
                id,
                OpenEntry {
                    handle,
                    path: actual,
                    writable,
                    context: prep.context.clone(),
                    backend: prep.backend,
                },
            );
            Ok(fs::FileHandle { id })
        });
        if res.is_ok() {
            let _ = guard.disarm();
            self.fs_handles.next = next;
        }
        record_finish(self, prep.started.elapsed(), norm_diag, res)
    }

    fn read(
        &mut self,
        h: fs::FileHandle,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, types::HostError> {
        let prep = begin_fs_op(self, 24)
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        let req_len = len as usize;
        if req_len > MAX_READ_CHUNK_BYTES {
            return record_finish(
                self,
                prep.started.elapsed(),
                None,
                Err(error(types::ErrorCategory::Io, "file read chunk exceeds single-batch limit")),
            );
        }
        let owner = match self.fs_handles.owner.clone() {
            Some(owner) => owner,
            None => {
                return record_finish(
                    self,
                    prep.started.elapsed(),
                    None,
                    Err(error(
                        types::ErrorCategory::Permission,
                        "file handle is foreign, expired or closed",
                    )),
                );
            }
        };
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = super::block_on_host(&runtime, async {
            let entries = owner.entries.lock().await;
            let entry = entries.get(&h.id).ok_or_else(|| {
                error(
                    types::ErrorCategory::Permission,
                    "file handle is foreign, expired or closed",
                )
            })?;
            tokio::select! { biased;
                _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.read cancelled")),
                _ = owner.cancellation.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.read cancelled")),
                _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.read cancelled")),
                result = FsApi::read(entry.backend.as_ref(), &prep.context, entry.handle, offset, req_len) => {
                    let bytes = result.map_err(host_error)?;
                    if bytes.len() > req_len {
                        return Err(error(types::ErrorCategory::Io, "Host file read exceeded requested byte count"));
                    }
                    Ok(bytes.to_vec())
                }
            }
        });
        record_finish(self, prep.started.elapsed(), None, res)
    }

    fn write(
        &mut self,
        h: fs::FileHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<u32, types::HostError> {
        let len = data.len();
        let prep = begin_fs_op(self, len.saturating_add(24))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if len > MAX_WRITE_CHUNK_BYTES {
            return record_finish(
                self,
                prep.started.elapsed(),
                None,
                Err(error(types::ErrorCategory::Io, "file write chunk exceeds single-batch limit")),
            );
        }
        let owner = match self.fs_handles.owner.clone() {
            Some(owner) => owner,
            None => {
                return record_finish(
                    self,
                    prep.started.elapsed(),
                    None,
                    Err(error(
                        types::ErrorCategory::Permission,
                        "file handle is foreign, expired or closed",
                    )),
                );
            }
        };
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = super::block_on_host(&runtime, async {
            let entries = owner.entries.lock().await;
            let entry = entries.get(&h.id).ok_or_else(|| {
                error(
                    types::ErrorCategory::Permission,
                    "file handle is foreign, expired or closed",
                )
            })?;
            if let Some(scope) = &prep.mutation_scope {
                if !entry.writable {
                    return Err(error(
                        types::ErrorCategory::Permission,
                        "file handle was not opened for writing",
                    ));
                }
                scope
                    .check_write_permitted(std::slice::from_ref(&entry.path))
                    .map_err(mutation_scope_error)?;
            }
            let write_res = if prep.mutation_scope.is_some() {
                FsApi::write(entry.backend.as_ref(), &prep.context, entry.handle, offset, host::Bytes::from(data))
                    .await
                    .map_err(host_error)
            } else {
                tokio::select! { biased;
                    _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.write cancelled")),
                    _ = owner.cancellation.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.write cancelled")),
                    result = FsApi::write(entry.backend.as_ref(), &prep.context, entry.handle, offset, host::Bytes::from(data)) => {
                        result.map_err(host_error)
                    }
                }
            };
            match write_res {
                Ok(written) => {
                    let count = u32::try_from(written).map_err(|_| {
                        error(types::ErrorCategory::Conflict, "file write count exceeds u32")
                    })?;
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "write",
                                vec![entry.path.clone()],
                                crate::runtime::journal::HostEffectStatus::Committed,
                                None,
                                written as u64,
                                false,
                                true,
                                None,
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Ok(count)
                }
                Err(err) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "write",
                                vec![entry.path.clone()],
                                receipt_status(err.wire.category),
                                None,
                                0,
                                false,
                                false,
                                Some(err.wire.message.chars().take(256).collect()),
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Err(err)
                }
            }
        });
        if res.is_ok() {
            self.known_write_committed = true;
        }
        record_finish(self, prep.started.elapsed(), None, res)
    }

    fn fsync(&mut self, h: fs::FileHandle) -> Result<(), types::HostError> {
        let prep = begin_fs_op(self, 8)
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        let owner = match self.fs_handles.owner.clone() {
            Some(owner) => owner,
            None => {
                return record_finish(
                    self,
                    prep.started.elapsed(),
                    None,
                    Err(error(
                        types::ErrorCategory::Permission,
                        "file handle is foreign, expired or closed",
                    )),
                );
            }
        };
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = super::block_on_host(&runtime, async {
            let entries = owner.entries.lock().await;
            let entry = entries.get(&h.id).ok_or_else(|| {
                error(
                    types::ErrorCategory::Permission,
                    "file handle is foreign, expired or closed",
                )
            })?;
            tokio::select! { biased;
                _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.fsync cancelled")),
                _ = owner.cancellation.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.fsync cancelled")),
                _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.fsync cancelled")),
                result = FsApi::fsync(entry.backend.as_ref(), &prep.context, entry.handle) => {
                    result.map_err(host_error)
                }
            }
        });
        record_finish(self, prep.started.elapsed(), None, res)
    }

    fn close(&mut self, h: fs::FileHandle) -> Result<(), types::HostError> {
        let Some(owner) = self.fs_handles.owner.clone() else {
            return Err(error(
                types::ErrorCategory::Permission,
                "file handle is foreign, expired or closed",
            )
            .wire);
        };
        let runtime = runtime_handle(self).map_err(|failure| failure.wire)?;
        let started = Instant::now();
        let closed = super::block_on_host(&runtime, owner.close_id(h.id)).map_err(host_error);
        record_finish(self, started.elapsed(), None, closed)
    }

    fn mkdir(&mut self, path: String, recursive: bool) -> Result<(), types::HostError> {
        let prep = begin_fs_op(self, path.len().saturating_add(16))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if let Err(err) = validate_path(&path) {
            return record_finish(self, prep.started.elapsed(), None, Err(err));
        }
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let mut norm_diag = None;
        let res = super::block_on_host(&runtime, async {
            let actual = prep.backend.normalize_resource(path.into(), prep.context.cancel.clone())
                .await
                .map_err(|source| normalization_error(source, &mut norm_diag))?;
            if let Some(scope) = &prep.mutation_scope {
                scope
                    .check_write_permitted(std::slice::from_ref(&actual))
                    .map_err(mutation_scope_error)?;
            }
            let mkdir_res = if prep.mutation_scope.is_some() {
                FsApi::mkdir(prep.backend.as_ref(), &prep.context, Path::new(&actual), recursive)
                    .await
                    .map_err(host_error)
            } else {
                tokio::select! { biased;
                    _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.mkdir cancelled")),
                    _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.mkdir cancelled")),
                    result = FsApi::mkdir(prep.backend.as_ref(), &prep.context, Path::new(&actual), recursive) => {
                        result.map_err(host_error)
                    }
                }
            };
            match mkdir_res {
                Ok(()) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "mkdir",
                                vec![actual],
                                crate::runtime::journal::HostEffectStatus::Committed,
                                None,
                                0,
                                false,
                                true,
                                None,
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Ok(())
                }
                Err(err) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "mkdir",
                                vec![actual],
                                receipt_status(err.wire.category),
                                None,
                                0,
                                false,
                                false,
                                Some(err.wire.message.chars().take(256).collect()),
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Err(err)
                }
            }
        });
        if res.is_ok() {
            self.known_write_committed = true;
        }
        record_finish(self, prep.started.elapsed(), norm_diag, res)
    }

    fn rename(&mut self, from: String, to: String) -> Result<(), types::HostError> {
        let prep = begin_fs_op(self, from.len().saturating_add(to.len()).saturating_add(16))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if let Err(err) = validate_path(&from).and_then(|()| validate_path(&to)) {
            return record_finish(self, prep.started.elapsed(), None, Err(err));
        }
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let mut norm_diag = None;
        let res = super::block_on_host(&runtime, async {
            let actual_from = prep.backend.normalize_resource(from.into(), prep.context.cancel.clone())
                .await
                .map_err(|source| normalization_error(source, &mut norm_diag))?;
            let actual_to = prep.backend.normalize_resource(to.into(), prep.context.cancel.clone())
                .await
                .map_err(|source| normalization_error(source, &mut norm_diag))?;
            if let Some(scope) = &prep.mutation_scope {
                scope
                    .check_write_permitted(&[actual_from.clone(), actual_to.clone()])
                    .map_err(mutation_scope_error)?;
            }
            let rename_res = if prep.mutation_scope.is_some() {
                FsApi::rename(
                    prep.backend.as_ref(),
                    &prep.context,
                    Path::new(&actual_from),
                    Path::new(&actual_to),
                )
                .await
                .map_err(host_error)
            } else {
                tokio::select! { biased;
                    _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.rename cancelled")),
                    result = FsApi::rename(
                        prep.backend.as_ref(),
                        &prep.context,
                        Path::new(&actual_from),
                        Path::new(&actual_to),
                    ) => result.map_err(host_error),
                }
            };
            match rename_res {
                Ok(()) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "move",
                                vec![actual_from, actual_to],
                                crate::runtime::journal::HostEffectStatus::Committed,
                                None,
                                0,
                                true,
                                true,
                                None,
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Ok(())
                }
                Err(err) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "move",
                                vec![actual_from, actual_to],
                                receipt_status(err.wire.category),
                                None,
                                0,
                                false,
                                false,
                                Some(err.wire.message.chars().take(256).collect()),
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Err(err)
                }
            }
        });
        if res.is_ok() {
            self.known_write_committed = true;
        }
        record_finish(self, prep.started.elapsed(), norm_diag, res)
    }

    fn remove(&mut self, path: String, recursive: bool) -> Result<(), types::HostError> {
        let prep = begin_fs_op(self, path.len().saturating_add(16))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if let Err(err) = validate_path(&path) {
            return record_finish(self, prep.started.elapsed(), None, Err(err));
        }
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let mut norm_diag = None;
        let res = super::block_on_host(&runtime, async {
            let actual = prep.backend.normalize_resource(path.into(), prep.context.cancel.clone())
                .await
                .map_err(|source| normalization_error(source, &mut norm_diag))?;
            if let Some(scope) = &prep.mutation_scope {
                scope
                    .check_write_permitted(std::slice::from_ref(&actual))
                    .map_err(mutation_scope_error)?;
            }
            let remove_res = if prep.mutation_scope.is_some() {
                FsApi::remove(prep.backend.as_ref(), &prep.context, Path::new(&actual), recursive)
                    .await
                    .map_err(host_error)
            } else {
                tokio::select! { biased;
                    _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.remove cancelled")),
                    result = FsApi::remove(prep.backend.as_ref(), &prep.context, Path::new(&actual), recursive) => {
                        result.map_err(host_error)
                    }
                }
            };
            match remove_res {
                Ok(()) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "delete",
                                vec![actual],
                                crate::runtime::journal::HostEffectStatus::Committed,
                                None,
                                0,
                                true,
                                false,
                                None,
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Ok(())
                }
                Err(err) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "delete",
                                vec![actual],
                                receipt_status(err.wire.category),
                                None,
                                0,
                                false,
                                false,
                                Some(err.wire.message.chars().take(256).collect()),
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Err(err)
                }
            }
        });
        if res.is_ok() {
            self.known_write_committed = true;
        }
        record_finish(self, prep.started.elapsed(), norm_diag, res)
    }

    fn atomic_write(&mut self, path: String, data: Vec<u8>) -> Result<(), types::HostError> {
        let prep = begin_fs_op(self, path.len().saturating_add(data.len()).saturating_add(16))
            .map_err(|e| record_failure_immediate::<()>(self, Err(e)).unwrap_err())?;
        if let Err(err) = validate_path(&path) {
            return record_finish(self, prep.started.elapsed(), None, Err(err));
        }
        let runtime = match runtime_handle(self) {
            Ok(rt) => rt,
            Err(err) => return record_finish(self, prep.started.elapsed(), None, Err(err)),
        };
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let bytes = data.len() as u64;
        let version_hex = format!("{:x}", Sha256::digest(&data));
        let mut norm_diag = None;
        let res = super::block_on_host(&runtime, async {
            let actual = prep.backend.normalize_resource(path.into(), prep.context.cancel.clone())
                .await
                .map_err(|source| normalization_error(source, &mut norm_diag))?;
            if let Some(scope) = &prep.mutation_scope {
                scope
                    .check_write_permitted(std::slice::from_ref(&actual))
                    .map_err(mutation_scope_error)?;
            }
            let write_res = if prep.mutation_scope.is_some() {
                FsApi::atomic_write(prep.backend.as_ref(), &prep.context, Path::new(&actual), host::Bytes::from(data))
                    .await
                    .map_err(host_error)
            } else {
                tokio::select! { biased;
                    _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host fs.atomic-write cancelled")),
                    result = FsApi::atomic_write(prep.backend.as_ref(), &prep.context, Path::new(&actual), host::Bytes::from(data)) => {
                        result.map_err(host_error)
                    }
                }
            };
            match write_res {
                Ok(()) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "write",
                                vec![actual],
                                crate::runtime::journal::HostEffectStatus::Committed,
                                Some(version_hex),
                                bytes,
                                false,
                                true,
                                None,
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Ok(())
                }
                Err(err) => {
                    if let Some(scope) = &prep.mutation_scope {
                        scope
                            .record_host_receipt(
                                "write",
                                vec![actual],
                                receipt_status(err.wire.category),
                                None,
                                0,
                                false,
                                false,
                                Some(err.wire.message.chars().take(256).collect()),
                            )
                            .await
                            .map_err(mutation_scope_error)?;
                    }
                    Err(err)
                }
            }
        });
        if res.is_ok() {
            self.known_write_committed = true;
        }
        record_finish(self, prep.started.elapsed(), norm_diag, res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::wasm::microcrab::host::fs::Host as FsWitHost;
    use crate::runtime::wasm::tests::runtime_state;

    #[test]
    fn supported_operation_covers_all_fs02_primitives() {
        for op in [
            "filesystem.stat",
            "filesystem.list",
            "filesystem.open",
            "filesystem.read",
            "filesystem.write",
            "filesystem.fsync",
            "filesystem.close",
            "filesystem.mkdir",
            "filesystem.rename",
            "filesystem.remove",
            "filesystem.atomic-write",
        ] {
            assert!(supported_operation(op), "missing {op}");
        }
    }

    #[test]
    fn host_fs_adapter_executes_writable_lifecycle_over_local_host() {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(
            microcrab_host_local::LocalHost::new_filesystem(
                dir.path(),
                microcrab_host_local::ResourceLimits::default(),
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut state = runtime_state(true);
        state.host = Some(host);
        state.runtime = Some(rt.handle().clone());
        state.operation_calls_remaining = 32;
        state.input_bytes_remaining = 65_536;

        FsWitHost::mkdir(&mut state, "sub/dir".into(), true).unwrap();
        let fh = FsWitHost::open(
            &mut state,
            "sub/dir/note.txt".into(),
            fs::OpenFlags::READ | fs::OpenFlags::WRITE | fs::OpenFlags::CREATE | fs::OpenFlags::TRUNCATE,
        )
        .unwrap();
        assert_eq!(FsWitHost::write(&mut state, fh, 0, b"hello".to_vec()).unwrap(), 5);
        FsWitHost::fsync(&mut state, fh).unwrap();
        assert_eq!(FsWitHost::read(&mut state, fh, 1, 4).unwrap(), b"ello");
        FsWitHost::close(&mut state, fh).unwrap();

        FsWitHost::rename(&mut state, "sub/dir/note.txt".into(), "sub/dir/moved.txt".into()).unwrap();
        let entries = FsWitHost::list(
            &mut state,
            "sub".into(),
            fs::ListOptions {
                recursive: true,
                include_hidden: false,
            },
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].name, "dir/moved.txt");

        FsWitHost::atomic_write(&mut state, "sub/atomic.txt".into(), b"atom".to_vec()).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("sub/atomic.txt")).unwrap(),
            b"atom"
        );
        FsWitHost::remove(&mut state, "sub".into(), true).unwrap();
        assert!(!dir.path().join("sub").exists());
        state
            .fs_handles
            .cleanup(state.runtime.as_ref(), &mut state.deadline)
            .unwrap();
    }

    #[test]
    fn host_fs_fences_mutations_with_intent_and_supports_travel_without_tool_context() {
        use crate::runtime::{
            journal::{MemoryJournal, MutationDirection, MutationInvocation},
            wasm::{MutationOwner, MutationScope},
        };
        use std::collections::{BTreeMap, BTreeSet};

        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(
            microcrab_host_local::LocalHost::new_filesystem(
                dir.path(),
                microcrab_host_local::ResourceLimits::default(),
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let journal = Arc::new(MemoryJournal::default());
        let owner = Arc::new(MutationOwner::new(journal, "sess-fs-scope".into()));
        let inv = MutationInvocation {
            epoch_id: 1,
            turn_id: 1,
            round_id: 1,
            call_id: "call-1".into(),
            tool_name: "write".into(),
        };
        let component = "a".repeat(64);
        let scope = MutationScope::for_invoke(
            owner.clone(),
            host.clone(),
            inv.clone(),
            component.clone(),
            "local".into(),
            BTreeMap::new(),
            None,
            "{}".len(),
        );

        let mut state = runtime_state(true);
        state.host = Some(host.clone());
        state.runtime = Some(rt.handle().clone());
        state.operation_calls_remaining = 32;
        state.input_bytes_remaining = 65_536;
        state.mutation_scope = Some(scope.clone());

        // Write without registered intent must fail with Permission and leave no file.
        let err = FsWitHost::atomic_write(&mut state, "note.txt".into(), b"hi".to_vec()).unwrap_err();
        assert_eq!(err.category, types::ErrorCategory::Permission);
        assert!(!dir.path().join("note.txt").exists());

        // After register_intent, atomic_write commits and records a Committed HostEffectReceipt.
        let empty_sha = format!("{:x}", Sha256::digest(b""));
        let hi_sha = format!("{:x}", Sha256::digest(b"hi"));
        rt.block_on(scope.register_intent(
            vec!["note.txt".into()],
            empty_sha.clone(),
            None,
            Vec::new(),
            &CancellationToken::new(),
        ))
        .unwrap();
        FsWitHost::atomic_write(&mut state, "note.txt".into(), b"hi".to_vec()).unwrap();
        assert_eq!(std::fs::read(dir.path().join("note.txt")).unwrap(), b"hi");
        let mut updates = BTreeMap::new();
        updates.insert("note.txt".into(), Some(hi_sha.clone()));
        rt.block_on(scope.submit_checkpoint(
            empty_sha.clone(),
            hi_sha.clone(),
            None,
            None,
            updates,
            Vec::new(),
        ))
        .unwrap();
        let record = rt
            .block_on(scope.finish_invoke(true, "{}".into(), "{}".into()))
            .unwrap()
            .unwrap();
        assert_eq!(record.receipts.len(), 1);
        assert_eq!(record.receipts[0].kind, "write");
        assert_eq!(record.receipts[0].version.as_deref(), Some(hi_sha.as_str()));

        // Phase::Travel works without tool_context while fencing paths outside allowed_paths.
        let mut allowed = BTreeSet::new();
        allowed.insert("note.txt".into());
        let travel_scope = MutationScope::for_travel(
            owner,
            host.clone(),
            inv,
            component,
            "local".into(),
            MutationDirection::Undo,
            allowed,
            BTreeSet::new(),
            BTreeMap::new(),
            None,
        );
        let mut travel_state = runtime_state(false);
        travel_state.tool_context = None;
        travel_state.operation_scope = None;
        travel_state.host = Some(host);
        travel_state.runtime = Some(rt.handle().clone());
        travel_state.operation_calls_remaining = 32;
        travel_state.input_bytes_remaining = 65_536;
        travel_state.mutation_scope = Some(travel_scope.clone());

        assert_eq!(
            FsWitHost::stat(&mut travel_state, "other.txt".into())
                .unwrap_err()
                .category,
            types::ErrorCategory::Permission
        );
        assert_eq!(
            FsWitHost::stat(&mut travel_state, "note.txt".into())
                .unwrap()
                .size,
            2
        );
        rt.block_on(travel_scope.register_intent(
            vec!["note.txt".into()],
            hi_sha,
            None,
            Vec::new(),
            &CancellationToken::new(),
        ))
        .unwrap();
        FsWitHost::remove(&mut travel_state, "note.txt".into(), false).unwrap();
        assert!(!dir.path().join("note.txt").exists());
        travel_state
            .fs_handles
            .cleanup(travel_state.runtime.as_ref(), &mut travel_state.deadline)
            .unwrap();
    }

    #[test]
    fn host_fs_uses_init_admission_for_reads_writes_and_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".gitignore"), b"target/\n").unwrap();
        let host = Arc::new(
            microcrab_host_local::LocalHost::new_filesystem(
                dir.path(),
                microcrab_host_local::ResourceLimits::default(),
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut init_state = runtime_state(true);
        if let Some(ctx) = init_state.tool_context.as_mut() {
            ctx.tool.clear();
            ctx.execution_progress = None;
            ctx.subject = crate::policy::InvocationSubject::AgentInit {
                component: "a".repeat(64),
                generation: 1,
                attempt: 1,
            };
            crate::runtime::wasm::test_admission::admit_arguments(ctx, None, serde_json::json!({}));
        }
        init_state.operation_scope = Some((String::new(), serde_json::json!({})));
        init_state.host = Some(host);
        init_state.runtime = Some(rt.handle().clone());
        init_state.operation_calls_remaining = 32;
        init_state.input_bytes_remaining = 65_536;

        let fh = FsWitHost::open(&mut init_state, ".gitignore".into(), fs::OpenFlags::READ).unwrap();
        assert_eq!(FsWitHost::read(&mut init_state, fh, 0, 16).unwrap(), b"target/\n");
        FsWitHost::close(&mut init_state, fh).unwrap();

        let write_open = FsWitHost::open(
            &mut init_state,
            "new.txt".into(),
            fs::OpenFlags::WRITE | fs::OpenFlags::CREATE,
        )
        .unwrap();
        assert_eq!(FsWitHost::write(&mut init_state, write_open, 0, b"init".to_vec()).unwrap(), 4);
        FsWitHost::close(&mut init_state, write_open).unwrap();
        assert_eq!(std::fs::read(dir.path().join("new.txt")).unwrap(), b"init");
        FsWitHost::atomic_write(&mut init_state, "new.txt".into(), b"hi".to_vec()).unwrap();
        assert_eq!(std::fs::read(dir.path().join("new.txt")).unwrap(), b"hi");

        init_state
            .fs_handles
            .cleanup(init_state.runtime.as_ref(), &mut init_state.deadline)
            .unwrap();
    }
}
