//! Production `microcrab:session/types@0.6.0#stream-job` adapter and bounded consumer.
//! Bridges guest `stream<output-chunk>` + `future<result<_, tool-failure>>` into a
//! single Runtime-owned `BufferedOutput` (`BuiltinTool::Job`) with backpressure,
//! cooperative cancellation, and bounded socket teardown.

use super::{RuntimeState, microcrab::session::types as abi, output::native_failure};
use crate::{
    Error,
    runtime::{
        execution::{
            ExecutionCapabilities, ExecutionController, OutputOptions, ToolFailureKind,
            ToolOutput as NativeToolOutput,
        },
        tool::ToolContext,
    },
};
use async_trait::async_trait;
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use wasmtime::{
    AsContextMut, StoreContextMut,
    component::{Access, FutureConsumer, Source, StreamConsumer, StreamResult},
};

const STREAM_CHANNEL_CAPACITY: usize = 32;
const CANCEL_SETTLE_TIMEOUT: Duration = Duration::from_secs(2);
const RELEASE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

type ReserveFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<abi::OutputChunk>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

struct BoundedStreamConsumer {
    tx: mpsc::Sender<abi::OutputChunk>,
    reserve: Option<ReserveFuture>,
    cancel: CancellationToken,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl BoundedStreamConsumer {
    fn new(tx: mpsc::Sender<abi::OutputChunk>, cancel: CancellationToken) -> Self {
        let cancel_fut = Box::pin(cancel.clone().cancelled_owned());
        Self {
            tx,
            reserve: None,
            cancel,
            cancel_fut,
        }
    }
}

impl<D: 'static> StreamConsumer<D> for BoundedStreamConsumer {
    type Item = abi::OutputChunk;

    fn poll_consume(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let me = self.get_mut();
        if me.cancel.is_cancelled() || me.cancel_fut.as_mut().poll(cx).is_ready() {
            me.reserve = None;
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        if me.reserve.is_none() {
            let sender = me.tx.clone();
            me.reserve = Some(Box::pin(async move {
                sender
                    .reserve_owned()
                    .await
                    .map_err(|_| mpsc::error::SendError(()))
            }));
        }
        let permit = match me.reserve.as_mut().expect("reserve set").as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                me.reserve = None;
                permit
            }
            Poll::Ready(Err(_)) => {
                me.reserve = None;
                return Poll::Ready(Ok(StreamResult::Dropped));
            }
            Poll::Pending => {
                return if finish {
                    me.reserve = None;
                    Poll::Ready(Ok(StreamResult::Cancelled))
                } else {
                    Poll::Pending
                };
            }
        };
        if source.remaining(&mut store) == 0 {
            drop(permit);
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut item: Option<abi::OutputChunk> = None;
        source.read(store, &mut item)?;
        if let Some(chunk) = item {
            permit.send(chunk);
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

struct OneshotFutureConsumer {
    tx: Option<oneshot::Sender<Result<(), abi::ToolFailure>>>,
}

impl OneshotFutureConsumer {
    fn new(tx: oneshot::Sender<Result<(), abi::ToolFailure>>) -> Self {
        Self { tx: Some(tx) }
    }
}

impl<D: 'static> FutureConsumer<D> for OneshotFutureConsumer {
    type Item = Result<(), abi::ToolFailure>;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<()>> {
        let me = self.get_mut();
        if source.remaining(&mut store) > 0 {
            let mut item: Option<Result<(), abi::ToolFailure>> = None;
            source.read(store, &mut item)?;
            if let (Some(tx), Some(val)) = (me.tx.take(), item) {
                let _ = tx.send(val);
            }
            return Poll::Ready(Ok(()));
        }
        if finish {
            me.tx.take();
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

struct StreamJobController {
    job_cancel: CancellationToken,
    socket_cancels: Vec<CancellationToken>,
    done_rx: Mutex<watch::Receiver<bool>>,
}

impl StreamJobController {
    fn trigger_cancel(&self) {
        self.job_cancel.cancel();
        for cancel in &self.socket_cancels {
            cancel.cancel();
        }
    }
}

#[async_trait]
impl ExecutionController for StreamJobController {
    fn capabilities(&self) -> ExecutionCapabilities {
        ExecutionCapabilities { input: false }
    }

    async fn write(
        &self,
        _data: String,
        _eof: bool,
        _cancel: CancellationToken,
    ) -> Result<(), Error> {
        Err(Error::tool("stream execution does not support input"))
    }

    async fn cancel(&self, _cancel: CancellationToken) -> Result<(), Error> {
        self.trigger_cancel();
        Ok(())
    }

    async fn release(&self, cancel: CancellationToken) -> Result<(), Error> {
        self.trigger_cancel();
        let mut rx = self
            .done_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if *rx.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::timeout(RELEASE_WAIT_TIMEOUT, rx.wait_for(|done| *done)) => Ok(()),
        }
    }
}

pub(super) fn attach_stream_job(
    access: &mut Access<'_, RuntimeState>,
    mut job: abi::StreamJob,
    context: &ToolContext,
    epoch_cancellation: CancellationToken,
) -> Result<NativeToolOutput, Error> {
    if !context.subject.is_tool() {
        let _ = job.events.close(access.as_context_mut());
        let _ = job.terminal.close(access.as_context_mut());
        return Err(Error::denied(
            "StreamJob requires an authorized tool invocation",
        ));
    }
    if let Err(err) = context.ensure_admitted(None) {
        let _ = job.events.close(access.as_context_mut());
        let _ = job.terminal.close(access.as_context_mut());
        return Err(Error::denied(err.public_reason()));
    }

    let state = access.data_mut();
    if state.cancellation.is_cancelled() || epoch_cancellation.is_cancelled() {
        let _ = job.events.close(access.as_context_mut());
        let _ = job.terminal.close(access.as_context_mut());
        return Err(Error::Cancelled);
    }

    if let Err(err) = crate::budget::check(
        crate::LimitKind::ToolOutput,
        job.initial.len(),
        state.max_output_bytes,
    ) {
        let _ = job.events.close(access.as_context_mut());
        let _ = job.terminal.close(access.as_context_mut());
        return Err(match err {
            Error::Limit(limit) => Error::Limit(limit.with_label("WASM initial result bytes")),
            other => other,
        });
    }

    let Some(runtime) = state.runtime.clone() else {
        let _ = job.events.close(access.as_context_mut());
        let _ = job.terminal.close(access.as_context_mut());
        return Err(Error::tool("Runtime executor absent"));
    };

    let job_cancel = epoch_cancellation.child_token();
    let mut socket_cancels = Vec::new();
    let owned_ids = std::mem::take(&mut state.invocation_net_sockets);
    for id in owned_ids {
        if let Some(scope) = state.net_sockets.get(&id) {
            scope.stream_owned.store(true, Ordering::Release);
            socket_cancels.push(scope.cancel.clone());
        }
    }
    state
        .active_stream_cancels
        .retain(|token| !token.is_cancelled());
    state.active_stream_cancels.push(job_cancel.clone());

    let (done_tx, done_rx) = watch::channel(false);
    let controller = Arc::new(StreamJobController {
        job_cancel: job_cancel.clone(),
        socket_cancels: socket_cancels.clone(),
        done_rx: Mutex::new(done_rx),
    });

    let (writer, output) = context.open_output(
        OutputOptions {
            channels: Vec::new(),
        },
        controller.clone(),
    )?;
    let include_initial = !job.initial.is_empty();
    if include_initial {
        writer.append(None, &job.initial)?;
    }

    let (events_tx, mut events_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let (terminal_tx, mut terminal_rx) = oneshot::channel();

    job.events
        .pipe(
            access.as_context_mut(),
            BoundedStreamConsumer::new(events_tx, job_cancel.clone()),
        )
        .map_err(|e| {
            Error::Wasm(format!("failed to attach StreamJob events consumer: {e}").into())
        })?;
    job.terminal
        .pipe(
            access.as_context_mut(),
            OneshotFutureConsumer::new(terminal_tx),
        )
        .map_err(|e| {
            Error::Wasm(format!("failed to attach StreamJob terminal consumer: {e}").into())
        })?;

    let pump_cancel = job_cancel.clone();
    let pump_sockets = socket_cancels;
    let pump_epoch = epoch_cancellation;
    runtime.spawn(async move {
        let cancel_sockets = || {
            pump_cancel.cancel();
            for s in &pump_sockets {
                s.cancel();
            }
        };

        loop {
            tokio::select! {
                biased;
                _ = pump_epoch.cancelled() => {
                    cancel_sockets();
                    break;
                }
                _ = pump_cancel.cancelled() => {
                    cancel_sockets();
                    break;
                }
                chunk = events_rx.recv() => {
                    let Some(chunk) = chunk else {
                        break;
                    };
                    let channel = (!chunk.channel.is_empty()).then_some(chunk.channel.as_str());
                    if writer.append(channel, &chunk.content).is_err() {
                        cancel_sockets();
                        break;
                    }
                }
            }
        }
        drop(events_rx);

        let terminal_outcome = tokio::select! {
            biased;
            _ = pump_epoch.cancelled() => {
                cancel_sockets();
                None
            }
            res = &mut terminal_rx => Some(res),
            _ = async {
                pump_cancel.cancelled().await;
                tokio::time::sleep(CANCEL_SETTLE_TIMEOUT).await;
            } => {
                cancel_sockets();
                None
            }
        };

        match terminal_outcome {
            Some(Ok(Ok(()))) => {
                let _ = writer.finish(Ok(()));
            }
            Some(Ok(Err(failure))) => match native_failure(failure) {
                Ok(native) => {
                    if pump_cancel.is_cancelled() && native.kind == ToolFailureKind::Cancelled {
                        let _ = writer.confirm_cancelled();
                    } else {
                        let _ = writer.finish(Err(native));
                    }
                }
                Err(_) => {
                    let _ = writer.interrupt("Invalid guest StreamJob failure payload");
                }
            },
            Some(Err(_)) | None => {
                if pump_cancel.is_cancelled() || pump_epoch.is_cancelled() {
                    let _ = writer.confirm_cancelled();
                } else {
                    let _ = writer.interrupt("Stream producer exited without terminal status");
                }
            }
        }

        let _ = done_tx.send(true);
    });

    Ok(NativeToolOutput::Buffered(
        output.with_initial_output(include_initial),
    ))
}
