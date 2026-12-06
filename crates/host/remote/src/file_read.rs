//! Sequential reads are owned by one exact authenticated Control route.
use crate::{OPERATION_TIMEOUT, RemoteHost, calls::wire_error, unavailable};
use microcrab_host_api::{ErrorCategory, HostError, OpContext, ToolError};
use microcrab_host_protocol::{
    FileReadPart, FileReadReply, FileReadRequest, HostFrame, MAX_CHUNK_BYTES,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    runtime::Handle,
    sync::{OwnedSemaphorePermit, mpsc, oneshot},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

/// A negotiated file-read version and the stop token of its authenticated Control carrier.
pub struct NativeFileReadRoute {
    pub version: u32,
    pub carrier_stop: CancellationToken,
}

pub(super) struct ReadRoute {
    options: NativeFileReadRoute,
    generation: u64,
    lease: String,
    outbound: mpsc::Sender<HostFrame>,
    stop: CancellationToken,
    reads: Mutex<HashMap<[u8; 16], ReplySlot>>,
}

#[derive(Clone, Copy)]
enum Expected {
    Opened,
    Pulled(u64),
    Retired,
}

impl Expected {
    fn matches(self, reply: &FileReadReply) -> bool {
        match (self, reply) {
            (Self::Opened, FileReadReply::Opened(_)) | (Self::Retired, FileReadReply::Retired) => {
                true
            }
            (Self::Pulled(expected), FileReadReply::Pulled { offset, .. }) => expected == *offset,
            _ => false,
        }
    }
}

struct PendingReply {
    expected: Expected,
    sender: oneshot::Sender<Result<FileReadReply, HostError>>,
}

#[derive(Default)]
struct ReplySlot {
    pending: Option<PendingReply>,
    late: Option<Expected>,
}

fn stopped() -> HostError {
    HostError::known(ErrorCategory::Io, "native Host file read route stopped")
}

impl ReadRoute {
    pub(super) fn new(
        options: NativeFileReadRoute,
        generation: u64,
        lease: String,
        outbound: mpsc::Sender<HostFrame>,
        stop: CancellationToken,
    ) -> Self {
        Self {
            options,
            generation,
            lease,
            outbound,
            stop,
            reads: Mutex::default(),
        }
    }

    fn is_stopped(&self) -> bool {
        self.stop.is_cancelled() || self.options.carrier_stop.is_cancelled()
    }

    async fn while_connected<T>(
        &self,
        operation: impl Future<Output = Result<T, HostError>>,
    ) -> Result<T, HostError> {
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => Err(stopped()),
            _ = self.options.carrier_stop.cancelled() => Err(stopped()),
            result = operation => result,
        }
    }
}

// This owner lives until the exact Retired acknowledgment or until its carrier
// must be stopped. The fallback also runs if the cleanup task itself is dropped.
struct ReadSession {
    route: Arc<ReadRoute>,
    id: [u8; 16],
    open_sent: bool,
    _slot: OwnedSemaphorePermit,
}

impl ReadSession {
    fn start(route: Arc<ReadRoute>, slot: OwnedSemaphorePermit) -> Self {
        let id = {
            let mut reads = route.reads.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let id = *uuid::Uuid::new_v4().as_bytes();
                if let std::collections::hash_map::Entry::Vacant(entry) = reads.entry(id) {
                    entry.insert(ReplySlot::default());
                    break id;
                }
            }
        };
        Self {
            route,
            id,
            open_sent: false,
            _slot: slot,
        }
    }

    async fn exchange(&mut self, request: FileReadRequest) -> Result<FileReadReply, HostError> {
        let expected = match &request {
            FileReadRequest::Open { .. } => Expected::Opened,
            FileReadRequest::Pull { offset } => Expected::Pulled(*offset),
            FileReadRequest::Retire => Expected::Retired,
        };
        let Self {
            route,
            id,
            open_sent,
            ..
        } = self;
        let id = *id;
        route
            .while_connected(async {
                tokio::time::timeout(OPERATION_TIMEOUT, async {
                    let permit = route.outbound.reserve().await.map_err(|_| stopped())?;
                    let (sender, receiver) = oneshot::channel();
                    {
                        let mut reads = route.reads.lock().unwrap_or_else(|e| e.into_inner());
                        let slot = reads.get_mut(&id).ok_or_else(stopped)?;
                        if matches!(expected, Expected::Retired) {
                            // Open or Pull was enqueued before Retire. Its exact late
                            // reply can arrive while retirement is being acknowledged.
                            slot.late = slot.pending.take().map(|pending| pending.expected);
                        }
                        slot.pending = Some(PendingReply { expected, sender });
                        if matches!(expected, Expected::Opened) {
                            *open_sent = true;
                        }
                        permit.send(HostFrame::FileReadRequest {
                            read_id: id,
                            lease_generation: route.lease.clone(),
                            request,
                        });
                    }
                    receiver.await.map_err(|_| stopped())?
                })
                .await
                .map_err(|_| {
                    HostError::known(
                        ErrorCategory::Timeout,
                        "native Host file read exchange timed out",
                    )
                })?
            })
            .await
    }

    async fn retire(mut self) -> Result<(), HostError> {
        if !matches!(
            self.exchange(FileReadRequest::Retire).await?,
            FileReadReply::Retired
        ) {
            return Err(HostError::known(
                ErrorCategory::Io,
                "native Host file read retirement proof missing",
            ));
        }
        self.open_sent = false;
        Ok(())
    }
}

impl Drop for ReadSession {
    fn drop(&mut self) {
        if self.open_sent {
            self.route.options.carrier_stop.cancel();
        }
        self.route
            .reads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

struct ReadGuard {
    runtime: Handle,
    session: Option<ReadSession>,
}

impl ReadGuard {
    fn start_cleanup(&mut self) -> Option<JoinHandle<Result<(), HostError>>> {
        self.session.take().filter(|session| session.open_sent).map(|session| {
            self.runtime.spawn(async move {
                let result = session.retire().await;
                if let Err(error) = &result {
                    tracing::debug!(reason = ?error.public_reason, "Stopped native Host carrier after file read cleanup could not be confirmed");
                }
                result
            })
        })
    }
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        // Dropping the join handle detaches cleanup. The task keeps the exact
        // carrier owner even when the read future is dropped outside the runtime.
        drop(self.start_cleanup());
    }
}

impl RemoteHost {
    fn native_read_route(&self) -> Option<Arc<ReadRoute>> {
        self.route
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()?
            .file_read
            .clone()
    }

    pub(super) fn supports_native_file_read(&self) -> bool {
        // A negotiated route keeps its capability until attachment changes.
        // Starting a read on a stopping route reports the carrier failure.
        self.native_read_route().is_some()
    }

    pub(super) fn receive_file_read_reply(
        &self,
        generation: u64,
        read_id: [u8; 16],
        lease: &str,
        reply: FileReadReply,
    ) -> Result<(), ToolError> {
        let published = self.route.lock().unwrap_or_else(|e| e.into_inner());
        let route = published
            .as_ref()
            .and_then(|route| route.file_read.as_ref())
            .filter(|route| {
                route.generation == generation && route.lease == lease && !route.is_stopped()
            })
            .ok_or_else(|| unavailable("unexpected native Host file read reply route or lease"))?;
        let mut reads = route.reads.lock().unwrap_or_else(|e| e.into_inner());
        let slot = reads
            .get_mut(&read_id)
            .ok_or_else(|| unavailable("uncorrelated native Host file read reply"))?;
        if slot.late.is_some_and(|expected| expected.matches(&reply)) {
            slot.late = None;
            return Ok(());
        }
        let pending = slot
            .pending
            .take()
            .ok_or_else(|| unavailable("unsolicited native Host file read reply"))?;
        let result = if pending.expected.matches(&reply) {
            Ok(reply)
        } else {
            Err(HostError::known(
                ErrorCategory::Io,
                "native Host file read reply has an unexpected action or offset",
            ))
        };
        let _ = pending.sender.send(result);
        Ok(())
    }

    pub(super) async fn read_native_file(
        &self,
        ctx: &OpContext,
        path: String,
        output: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<(), HostError> {
        let route = self
            .native_read_route()
            .ok_or_else(|| HostError::unsupported_known("filesystem.read-file-into"))?;
        let slot = ctx
            .run(route.while_connected(async {
                self.file_read_slots
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| stopped())
            }))
            .await?;
        let mut guard = ReadGuard {
            runtime: Handle::current(),
            session: Some(ReadSession::start(route, slot)),
        };
        let session = guard.session.as_mut().ok_or_else(stopped)?;
        let result = read_to_output(session, ctx, path, output).await;
        let cleanup = match guard.start_cleanup() {
            Some(task) => task.await.unwrap_or_else(|_| {
                Err(HostError::known(
                    ErrorCategory::Io,
                    "native Host file read cleanup worker stopped",
                ))
            }),
            None => Ok(()),
        };
        result?;
        cleanup?;
        ctx.check()
    }
}

async fn read_to_output(
    session: &mut ReadSession,
    ctx: &OpContext,
    path: String,
    output: &mut (dyn AsyncWrite + Unpin + Send),
) -> Result<(), HostError> {
    let FileReadReply::Opened(opened) = ctx
        .run(session.exchange(FileReadRequest::Open { path }))
        .await?
    else {
        return Err(HostError::known(
            ErrorCategory::Io,
            "native Host file read open proof missing",
        ));
    };
    opened.map_err(|error| wire_error(error).into_host_error())?;
    let mut offset = 0u64;
    loop {
        let FileReadReply::Pulled { result, .. } = ctx
            .run(session.exchange(FileReadRequest::Pull { offset }))
            .await?
        else {
            return Err(HostError::known(
                ErrorCategory::Io,
                "native Host file read pull proof missing",
            ));
        };
        let FileReadPart::Data(data) =
            result.map_err(|error| wire_error(error).into_host_error())?
        else {
            return Ok(());
        };
        if data.is_empty() || data.len() > MAX_CHUNK_BYTES {
            return Err(HostError::known(
                ErrorCategory::Io,
                "native Host file read data is outside the chunk bound",
            ));
        }
        offset = offset.checked_add(data.len() as u64).ok_or_else(|| {
            HostError::known(ErrorCategory::Io, "native Host file read offset overflowed")
        })?;
        ctx.run(
            session
                .route
                .while_connected(async { output.write_all(&data).await.map_err(HostError::from) }),
        )
        .await?;
    }
}
