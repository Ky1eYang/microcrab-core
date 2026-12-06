//! Correlation and cancellation retain an effect's unknown status across route loss.
use super::*;
use microcrab_host_api::Bytes;
use microcrab_host_api::{
    ErrorCategory, GlobIgnoreRuleFile, GlobIgnoreSnapshot, GlobOutput, GlobRequest, GrepOutput,
    GrepRequest, HostError, OpContext, ReadOutput, ReadRequest, ResolvedGlobOutput, WriteOutput,
    WriteRequest,
    filesystem::{
        DirEntry, FileHandle, FileKind, FileMeta, FsApi, ListBatchEntry, ListOptions,
        ListStreamBatch, OpenOptions,
    },
    validate_glob_ignore_rules, validate_glob_ignored_paths,
};
use microcrab_host_protocol::{
    ErrorCode, FsBytesReply, FsTempReply, HostRequest, MAX_CHUNK_BYTES, WireError,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

struct CallGuard<'a> {
    host: &'a RemoteHost,
    request_id: String,
    operation_id: String,
    generation: u64,
    mutation: bool,
    admitted: bool,
    start: bool,
    delivered: bool,
    started: Instant,
    trace_span: tracing::Span,
    failure: Option<readiness::Cause>,
}
impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        tracing::info!(parent: &self.trace_span,
            bridge_request_id=%self.request_id,
            bridge_operation_id=%uuid::Uuid::parse_str(&self.operation_id).unwrap_or(uuid::Uuid::nil()),
            generation=self.generation, admitted=self.admitted, delivered=self.delivered,
            elapsed_ms=self.started.elapsed().as_millis() as u64,
            "Remote Host call completed");
        // Publish retirement before releasing pending: replies must see one or the other.
        let mut pending = self.host.pending.lock().unwrap_or_else(|e| e.into_inner());
        let removed = pending.remove(&self.request_id);
        let abandoned = removed.is_some() || self.failure.is_some();
        if removed.is_some() && self.admitted {
            let mut retired = self.host.retired.lock().unwrap_or_else(|e| e.into_inner());
            retired.push_back((
                self.request_id.clone(),
                self.operation_id.clone(),
                self.generation,
            ));
            while retired.len() > 256 {
                retired.pop_front();
            }
        }
        drop(pending);
        {
            let mut transfers = self
                .host
                .transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Match accept_chunk's transfers -> retired_transfers lock order.
            transfers.retain(|id, transfer| {
                if transfer.request_id == self.request_id {
                    self.host.retire_transfer(id.clone(), self.generation);
                    false
                } else {
                    true
                }
            });
        }
        if self.start && !self.delivered {
            if self.admitted {
                self.host.cancel_start(&self.operation_id);
            } else {
                self.host
                    .processes
                    .starts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.operation_id);
            }
        }
        if self.mutation
            && self.admitted
            && self
                .host
                .unresolved
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&self.operation_id)
        {
            if self.host.is_consumption(&self.operation_id) {
                // A cancelled cursor owns its exact receipt, never Host readiness.
                self.host
                    .recover_consumption(self.operation_id.clone(), self.generation);
            } else {
                self.host.mark_unresolved_call(
                    self.generation,
                    self.failure.clone().unwrap_or_else(|| {
                        readiness::Cause::new(
                            WireError::new(
                                ErrorCode::OutcomeUnknown,
                                "Host mutation call abandoned locally; outcome is unknown",
                            ),
                            Some(&self.operation_id),
                            Some(&self.request_id),
                        )
                    }),
                );
                self.host.readiness_diagnostic(
                    self.generation,
                    Some(&self.request_id),
                    Some(&self.operation_id),
                    diagnostics::Reason::UnresolvedCall,
                );
                if abandoned {
                    self.host.recover_abandoned_call(self.generation);
                }
            }
        }
        if self.mutation && !self.admitted {
            self.host
                .unresolved
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.operation_id);
            self.host.forget_consumption(&self.operation_id);
        }
        if removed.is_some() && self.admitted {
            let route = self.host.route.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(route) = route
                .as_ref()
                .filter(|route| route.generation == self.generation)
            {
                let _ = route.sender.try_send(HostFrame::Cancel {
                    request_id: self.request_id.clone(),
                    lease_generation: route.lease.clone(),
                });
            }
        }
    }
}
impl RemoteHost {
    pub(crate) fn route_parts(&self) -> Result<(mpsc::Sender<HostFrame>, u64, String), ToolError> {
        self.route
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|route| (route.sender.clone(), route.generation, route.lease.clone()))
            .ok_or_else(|| unavailable("Host is disconnected"))
    }
    pub(super) fn register_pending(
        &self,
        request_id: String,
        pending: Pending,
    ) -> Result<(), ToolError> {
        // Route replacement/detach takes these locks in this order. Admission
        // must be atomic with its drain, otherwise a caller can register after
        // fail_pending and wait an entire response timeout on an abandoned route.
        let route = self.route.lock().unwrap_or_else(|e| e.into_inner());
        if !route
            .as_ref()
            .is_some_and(|route| route.generation == pending.generation)
        {
            return Err(unavailable("Host route changed before request admission"));
        }
        let mut requests = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        requests.insert(request_id, pending);
        Ok(())
    }
    fn admit_request(
        &self,
        permit: mpsc::Permit<'_, HostFrame>,
        request_id: String,
        pending: Pending,
        frame: HostFrame,
        _control: bool,
    ) -> Result<(), ToolError> {
        let route = self.route.lock().unwrap_or_else(|e| e.into_inner());
        if !route
            .as_ref()
            .is_some_and(|route| route.generation == pending.generation)
        {
            return Err(unavailable("Host route changed before request admission"));
        }
        if !pending.readiness_operation {
            self.check_ready_admission(pending.generation)?;
        }
        let mut requests = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        requests.insert(request_id, pending);
        // Capacity was reserved without locks. Replacement/reconciliation takes
        // route first, so it cannot interleave this final gate and the send.
        permit.send(frame);
        Ok(())
    }
    pub(crate) async fn call(
        &self,
        method: HostRequest,
        cancel: CancellationToken,
    ) -> Result<Value, ToolError> {
        self.call_for_generation(method, cancel, None).await
    }
    /// A pinned ordinary call never waits for reconciliation: its caller has
    /// already waited before taking any process-admission lock. The atomic send
    /// gate still requires this exact generation to remain ready.
    pub(crate) async fn call_for_generation(
        &self,
        method: HostRequest,
        cancel: CancellationToken,
        expected_generation: Option<u64>,
    ) -> Result<Value, ToolError> {
        self.call_until(method, cancel, expected_generation, None)
            .await
    }

    async fn call_until(
        &self,
        method: HostRequest,
        cancel: CancellationToken,
        expected_generation: Option<u64>,
        deadline: Option<Instant>,
    ) -> Result<Value, ToolError> {
        // Ephemeral transport has separate admission, scope and reply handling.
        if method.is_ephemeral() {
            return Err(unavailable("web transport requires scoped dispatch"));
        }
        if cancel.is_cancelled() {
            return Err(ToolError::Cancelled);
        }
        let owned_cleanup = match &method {
            HostRequest::ProcessRelease { handle } => self
                .processes
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(handle)
                .is_some_and(|entry| entry.release_pending),
            _ => false,
        };
        let readiness_operation = owned_cleanup
            || matches!(
                &method,
                HostRequest::Recovery
                    | HostRequest::SettleUnknown { .. }
                    | HostRequest::ProcessInventory
            );
        let admission_generation = if readiness_operation {
            None
        } else if let Some(generation) = expected_generation {
            Some(generation)
        } else {
            match self.await_ready(&cancel).await {
                Ok(generation) => Some(generation),
                Err(error) => {
                    self.readiness_diagnostic(
                        self.generation.load(Ordering::SeqCst),
                        None,
                        None,
                        diagnostics::Reason::RejectedNotReady,
                    );
                    return Err(error);
                }
            }
        };
        if cancel.is_cancelled() {
            return Err(ToolError::Cancelled);
        }
        let (outbound, generation, lease) = self.route_parts()?;
        if admission_generation.is_some_and(|expected| expected != generation)
            || expected_generation.is_some_and(|expected| expected != generation)
        {
            return Err(unavailable("Host route changed before request admission"));
        }
        let permit = tokio::select! { biased;
            _ = cancel.cancelled() => return Err(ToolError::Cancelled),
            reserved = tokio::time::timeout(Duration::from_secs(2), outbound.reserve()) => {
                match reserved {
                    Ok(Ok(permit)) => permit,
                    _ => return Err(unavailable("Host route could not admit request")),
                }
            }
        };
        if cancel.is_cancelled() {
            return Err(ToolError::Cancelled);
        }
        let operation_id = uuid::Uuid::new_v4().to_string();
        let request_id = uuid::Uuid::new_v4().to_string();
        let control = method.is_control();
        let mutation = method.is_mutation();
        let consumption_key = method.consumption_key();
        let budget = match deadline {
            Some(at) => OPERATION_TIMEOUT.min(at.saturating_duration_since(Instant::now())),
            None => OPERATION_TIMEOUT,
        };
        if budget.is_zero() {
            return Err(ToolError::OperationDeadline);
        }
        let remaining_budget_ms = budget.as_millis().max(1) as u32;
        if matches!(
            &method,
            HostRequest::GlobWithIgnoreRules { .. } | HostRequest::GlobWithIgnoredPaths { .. }
        ) {
            let frame = HostFrame::Request {
                request_id: request_id.clone(),
                operation_id: operation_id.clone(),
                lease_generation: lease.clone(),
                remaining_budget_ms,
                method: method.clone(),
            };
            microcrab_host_protocol::encode_frame(&frame).map_err(wire_error)?;
        }
        if matches!(
            &method,
            HostRequest::PreflightMutations { .. } | HostRequest::Mutate(_)
        ) {
            // Native requests are inline protobuf frames. Check the exact frame
            // before immutable mutation intent or send admission: size rejection
            // must not create false uncertainty about filesystem effects.
            let frame = HostFrame::Request {
                request_id: request_id.clone(),
                operation_id: operation_id.clone(),
                lease_generation: lease.clone(),
                remaining_budget_ms,
                method: method.clone(),
            };
            microcrab_host_protocol::encode_frame(&frame).map_err(|error| {
                ToolError::OperationLimit(microcrab_host_api::ErrorReason::from(error.message)
                    .with_public_reason("native mutation request exceeds the 128 KiB protobuf frame budget; reduce the whole patch before retrying"))
            })?;
        }
        if mutation {
            let digest = microcrab_host_protocol::payload_digest(&method).map_err(wire_error)?;
            let mut unresolved = self.unresolved.lock().unwrap_or_else(|e| e.into_inner());
            let independent = method.is_process_operation() || method.is_start();
            let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if unresolved.keys().any(|id| {
                if let Some(key) = self
                    .consumption
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(id)
                {
                    return consumption_key.as_ref() == Some(key);
                }
                !pending
                    .values()
                    .any(|request| &request.operation_id == id && (independent || request.raw_read))
            }) {
                return Err(unavailable(
                    "an earlier Host mutation is pending or unknown",
                ));
            }
            drop(pending);
            unresolved.insert(operation_id.clone(), digest);
            let mut consumption = self.consumption.lock().unwrap_or_else(|e| e.into_inner());
            consumption.retain(|id, _| unresolved.contains_key(id));
            if let Some(key) = consumption_key.clone() {
                consumption.insert(operation_id.clone(), key);
            }
        }
        let stream_read = method.is_blocking_read();
        let start = method.is_start();
        if start {
            self.processes
                .starts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    operation_id.clone(),
                    processes::StartOwnership {
                        cancelled: false,
                        receipt: None,
                    },
                );
        }
        let (sender, receiver) = oneshot::channel();
        let mut guard = CallGuard {
            host: self,
            request_id: request_id.clone(),
            operation_id: operation_id.clone(),
            generation,
            mutation,
            admitted: false,
            start,
            delivered: false,
            started: Instant::now(),
            trace_span: tracing::Span::current(),
            failure: None,
        };
        tracing::info!(bridge_request_id=%guard.request_id, bridge_operation_id=%guard.operation_id, generation, "Remote Host call started");
        self.admit_request(
            permit,
            request_id.clone(),
            Pending {
                raw_read: stream_read,
                readiness_operation,
                operation_id: operation_id.clone(),
                generation,
                sender,
            },
            HostFrame::Request {
                request_id,
                operation_id: operation_id.clone(),
                lease_generation: lease,
                remaining_budget_ms,
                method,
            },
            control,
        )?;
        guard.admitted = true;
        tracing::info!(bridge_request_id=%guard.request_id, bridge_operation_id=%guard.operation_id, generation, "Remote Host request admitted");
        let response_deadline = async {
            if stream_read {
                std::future::pending::<()>().await;
            } else {
                tokio::time::sleep(budget).await;
            }
        };
        let reply = tokio::select! {biased;
            _=cancel.cancelled()=> {
                guard.failure = Some(readiness::Cause::new(WireError::new(ErrorCode::Cancelled,
                    "Host mutation cancelled with unknown outcome"), Some(&guard.operation_id), Some(&guard.request_id)));
                return Err(if mutation && consumption_key.is_none() {unavailable("Host mutation cancelled with unknown outcome")}else{ToolError::Cancelled});
            },
            _=response_deadline=> {
                let message = if mutation {"Host mutation outcome unknown after deadline"}else{"Host response deadline exceeded"};
                guard.failure = Some(readiness::Cause::new(WireError::new(ErrorCode::Timeout, message),
                    Some(&guard.operation_id), Some(&guard.request_id)));
                return Err(unavailable(message));
            },
            reply=receiver=>match reply {
                Ok(result)=>result?,
                Err(_)=>return Err(unavailable("Host response owner stopped")),
            }
        };
        match reply {
            Reply::Value(value) => {
                guard.delivered = true;
                Ok(value)
            }
            Reply::TransportFailure(message) => {
                guard.failure = Some(readiness::Cause::new(
                    WireError::new(ErrorCode::Disconnected, message.clone()),
                    Some(&guard.operation_id),
                    Some(&guard.request_id),
                ));
                Err(ToolError::Worker(message.into()))
            }
            _ => Err(unavailable("unexpected Host reply kind")),
        }
    }
    pub(crate) async fn status_for_generation(
        &self,
        operation_id: &str,
        expected_generation: Option<u64>,
    ) -> Result<Option<OperationReceipt>, ToolError> {
        let (outbound, generation, lease) = self.route_parts()?;
        if expected_generation.is_some_and(|expected| expected != generation) {
            return Err(unavailable("Host route changed during reconciliation"));
        }
        let request_id = uuid::Uuid::new_v4().to_string();
        let (sender, receiver) = oneshot::channel();
        let mut status_guard = CallGuard {
            host: self,
            request_id: request_id.clone(),
            operation_id: operation_id.to_owned(),
            generation,
            mutation: false,
            admitted: false,
            start: false,
            delivered: false,
            started: Instant::now(),
            trace_span: tracing::Span::current(),
            failure: None,
        };
        tracing::info!(bridge_request_id=%status_guard.request_id,
            bridge_operation_id=%uuid::Uuid::parse_str(operation_id).unwrap_or(uuid::Uuid::nil()), generation,
            "Remote Host status query started");
        self.register_pending(
            request_id.clone(),
            Pending {
                raw_read: false,
                readiness_operation: true,
                operation_id: operation_id.to_owned(),
                generation,
                sender,
            },
        )?;
        if !matches!(
            tokio::time::timeout(
                Duration::from_secs(2),
                outbound.send(HostFrame::Status {
                    request_id,
                    operation_id: operation_id.to_owned(),
                    lease_generation: lease
                })
            )
            .await,
            Ok(Ok(()))
        ) {
            return Err(unavailable("Host status route unavailable"));
        }
        status_guard.admitted = true;
        match tokio::time::timeout(OPERATION_TIMEOUT, receiver).await {
            Ok(Ok(Ok(Reply::Receipt(receipt)))) => {
                status_guard.delivered = true;
                Ok(receipt)
            }
            Ok(Ok(Err(error))) => Err(error),
            _ => Err(unavailable("Host status query unavailable")),
        }
    }
    pub fn receive(&self, generation: u64, frame: HostFrame) -> Result<(), ToolError> {
        if let HostFrame::Diagnostic { event } = frame {
            return self.receive_diagnostic(generation, event);
        }
        {
            let mut route = self.route.lock().unwrap_or_else(|e| e.into_inner());
            let route = route
                .as_mut()
                .filter(|route| route.generation == generation)
                .ok_or_else(|| unavailable("stale Host response route"))?;
            route.last_received = Instant::now();
        }
        match frame {
            HostFrame::FileReadReply {
                read_id,
                lease_generation,
                reply,
            } => {
                return self.receive_file_read_reply(generation, read_id, &lease_generation, reply);
            }
            HostFrame::Response {
                request_id,
                operation_id,
                result,
            } if web_transport::is_web_request(&request_id) => {
                return self.receive_web_response(generation, &request_id, &operation_id, result);
            }
            HostFrame::Response {
                request_id,
                operation_id,
                result,
            } => {
                let valid = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&request_id)
                    .is_some_and(|pending| {
                        pending.generation == generation && pending.operation_id == operation_id
                    });
                if !valid {
                    let retired = self
                        .retired
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .any(|(request, operation, old_generation)| {
                            request == &request_id
                                && operation == &operation_id
                                && *old_generation == generation
                        });
                    if retired {
                        self.readiness_diagnostic(
                            generation,
                            Some(&request_id),
                            Some(&operation_id),
                            diagnostics::Reason::LateResponse,
                        );
                        let unresolved = self
                            .unresolved
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .contains_key(&operation_id);
                        if unresolved {
                            // A late start reply must not remove its uncertainty
                            // before exact scope/digest receipt validation. The
                            // recovery owner installs cancelled-start cleanup.
                            if self.is_consumption(&operation_id) {
                                self.recover_consumption(operation_id.clone(), generation);
                            } else {
                                self.recover_abandoned_call(generation);
                            }
                        } else {
                            self.observe_start_reply(&operation_id, &result);
                        }
                        if let Ok(value) = result
                            && let Ok(reference) = serde_json::from_value::<
                                microcrab_host_protocol::TransferRef,
                            >(value)
                        {
                            self.retire_transfer(reference.transfer_id, generation);
                        }
                        return Ok(());
                    }
                    return Err(unavailable("uncorrelated Host response"));
                }
                let readiness_operation = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&request_id)
                    .is_some_and(|pending| pending.readiness_operation);
                if let Err(error) = &result
                    && !self.is_consumption(&operation_id)
                    && (readiness_operation
                        || matches!(
                            error.code,
                            ErrorCode::OutcomeUnknown
                                | ErrorCode::Disconnected
                                | ErrorCode::LeaseExpired
                        ))
                {
                    self.mark_unready(
                        generation,
                        readiness::Cause::new(
                            error.clone(),
                            Some(&operation_id),
                            Some(&request_id),
                        ),
                    );
                }
                self.observe_start_reply(&operation_id, &result);
                if let Ok(value) = &result
                    && let Ok(reference) = serde_json::from_value::<
                        microcrab_host_protocol::TransferRef,
                    >(value.clone())
                {
                    return self.begin_transfer(request_id, operation_id, generation, reference);
                }
                let known = !matches!(&result,Err(error) if matches!(error.code,ErrorCode::OutcomeUnknown|ErrorCode::Disconnected|ErrorCode::LeaseExpired));
                if known {
                    self.forget_consumption(&operation_id);
                    let digest = self
                        .unresolved
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&operation_id);
                    let scope = digest
                        .as_ref()
                        .and_then(|_| self.scope.lock().unwrap_or_else(|e| e.into_inner()).clone());
                    if let (Some(payload_digest), Some(scope)) = (digest, scope) {
                        self.remember_receipt(&OperationReceipt {
                            operation_id: operation_id.clone(),
                            payload_digest,
                            scope,
                            state: microcrab_host_protocol::ReceiptState::Completed(result.clone()),
                        });
                    }
                } else {
                    self.readiness_diagnostic(
                        generation,
                        Some(&request_id),
                        Some(&operation_id),
                        diagnostics::Reason::UnknownResponse,
                    );
                }
                self.complete(
                    &request_id,
                    generation,
                    result.map(Reply::Value).map_err(wire_error),
                );
            }
            HostFrame::Receipt {
                request_id,
                receipt,
            } => {
                let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                let valid = pending.get(&request_id).is_some_and(|pending| {
                    pending.generation == generation
                        && receipt
                            .as_ref()
                            .is_none_or(|receipt| receipt.operation_id == pending.operation_id)
                });
                drop(pending);
                if !valid {
                    if self
                        .retired
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .any(|(request, _, old_generation)| {
                            request == &request_id && *old_generation == generation
                        })
                    {
                        return Ok(());
                    }
                    return Err(unavailable("uncorrelated Host receipt"));
                }
                self.complete(&request_id, generation, Ok(Reply::Receipt(receipt)));
            }
            HostFrame::TransferChunk {
                transfer_id,
                sequence,
                data,
                eof,
            } => {
                if let Some(data) =
                    self.receive_web_chunk(generation, &transfer_id, sequence, data, eof)?
                {
                    self.accept_chunk(generation, transfer_id, sequence, data, eof)?;
                }
            }
            HostFrame::ProcessChanged {
                lease_generation,
                handle,
                revision,
            } => {
                let valid = self
                    .route
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(|route| {
                        route.generation == generation && route.lease == lease_generation
                    });
                if !valid {
                    return Err(unavailable("invalid Host process notification lease"));
                }
                self.processes.notify(handle, revision);
            }
            HostFrame::Pong { lease_generation } => {
                let valid = self
                    .route
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(|route| {
                        route.generation == generation && route.lease == lease_generation
                    });
                if !valid {
                    return Err(unavailable("invalid Host heartbeat lease"));
                }
            }
            _ => return Err(unavailable("unexpected backend Host frame")),
        }
        Ok(())
    }
    /// A carrier stream failed before delivering its exact invocation. This is
    /// transport evidence, never a terminal effect receipt: retain uncertainty and
    /// let the call guard query the original operation without replaying it.
    pub fn fail_request(
        &self,
        generation: u64,
        request_id: &str,
        operation_id: &str,
        message: String,
    ) {
        let route = self.route.lock().unwrap_or_else(|e| e.into_inner());
        let Some(route) = route
            .as_ref()
            .filter(|route| route.generation == generation)
        else {
            return;
        };
        if web_transport::is_web_request(request_id) {
            self.fail_web_request(route, request_id, operation_id);
            return;
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if !pending.get(request_id).is_some_and(|pending| {
            pending.generation == generation && pending.operation_id == operation_id
        }) {
            return;
        }
        let Some(failed) = pending.remove(request_id) else {
            return;
        };
        let mut retired = self.retired.lock().unwrap_or_else(|e| e.into_inner());
        retired.push_back((request_id.to_owned(), operation_id.to_owned(), generation));
        while retired.len() > 256 {
            retired.pop_front();
        }
        drop(retired);
        drop(pending);
        let _ = route.sender.try_send(HostFrame::Cancel {
            request_id: request_id.to_owned(),
            lease_generation: route.lease.clone(),
        });
        let _ = failed.sender.send(Ok(Reply::TransportFailure(message)));
    }

    pub(crate) fn complete(
        &self,
        request_id: &str,
        generation: u64,
        result: Result<Reply, ToolError>,
    ) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending
            .get(request_id)
            .is_some_and(|pending| pending.generation == generation)
            && let Some(pending) = pending.remove(request_id)
        {
            let _ = pending.sender.send(result);
        }
    }
    async fn typed_glob_ignore<T: DeserializeOwned>(
        &self,
        ctx: &OpContext,
        method: HostRequest,
    ) -> Result<T, ToolError> {
        ctx.check()?;
        let generation = {
            let route = self.route.lock().unwrap_or_else(|e| e.into_inner());
            let route = route
                .as_ref()
                .ok_or_else(|| unavailable("Host route is disconnected"))?;
            let supported = match method {
                HostRequest::GlobIgnoredPaths | HostRequest::GlobWithIgnoredPaths { .. } => {
                    route.glob_paths
                }
                _ => route.glob_ignore,
            };
            if !supported {
                return Err(ToolError::unsupported(method.method_name()));
            }
            route.generation
        };
        // A replacement route must independently negotiate the capability.
        // Wait for readiness normally, then pin the actual request to this route.
        let value = ctx
            .run(async {
                let ready = self.await_ready(&ctx.cancel).await;
                let result = match ready {
                    Ok(ready) if ready == generation => {
                        self.call_until(method, ctx.cancel.clone(), Some(generation), ctx.deadline)
                            .await
                    }
                    Ok(_) => Err(unavailable("Host route changed before request admission")),
                    Err(error) => Err(error),
                };
                Ok(result)
            })
            .await??;
        payload::decode(value)
    }

    pub(crate) async fn typed<T: DeserializeOwned>(
        &self,
        method: HostRequest,
        cancel: CancellationToken,
    ) -> Result<T, ToolError> {
        payload::decode(self.call(method, cancel).await?)
    }
}
fn path_string(path: &Path) -> Result<String, ToolError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| ToolError::invalid_request("Host path is not UTF-8"))
}
pub(crate) fn wire_error(error: WireError) -> ToolError {
    match error.cause {
        Some(microcrab_host_protocol::HostCause::FilePathIsOutsideTheConfiguredRoot) => {
            return ToolError::PathOutsideRoot;
        }
        Some(
            microcrab_host_protocol::HostCause::ShellWorkingDirectoryIsOutsideTheConfiguredRoot,
        ) => return ToolError::CwdOutsideRoot,
        _ => {}
    }
    let reason = error.cause.map(|cause| cause.public_reason()).unwrap_or(match error.code {
        ErrorCode::Unsupported => "Host operation is unsupported",
        ErrorCode::Denied => "Host operation denied",
        ErrorCode::WorkspaceDenied => "Host workspace access denied",
        ErrorCode::PairingDenied => "Host pairing authorization denied",
        ErrorCode::Timeout => "Host RPC deadline exceeded",
        ErrorCode::Cancelled => "Host RPC cancelled",
        ErrorCode::Conflict => "Host operation conflicts with current state",
        ErrorCode::OperationConflict => "Host operation identity conflicts with its original payload or scope",
        ErrorCode::InvalidRequest => "Host RPC request does not match its operation contract",
        ErrorCode::NotFound => "Host resource not found",
        ErrorCode::Limit => "Host RPC resource limit exceeded",
        ErrorCode::Io => "Host RPC I/O failed",
        ErrorCode::Disconnected => "Host is disconnected",
        ErrorCode::LeaseExpired => "Host lease expired",
        ErrorCode::OutcomeUnknown => "Host mutation outcome is unknown; reconcile before further effects; do not replay automatically",
        ErrorCode::BindingMismatch => "Host binding does not match the pinned identity or scope",
    });
    let message = microcrab_host_api::ErrorReason::from(error.message.as_str());
    let message = message.public_reason().unwrap_or_default();
    let reason = if message.is_empty() {
        reason.to_owned()
    } else if error.cause.is_some() && !message.contains(reason) {
        // A label may end in a sensitive field word such as "state". A
        // semicolon preserves the boundary when the next layer sanitizes again.
        format!("{reason}; {message}")
    } else {
        message.to_owned()
    };
    const UNKNOWN_GUIDANCE: &str = "mutation outcome is unknown; reconcile before further effects; do not replay automatically";
    let reason = if error.code == ErrorCode::OutcomeUnknown && !reason.contains(UNKNOWN_GUIDANCE) {
        format!("{reason}; {UNKNOWN_GUIDANCE}")
    } else {
        reason
    };
    let category = match error.code {
        ErrorCode::Unsupported => ErrorCategory::Unsupported,
        ErrorCode::Denied | ErrorCode::WorkspaceDenied | ErrorCode::PairingDenied => {
            ErrorCategory::Permission
        }
        ErrorCode::Timeout => ErrorCategory::Timeout,
        ErrorCode::Cancelled => ErrorCategory::Cancelled,
        ErrorCode::Conflict | ErrorCode::OperationConflict => ErrorCategory::Conflict,
        ErrorCode::NotFound => ErrorCategory::NotFound,
        ErrorCode::InvalidRequest => {
            return ToolError::InvalidRequest(
                microcrab_host_api::ErrorReason::from(error.message).with_public_reason(&reason),
            );
        }
        ErrorCode::Limit => {
            return ToolError::OperationLimit(
                microcrab_host_api::ErrorReason::from(error.message).with_public_reason(&reason),
            );
        }
        ErrorCode::Io
        | ErrorCode::Disconnected
        | ErrorCode::LeaseExpired
        | ErrorCode::OutcomeUnknown
        | ErrorCode::BindingMismatch => ErrorCategory::Io,
    };
    ToolError::Host(
        HostError::new(
            category,
            format!("Host {:?}: {}", error.code, error.message),
        )
        .with_public_reason(&reason),
    )
}

#[async_trait::async_trait]
impl Host for RemoteHost {
    fn web_transport_binding(&self) -> Option<microcrab_host_api::web_transport::ProjectScope> {
        self.web_binding()
    }

    async fn http_get(
        &self,
        ctx: &OpContext,
        scope: &microcrab_host_api::web_transport::ConnectionScope,
        url: &str,
        max_bytes: u32,
    ) -> microcrab_host_api::web_transport::WebTransportResult<
        microcrab_host_api::web_transport::HttpResponse,
    > {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::HttpGet {
                scope: scope.clone(),
                url: url.to_owned(),
                max_bytes,
            },
        )
        .await?
        .http()
    }

    async fn ws_open(
        &self,
        ctx: &OpContext,
        scope: &microcrab_host_api::web_transport::ConnectionScope,
        url: &str,
    ) -> microcrab_host_api::web_transport::WebTransportResult<()> {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::WsOpen {
                scope: scope.clone(),
                url: url.to_owned(),
            },
        )
        .await?
        .unit()
    }

    async fn ws_status(
        &self,
        ctx: &OpContext,
        scope: &microcrab_host_api::web_transport::ConnectionScope,
    ) -> microcrab_host_api::web_transport::WebTransportResult<()> {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::WsStatus {
                scope: scope.clone(),
            },
        )
        .await?
        .unit()
    }

    async fn ws_send(
        &self,
        ctx: &OpContext,
        scope: &microcrab_host_api::web_transport::ConnectionScope,
        text: &str,
    ) -> microcrab_host_api::web_transport::WebTransportResult<()> {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::WsSend {
                scope: scope.clone(),
                text: text.to_owned(),
            },
        )
        .await?
        .unit()
    }

    async fn ws_receive(
        &self,
        ctx: &OpContext,
        scope: &microcrab_host_api::web_transport::ConnectionScope,
        max_bytes: u32,
    ) -> microcrab_host_api::web_transport::WebTransportResult<
        microcrab_host_api::web_transport::WsReceive,
    > {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::WsReceive {
                scope: scope.clone(),
                max_bytes,
            },
        )
        .await?
        .receive()
    }

    async fn ws_pull(
        &self,
        ctx: &OpContext,
        scope: &microcrab_host_api::web_transport::ConnectionScope,
        max_bytes: u32,
        soft_wait_ms: u32,
    ) -> microcrab_host_api::web_transport::WebTransportResult<
        microcrab_host_api::web_transport::WsPull,
    > {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::WsPull {
                scope: scope.clone(),
                max_bytes,
                soft_wait_ms,
            },
        )
        .await?
        .pull()
    }

    async fn ws_close(
        &self,
        ctx: &OpContext,
        scope: &microcrab_host_api::web_transport::ConnectionScope,
    ) -> microcrab_host_api::web_transport::WebTransportResult<()> {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::WsClose {
                scope: scope.clone(),
            },
        )
        .await?
        .unit()
    }

    async fn ws_release_scope(
        &self,
        ctx: &OpContext,
        owner: &microcrab_host_api::web_transport::ConnectionOwner,
    ) -> microcrab_host_api::web_transport::WebTransportResult<()> {
        self.web_call(
            ctx,
            microcrab_host_protocol::WebTransportRequest::ReleaseScope {
                owner: owner.clone(),
            },
        )
        .await?
        .unit()
    }

    fn file_version_authority(&self) -> Option<String> {
        let scope = self.scope.lock().ok()?;
        let scope = scope.as_ref().filter(|scope| scope.is_project())?;
        let descriptor = &self.descriptor;
        // Current native Project protocol has a typed Normalize request (not a
        // discovery capability); browser Conversation carriers are not opted in.
        // Rejection by an older implementation fails closed at the operation.
        // Project scope and authenticated Host/workspace identity survive lease
        // and process reconnects; bridge instance/lease are not file identities.
        serde_json::to_string(&(
            "native-remote-v1",
            scope,
            &descriptor.host_id,
            &descriptor.workspace_id,
            &descriptor.workspace_root,
            &descriptor.platform,
            &descriptor.info.description,
        ))
        .ok()
    }
    fn supports_private_file_read(&self) -> bool {
        self.private_file_supported()
    }
    async fn read_private_file(
        &self,
        path: PathBuf,
        buffer: microcrab_host_api::PrivateFileBuffer,
        context: &microcrab_host_api::OpContext,
    ) -> Result<microcrab_host_api::PrivateFileBuffer, ToolError> {
        self.read_private_file_on_route(path, buffer, context).await
    }
    fn info(&self) -> Result<HostInfo, ToolError> {
        Ok(self.descriptor.info.clone())
    }
    fn tool_capabilities(&self) -> Vec<String> {
        let capabilities: Vec<String> = self
            .descriptor
            .tool_capabilities
            .iter()
            .filter(|name| {
                matches!(
                    name.as_str(),
                    "read"
                        | "write"
                        | "glob"
                        | "grep"
                        | "shell"
                        | "process"
                        | "read_file"
                        | "normalize_resource"
                        | "file_mutation"
                        | "cache_point"
                )
            })
            .cloned()
            .collect();
        capabilities
    }
    async fn normalize_resource(
        &self,
        path: PathBuf,
        cancel: CancellationToken,
    ) -> Result<String, ToolError> {
        self.typed(
            HostRequest::Normalize {
                path: path_string(&path)?,
            },
            cancel,
        )
        .await
    }
    async fn read_text(
        &self,
        request: ReadRequest,
        cancel: CancellationToken,
    ) -> Result<ReadOutput, ToolError> {
        self.typed(HostRequest::Read(request), cancel).await
    }
    async fn write(
        &self,
        request: WriteRequest,
        cancel: CancellationToken,
    ) -> Result<WriteOutput, ToolError> {
        self.typed(HostRequest::Write(request), cancel).await
    }
    async fn preflight_mutations(
        &self,
        requests: Vec<microcrab_host_api::FileMutation>,
        cancel: CancellationToken,
    ) -> Result<Vec<microcrab_host_api::FileMutation>, ToolError> {
        if !self
            .tool_capabilities()
            .iter()
            .any(|cap| cap == "file_mutation")
        {
            return Err(ToolError::unsupported("file_mutation"));
        }
        self.typed(HostRequest::PreflightMutations { requests }, cancel)
            .await
    }
    async fn mutate(
        &self,
        request: microcrab_host_api::FileMutation,
        cancel: CancellationToken,
    ) -> Result<microcrab_host_api::MutationOutput, ToolError> {
        if !self
            .tool_capabilities()
            .iter()
            .any(|cap| cap == "file_mutation")
        {
            return Err(ToolError::unsupported("file_mutation"));
        }
        // Mutate is an effect in HostRequest: existing immutable intents,
        // receipt reconciliation and route-loss fencing prohibit replay.
        self.typed(HostRequest::Mutate(request), cancel).await
    }
    async fn glob(
        &self,
        request: GlobRequest,
        cancel: CancellationToken,
    ) -> Result<GlobOutput, ToolError> {
        self.typed(HostRequest::Glob(request), cancel).await
    }
    async fn glob_ignore_snapshot(&self, ctx: &OpContext) -> Result<GlobIgnoreSnapshot, ToolError> {
        let snapshot: GlobIgnoreSnapshot = self
            .typed_glob_ignore(ctx, HostRequest::GlobIgnoreSnapshot)
            .await?;
        validate_glob_ignore_rules(&snapshot.rules)?;
        Ok(snapshot)
    }

    async fn glob_with_ignore_rules(
        &self,
        ctx: &OpContext,
        request: GlobRequest,
        mut rules: Vec<GlobIgnoreRuleFile>,
    ) -> Result<GlobOutput, ToolError> {
        ctx.check()?;
        if request.include_ignored {
            // No reason to include an irrelevant (possibly invalid) rule list.
            rules.clear();
        } else {
            validate_glob_ignore_rules(&rules)?;
        }
        self.typed_glob_ignore(ctx, HostRequest::GlobWithIgnoreRules { request, rules })
            .await
    }

    async fn glob_ignored_paths(&self, ctx: &OpContext) -> Result<Vec<String>, ToolError> {
        let paths: Vec<String> = self
            .typed_glob_ignore(ctx, HostRequest::GlobIgnoredPaths)
            .await?;
        validate_glob_ignored_paths(&paths)?;
        Ok(paths)
    }

    async fn glob_with_ignored_paths(
        &self,
        ctx: &OpContext,
        request: GlobRequest,
        paths: Vec<String>,
    ) -> Result<ResolvedGlobOutput, ToolError> {
        ctx.check()?;
        validate_glob_ignored_paths(&paths)?;
        self.typed_glob_ignore(ctx, HostRequest::GlobWithIgnoredPaths { request, paths })
            .await
    }

    async fn grep(
        &self,
        request: GrepRequest,
        cancel: CancellationToken,
    ) -> Result<GrepOutput, ToolError> {
        self.typed(HostRequest::Grep(request), cancel).await
    }
    async fn read_file(
        &self,
        path: PathBuf,
        max_bytes: usize,
        cancel: CancellationToken,
    ) -> Result<Vec<u8>, ToolError> {
        let bytes: Vec<u8> = self
            .typed(
                HostRequest::ReadFile {
                    path: path_string(&path)?,
                    max_bytes: u32::try_from(max_bytes).map_err(|_| ToolError::FileLimit)?,
                },
                cancel,
            )
            .await?;
        if bytes.len() > max_bytes {
            return Err(ToolError::FileLimit);
        }
        Ok(bytes)
    }
    async fn cache_point(
        &self,
        request: microcrab_host_api::CachePointRequest,
        cancel: CancellationToken,
    ) -> Result<microcrab_host_api::FileCachePoint, ToolError> {
        if request.max_bytes == 0 || request.max_bytes > microcrab_host_api::MAX_CACHE_POINT_BYTES {
            return Err(ToolError::invalid_request(
                "cache point byte budget is out of bounds",
            ));
        }
        let max_bytes = request.max_bytes;
        let point: microcrab_host_api::FileCachePoint =
            self.typed(HostRequest::CachePoint(request), cancel).await?;
        match (&point.data, &point.version) {
            (None, None) => {}
            (Some(data), Some(version))
                if data.len() <= max_bytes && microcrab_host_protocol::sha256(data) == *version => {
            }
            _ => return Err(unavailable("invalid Host cache point content or digest")),
        }
        let unrestricted = self.descriptor.info.description.as_deref()
            == Some(microcrab_host_api::UNRESTRICTED_FILESYSTEM_DESCRIPTION);
        // Preserve the existing carrier-relative syntax, including names from
        // non-Local Hosts. This is evidence validation, not LocalHost admission.
        let legacy_relative = !point.path.is_empty()
            && point.path.len() <= 32768
            && !point.path.contains(['\\', ':'])
            && Path::new(&point.path)
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)));
        let absolute = unrestricted
            && (point.path.starts_with('/') || point.path.as_bytes().get(1) == Some(&b':'))
            && microcrab_host_api::is_normalized_file_path(&point.path, true);
        if !legacy_relative && !absolute {
            return Err(unavailable("invalid Host cache point path"));
        }
        Ok(point)
    }
}
#[async_trait::async_trait]
impl FsApi for RemoteHost {
    fn supports_file_read(&self) -> bool {
        self.supports_native_file_read()
    }

    async fn read_file_into(
        &self,
        ctx: &OpContext,
        path: &Path,
        output: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    ) -> Result<(), HostError> {
        ctx.check()?;
        self.read_native_file(
            ctx,
            path_string(path).map_err(ToolError::into_host_error)?,
            output,
        )
        .await
    }

    async fn stat(
        &self,
        ctx: &OpContext,
        path: &Path,
    ) -> Result<FileMeta, microcrab_host_api::HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.stat") {
            return Err(HostError::unsupported_known("filesystem.stat"));
        }
        let request = HostRequest::Stat {
            path: path_string(path).map_err(ToolError::into_host_error)?,
        };
        let value = ctx
            .run(async {
                self.call(request, ctx.cancel.clone())
                    .await
                    .map_err(ToolError::into_host_error)
            })
            .await?;
        let kind = match value.get("kind").and_then(Value::as_str) {
            Some("file") => FileKind::File,
            Some("directory") => FileKind::Directory,
            Some("symlink") => FileKind::Symlink,
            Some("other") => FileKind::Other,
            _ => {
                return Err(HostError::known(
                    ErrorCategory::Io,
                    "invalid Host stat kind",
                ));
            }
        };
        let size = value
            .get("size")
            .and_then(Value::as_str)
            .and_then(|size| size.parse::<u64>().ok())
            .ok_or_else(|| HostError::known(ErrorCategory::Io, "invalid Host stat size"))?;
        let modified = value
            .get("modified_ms")
            .and_then(Value::as_u64)
            .and_then(|ms| UNIX_EPOCH.checked_add(Duration::from_millis(ms)));
        Ok(FileMeta {
            kind,
            size,
            modified,
        })
    }

    async fn list(
        &self,
        ctx: &OpContext,
        path: &Path,
        options: ListOptions,
    ) -> Result<Vec<DirEntry>, HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.list") {
            return Err(HostError::unsupported_known("filesystem.list"));
        }
        let request = HostRequest::FsList {
            path: path_string(path).map_err(ToolError::into_host_error)?,
            options,
        };
        let value = ctx
            .run(async {
                self.call(request, ctx.cancel.clone())
                    .await
                    .map_err(ToolError::into_host_error)
            })
            .await?;
        payload::decode(value).map_err(ToolError::into_host_error)
    }

    async fn list_stream(
        &self,
        ctx: &OpContext,
        paths: Vec<PathBuf>,
        options: ListOptions,
        batch_size: usize,
    ) -> Result<microcrab_host_api::BoxStream<Vec<ListBatchEntry>>, HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.list") {
            return Err(HostError::unsupported_known("filesystem.list"));
        }
        let mut encoded_paths = Vec::with_capacity(paths.len());
        for path in paths {
            encoded_paths.push(path_string(&path).map_err(ToolError::into_host_error)?);
        }
        let effective_batch = u32::try_from(batch_size.clamp(1, 512)).unwrap_or(128);
        let first_value = ctx
            .run(async {
                self.call(
                    HostRequest::FsListStreamOpen {
                        paths: encoded_paths,
                        options,
                        batch_size: effective_batch,
                    },
                    ctx.cancel.clone(),
                )
                .await
                .map_err(ToolError::into_host_error)
            })
            .await?;
        let first: ListStreamBatch = payload::decode(first_value).map_err(ToolError::into_host_error)?;
        let Some(host) = self.weak_self.upgrade() else {
            return Err(HostError::known(ErrorCategory::Io, "Host owner unavailable"));
        };
        struct ListStreamCloseGuard {
            host: std::sync::Weak<RemoteHost>,
            handle: Option<microcrab_host_api::HandleId>,
        }
        impl Drop for ListStreamCloseGuard {
            fn drop(&mut self) {
                if let Some(handle) = self.handle.take()
                    && let Some(host) = self.host.upgrade()
                    && let Ok(rt) = tokio::runtime::Handle::try_current()
                {
                    rt.spawn(async move {
                        let _ = host
                            .call(
                                HostRequest::FsListStreamClose { handle },
                                CancellationToken::new(),
                            )
                            .await;
                    });
                }
            }
        }
        let guard = ListStreamCloseGuard {
            host: self.weak_self.clone(),
            handle: if first.eof { None } else { first.handle },
        };
        let initial = (!first.entries.is_empty()).then_some(first.entries);
        let ctx_owned = ctx.clone();
        Ok(Box::pin(microcrab_host_api::stream::unfold(
            (host, ctx_owned, effective_batch, initial, first.eof, guard),
            |(host, ctx, batch_size, mut pending, done, mut guard)| async move {
                if let Some(entries) = pending.take() {
                    return Some((Ok(entries), (host, ctx, batch_size, None, done, guard)));
                }
                if done {
                    return None;
                }
                let Some(handle) = guard.handle else {
                    return None;
                };
                let next = ctx
                    .run(async {
                        host.call(
                            HostRequest::FsListStreamRead {
                                handle,
                                max_entries: batch_size,
                            },
                            ctx.cancel.clone(),
                        )
                        .await
                        .map_err(ToolError::into_host_error)
                    })
                    .await;
                match next {
                    Ok(value) => match payload::decode::<ListStreamBatch>(value)
                        .map_err(ToolError::into_host_error)
                    {
                        Ok(batch) => {
                            if batch.eof {
                                guard.handle = None;
                            }
                            if batch.entries.is_empty() && batch.eof {
                                None
                            } else {
                                Some((
                                    Ok(batch.entries),
                                    (host, ctx, batch_size, None, batch.eof, guard),
                                ))
                            }
                        }
                        Err(err) => {
                            guard.handle = None;
                            Some((Err(err), (host, ctx, batch_size, None, true, guard)))
                        }
                    },
                    Err(err) => {
                        if !matches!(err.category, ErrorCategory::Cancelled | ErrorCategory::Timeout) {
                            guard.handle = None;
                        }
                        Some((Err(err), (host, ctx, batch_size, None, true, guard)))
                    }
                }
            },
        )))
    }

    async fn open(
        &self,
        ctx: &OpContext,
        path: &Path,
        options: OpenOptions,
    ) -> Result<FileHandle, HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.open") {
            return Err(HostError::unsupported_known("filesystem.open"));
        }
        if !self.capabilities.supports("filesystem.write") {
            if !options.read
                || options.write
                || options.create
                || options.truncate
                || options.append
                || options.exclusive
            {
                return Err(HostError::unsupported_known("filesystem.open.mutable"));
            }
            let path_buf = path.to_path_buf();
            let bytes = ctx
                .run(async {
                    self.read_file(path_buf, 20 * 1024 * 1024, ctx.cancel.clone())
                        .await
                        .map_err(ToolError::into_host_error)
                })
                .await?;
            return self.files.insert(bytes.into(), ctx.clone());
        }
        let request = HostRequest::FsOpen {
            path: path_string(path).map_err(ToolError::into_host_error)?,
            options,
        };
        let value = ctx
            .run(async {
                self.call(request, ctx.cancel.clone())
                    .await
                    .map_err(ToolError::into_host_error)
            })
            .await?;
        let handle: FileHandle = payload::decode(value).map_err(ToolError::into_host_error)?;
        if let Err(err) = self.files.register_remote(handle, ctx.clone()) {
            let _ = self
                .call(HostRequest::FsClose { handle }, CancellationToken::new())
                .await;
            return Err(err);
        }
        Ok(handle)
    }

    async fn read(
        &self,
        ctx: &OpContext,
        handle: FileHandle,
        offset: u64,
        len: usize,
    ) -> Result<Bytes, HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.read") {
            return Err(HostError::unsupported_known("filesystem.read"));
        }
        if !self.files.has_remote(handle) {
            return self.files.read(ctx, handle, offset, len);
        }
        self.files.check_remote(ctx, handle)?;
        if len == 0 {
            return Ok(Bytes::new());
        }
        let capped = len.min(32 * 1024) as u32;
        let value = ctx
            .run(async {
                self.call(
                    HostRequest::FsRead {
                        handle,
                        offset,
                        len: capped,
                    },
                    ctx.cancel.clone(),
                )
                .await
                .map_err(ToolError::into_host_error)
            })
            .await?;
        let reply: FsBytesReply = payload::decode(value).map_err(ToolError::into_host_error)?;
        Ok(Bytes::from(reply.data))
    }

    async fn write(
        &self,
        ctx: &OpContext,
        handle: FileHandle,
        offset: u64,
        data: Bytes,
    ) -> Result<usize, HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.write") {
            return Err(HostError::unsupported_known("filesystem.write"));
        }
        self.files.check_remote(ctx, handle)?;
        if data.is_empty() {
            return Ok(0);
        }
        let chunk = data.slice(..data.len().min(MAX_CHUNK_BYTES));
        let value = ctx
            .run(async {
                self.call(
                    HostRequest::FsWrite {
                        handle,
                        offset,
                        data: chunk.to_vec(),
                    },
                    ctx.cancel.clone(),
                )
                .await
                .map_err(ToolError::into_host_error)
            })
            .await?;
        let written: u32 = payload::decode(value).map_err(ToolError::into_host_error)?;
        Ok(written as usize)
    }

    async fn fsync(&self, ctx: &OpContext, handle: FileHandle) -> Result<(), HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.fsync") {
            return Err(HostError::unsupported_known("filesystem.fsync"));
        }
        self.files.check_remote(ctx, handle)?;
        ctx.run(async {
            self.call(HostRequest::FsFsync { handle }, ctx.cancel.clone())
                .await
                .map_err(ToolError::into_host_error)
        })
        .await?;
        Ok(())
    }

    async fn close(&self, ctx: &OpContext, handle: FileHandle) -> Result<(), HostError> {
        if !self.capabilities.supports("filesystem.close") {
            return Err(HostError::unsupported_known("filesystem.close"));
        }
        if !self.files.has_remote(handle) {
            return self.files.close(ctx, handle);
        }
        self.files.check_remote_principal(ctx, handle)?;
        self.files.remove_remote(handle);
        self.call(HostRequest::FsClose { handle }, ctx.cancel.clone())
            .await
            .map_err(ToolError::into_host_error)?;
        Ok(())
    }

    async fn mkdir(&self, ctx: &OpContext, path: &Path, recursive: bool) -> Result<(), HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.mkdir") {
            return Err(HostError::unsupported_known("filesystem.mkdir"));
        }
        let request = HostRequest::FsMkdir {
            path: path_string(path).map_err(ToolError::into_host_error)?,
            recursive,
        };
        ctx.run(async {
            self.call(request, ctx.cancel.clone())
                .await
                .map_err(ToolError::into_host_error)
        })
        .await?;
        Ok(())
    }

    async fn rename(&self, ctx: &OpContext, from: &Path, to: &Path) -> Result<(), HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.rename") {
            return Err(HostError::unsupported_known("filesystem.rename"));
        }
        let request = HostRequest::FsRename {
            from: path_string(from).map_err(ToolError::into_host_error)?,
            to: path_string(to).map_err(ToolError::into_host_error)?,
        };
        ctx.run(async {
            self.call(request, ctx.cancel.clone())
                .await
                .map_err(ToolError::into_host_error)
        })
        .await?;
        Ok(())
    }

    async fn remove(&self, ctx: &OpContext, path: &Path, recursive: bool) -> Result<(), HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.remove") {
            return Err(HostError::unsupported_known("filesystem.remove"));
        }
        let request = HostRequest::FsRemove {
            path: path_string(path).map_err(ToolError::into_host_error)?,
            recursive,
        };
        ctx.run(async {
            self.call(request, ctx.cancel.clone())
                .await
                .map_err(ToolError::into_host_error)
        })
        .await?;
        Ok(())
    }

    async fn create_temp(
        &self,
        ctx: &OpContext,
        dir: &Path,
    ) -> Result<(PathBuf, FileHandle), HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.create-temp") {
            return Err(HostError::unsupported_known("filesystem.create-temp"));
        }
        let request = HostRequest::FsCreateTemp {
            dir: path_string(dir).map_err(ToolError::into_host_error)?,
        };
        let value = ctx
            .run(async {
                self.call(request, ctx.cancel.clone())
                    .await
                    .map_err(ToolError::into_host_error)
            })
            .await?;
        let reply: FsTempReply = payload::decode(value).map_err(ToolError::into_host_error)?;
        if let Err(err) = self.files.register_remote(reply.handle, ctx.clone()) {
            let _ = self
                .call(
                    HostRequest::FsClose {
                        handle: reply.handle,
                    },
                    CancellationToken::new(),
                )
                .await;
            return Err(err);
        }
        Ok((PathBuf::from(reply.path), reply.handle))
    }

    async fn atomic_write(
        &self,
        ctx: &OpContext,
        path: &Path,
        data: Bytes,
    ) -> Result<(), HostError> {
        ctx.check()?;
        if !self.capabilities.supports("filesystem.atomic-write") {
            return Err(HostError::unsupported_known("filesystem.atomic-write"));
        }
        if data.len() <= 32 * 1024 {
            let request = HostRequest::FsAtomicWrite {
                path: path_string(path).map_err(ToolError::into_host_error)?,
                data: data.to_vec(),
            };
            ctx.run(async {
                self.call(request, ctx.cancel.clone())
                    .await
                    .map_err(ToolError::into_host_error)
            })
            .await?;
            return Ok(());
        }
        let dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let (temporary, handle) = ctx.run(self.create_temp(ctx, dir)).await?;
        let mut closed = false;
        let cleanup_ctx = OpContext {
            deadline: None,
            cancel: tokio_util::sync::CancellationToken::new(),
            ..ctx.clone()
        };
        let result = async {
            let mut offset = 0usize;
            while offset < data.len() {
                ctx.check()?;
                let end = (offset + MAX_CHUNK_BYTES).min(data.len());
                let written = ctx
                    .run(FsApi::write(self, ctx, handle, offset as u64, data.slice(offset..end)))
                    .await?;
                if written == 0 || written > end - offset {
                    return Err(HostError::known(
                        ErrorCategory::Io,
                        "invalid remote atomic_write progress",
                    ));
                }
                offset += written;
            }
            ctx.run(self.fsync(ctx, handle)).await?;
            self.close(&cleanup_ctx, handle).await?;
            closed = true;
            ctx.check()?;
            self.rename(ctx, &temporary, path).await
        }
        .await;
        if result.is_err() {
            if !closed {
                let _ = self.close(&cleanup_ctx, handle).await;
            }
            let _ = self.remove(&cleanup_ctx, &temporary, false).await;
        }
        result
    }
}
