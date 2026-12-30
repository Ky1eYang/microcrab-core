//! Execution snapshot projection, content inspection, validation, quiescence and restore.
use super::{
    ExecutionId, ExecutionSnapshot, ExecutionStatus, OutputOptions,
    buffer::Buffer,
    registry::{
        CapacitySlots, CapturedRow, Entry, ExecutionCapacity, ExecutionRegistry, RegistryState,
    },
};
use crate::{Error, Limits};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

impl ExecutionRegistry {
    pub fn has_pending(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .values()
            .any(|e| e.row.status_projection().is_pending())
    }

    pub fn snapshot(&self) -> Vec<ExecutionSnapshot> {
        self.rows(false, false)
    }

    pub fn recovery_snapshot(&self) -> Vec<ExecutionSnapshot> {
        self.rows(true, false)
    }

    pub fn model_projection(&self) -> Vec<ExecutionSnapshot> {
        self.rows(false, true)
    }

    /// Capture row visibility and occupancy at the same registry instant. As
    /// with other row readers, capability callbacks run outside the owner lock.
    pub(crate) fn model_observation(&self) -> (Vec<ExecutionSnapshot>, ExecutionCapacity) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let rows = Self::capture_rows(&state, false, true);
        let capacity = ExecutionCapacity {
            buffers: CapacitySlots::new(self.limits.max_execution_buffers, state.buffers_used()),
            pending: CapacitySlots::new(self.limits.max_pending_executions, state.pending_used()),
        };
        drop(state);
        (Self::finish_rows(rows), capacity)
    }

    fn rows(&self, bodies: bool, model: bool) -> Vec<ExecutionSnapshot> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let rows = Self::capture_rows(&state, bodies, model);
        drop(state);
        Self::finish_rows(rows)
    }

    fn capture_rows(state: &RegistryState, bodies: bool, model: bool) -> Vec<CapturedRow> {
        state
            .entries
            .values()
            .filter(|e| !model || (e.exposed && !e.released))
            .map(|e| {
                let mut row = if bodies {
                    e.row.clone()
                } else {
                    e.row.metadata()
                };
                row.output = e.buffer.as_ref().map(Buffer::metadata);
                row.capture = e
                    .capture
                    .as_ref()
                    .map(super::capture::ExecutionCaptureState::metadata);
                // Persist the same authoritative availability emitted by live
                // metadata, so full -> metadata and restore -> metadata agree.
                row.output_availability = Some(if e.buffer.is_none() {
                    super::OutputAvailability::None
                } else if e.released {
                    super::OutputAvailability::Released
                } else {
                    super::OutputAvailability::Retained
                });
                let is_secret_capture = e.capture.as_ref().is_some_and(|cap| cap.spec.is_secret());
                if bodies {
                    row.delivery = Some(super::ExecutionDelivery {
                        exposed: e.exposed,
                        released: e.released,
                    });
                    if let Some(buffer) = &e.buffer {
                        if buffer.is_private() || is_secret_capture {
                            row.output = Some(buffer.recovery_metadata());
                            row.result = None;
                            if let Some(delivery) = &mut row.delivery {
                                delivery.released = true;
                            }
                            row.output_availability = Some(super::OutputAvailability::Released);
                        } else {
                            row.result = Some(buffer.persisted());
                        }
                    }
                }
                CapturedRow {
                    row,
                    controller: e.controller.clone(),
                }
            })
            .collect()
    }

    fn finish_rows(rows: Vec<CapturedRow>) -> Vec<ExecutionSnapshot> {
        rows.into_iter()
            .map(|mut captured| {
                captured.row.capabilities = captured
                    .controller
                    .as_ref()
                    .map(|controller| controller.capabilities())
                    .unwrap_or_default();
                captured.row
            })
            .collect()
    }

    pub fn get(&self, id: ExecutionId) -> Result<ExecutionSnapshot, Error> {
        let (mut row, controller) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state
                .entries
                .get(&id)
                .ok_or_else(|| Error::tool("unknown execution handle"))?;
            let mut row = entry.row.metadata();
            row.output = entry.buffer.as_ref().map(Buffer::metadata);
            row.capture = entry
                .capture
                .as_ref()
                .map(super::capture::ExecutionCaptureState::metadata);
            row.output_availability = Some(if entry.buffer.is_none() {
                super::OutputAvailability::None
            } else if entry.released {
                super::OutputAvailability::Released
            } else {
                super::OutputAvailability::Retained
            });
            (row, entry.controller.clone())
        };
        row.capabilities = controller
            .as_ref()
            .map(|controller| controller.capabilities())
            .unwrap_or_default();
        Ok(row)
    }

    /// Capture all target revisions under one owner lock before bounded waits
    /// start. Later targets must not silently capture a newer baseline.
    pub(crate) fn execution_revisions(&self, ids: &[ExecutionId]) -> Result<Vec<u64>, Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ids.iter()
            .map(|id| {
                let entry = state
                    .entries
                    .get_mut(id)
                    .ok_or_else(|| Error::tool("unknown execution handle"))?;
                Ok(Self::refresh_revision(entry))
            })
            .collect()
    }

    /// Inspect retained invocation content without touching buffer cursors or cleanup.
    pub fn read_content(
        &self,
        id: ExecutionId,
        field: super::ExecutionContentField,
        cursor: u64,
        max_bytes: usize,
    ) -> Result<super::ExecutionContentPage, Error> {
        if max_bytes == 0 || max_bytes > 65536 {
            return Err(Error::tool("invalid execution content budget"));
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::tool("unknown execution handle"))?;
        let revision = Self::refresh_revision(entry);
        let source = match field {
            super::ExecutionContentField::Arguments => entry.row.arguments.as_deref(),
            super::ExecutionContentField::Result => {
                entry.row.invocation_result.as_deref().or_else(|| {
                    entry
                        .buffer
                        .is_none()
                        .then_some(entry.row.result.as_deref())
                        .flatten()
                })
            }
        };
        let text = source.unwrap_or_default();
        use sha2::Digest;
        let source_hash = source.map(|text| format!("{:x}", sha2::Sha256::digest(text.as_bytes())));
        let start = usize::try_from(cursor).map_err(|_| Error::tool("invalid content cursor"))?;
        if start > text.len() || !text.is_char_boundary(start) {
            return Err(Error::tool("invalid content cursor"));
        }
        let mut end = text.len().min(start.saturating_add(max_bytes));
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        loop {
            let page = super::ExecutionContentPage {
                session_id: entry.row.session_id.clone(),
                execution_id: id,
                call_id: entry.row.call_id.clone(),
                field,
                content: text[start..end].to_owned(),
                cursor,
                next_cursor: end as u64,
                end_cursor: text.len() as u64,
                revision,
                available: source.is_some(),
                source_hash: source_hash.clone(),
            };
            let size = serde_json::to_vec(&page)?.len();
            if size <= max_bytes && (end > start || start == text.len()) {
                return Ok(page);
            }
            if end == start {
                return Err(crate::budget::reject(
                    crate::LimitKind::ExecutionInspection,
                    "execution content page budget",
                ));
            }
            end = end
                .saturating_sub(size.saturating_sub(max_bytes).max(1))
                .max(start);
            while !text.is_char_boundary(end) {
                end -= 1;
            }
        }
    }

    pub(crate) fn redacted_error_result(&self, id: ExecutionId, error: &Error) -> String {
        self.redaction(id)
            .unwrap_or_default()
            .redact_diagnostic(error.tool_diagnostic())
            .result_json()
    }

    /// Retains the observed foreground result, including a buffered receipt, for
    /// authorized display after the corresponding transcript preview was truncated.
    pub(crate) fn retain_invocation_result(
        &self,
        id: ExecutionId,
        content: &str,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::tool("unknown execution handle"))?;
        let content = entry.redaction.redact_content(content);
        entry.row.invocation_result = Some(content);
        drop(state);
        self.notify();
        Ok(())
    }

    pub fn validate_recovery_limits(&self, limits: &Limits) -> Result<(), Error> {
        if limits.max_tool_output_bytes > self.limits.max_tool_output_bytes
            || limits.max_tool_image_bytes > self.limits.max_tool_image_bytes
            || limits.output_buffer_bytes > self.limits.output_buffer_bytes
            || limits.max_pending_executions > self.limits.max_pending_executions
            || limits.max_retained_executions > self.limits.max_retained_executions
            || limits.max_execution_buffers > self.limits.max_execution_buffers
        {
            return Err(Error::config(
                "recovery execution limits exceed configured owner",
            ));
        }
        Self::validate_rows(&self.recovery_snapshot(), limits)
    }

    pub fn validate_rows(rows: &[ExecutionSnapshot], limits: &Limits) -> Result<(), Error> {
        crate::budget::check(
            crate::LimitKind::ExecutionHistory,
            rows.len(),
            super::retention::RetentionPolicy::executions(limits)
                .execution_history_capacity(limits),
        )?;
        let mut seen = std::collections::BTreeSet::new();
        for row in rows {
            if row.execution_id.0 == 0
                || row.execution_id.0 >= 9_007_199_254_740_991
                || !seen.insert(row.execution_id)
            {
                return Err(Error::tool("invalid execution history"));
            }
            if row.output.is_none()
                && (row.status == ExecutionStatus::Succeeded || row.failure.is_some())
                && row.result.is_none()
            {
                return Err(Error::tool(
                    "final execution history is missing result bytes",
                ));
            }
            if let Some(failure) = &row.failure {
                failure.validate()?;
            }
            if let Some(output) = &row.output {
                Buffer::new(
                    OutputOptions {
                        channels: output.channels.clone(),
                    },
                    limits.output_buffer_bytes,
                )?;
                Buffer::restore(output, row.result.as_deref(), limits.output_buffer_bytes)?;
                if row.delivery.is_some_and(|delivery| delivery.released)
                    && output.start_cursor != output.end_cursor
                {
                    return Err(Error::tool("released output retains bytes"));
                }
            }
        }
        Ok(())
    }

    /// Session's replacement fence prevents admission while this reusable cleanup
    /// settles. The worker retains cleanup ownership if the awaiting caller drops.
    pub async fn quiesce_for_restore(&self) -> Result<(), Error> {
        let owner = self.self_ref.upgrade().ok_or(Error::Closed)?;
        let (sender, receiver) = oneshot::channel();
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            Error::lifecycle("execution replacement cleanup needs the embedding async runtime")
        })?;
        runtime.spawn(async move {
            let result = owner.quiesce_owned().await;
            let _ = sender.send(result);
        });
        receiver
            .await
            .map_err(|_| Error::lifecycle("execution replacement cleanup worker stopped"))?
    }

    async fn quiesce_owned(&self) -> Result<(), Error> {
        let _replacement = self.quiesce_gate.lock().await;
        let mut changed = false;
        let ids = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for entry in state.entries.values() {
                entry.cancellation.cancel();
                // Owner-free cleanup can release an unadopted private buffer inline.
                changed |= !entry.adopted
                    && !entry.released
                    && entry.buffer.as_ref().is_some_and(Buffer::is_private);
            }
            state.entries.keys().copied().collect::<Vec<_>>()
        };
        let mut first = None;
        for id in &ids {
            if self.get(*id)?.status.is_pending()
                && let Err(error) = self.cancel(*id).await
            {
                // A producer may settle between the snapshot and cancel's
                // locked admission; that exact terminal race is success.
                let settled = matches!(&error, Error::Tool(cause) if cause.as_str() == "execution is already terminal")
                    && !self.get(*id)?.status.is_pending();
                if !settled {
                    first.get_or_insert(error);
                }
            }
        }
        for id in &ids {
            if let Err(error) = self.cleanup_controller(*id).await {
                first.get_or_insert(error);
            }
        }
        let workers = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .entries
                .iter_mut()
                .filter_map(|(id, entry)| entry.worker.take().map(|worker| (*id, worker)))
                .collect::<Vec<_>>()
        };
        for (id, mut worker) in workers {
            match tokio::time::timeout(
                std::time::Duration::from_millis(self.limits.lifecycle_timeout_ms),
                &mut worker,
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    first.get_or_insert_with(|| {
                        Error::Lifecycle(
                            format!(
                                "execution {} replacement producer task {}",
                                id.0,
                                if error.is_cancelled() {
                                    "was cancelled"
                                } else {
                                    "panicked"
                                }
                            )
                            .into(),
                        )
                    });
                }
                Err(_) => {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = state.entries.get_mut(&id) {
                        entry.worker = Some(worker);
                    }
                    first.get_or_insert_with(|| {
                        Error::lifecycle("execution replacement producer did not settle")
                    });
                }
            }
        }
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for entry in state.entries.values_mut() {
                if entry.controller.is_none()
                    && entry.subordinate_cleanups.is_empty()
                    && entry.worker.is_none()
                {
                    if entry.row.status.is_pending() {
                        entry.row.status = ExecutionStatus::Interrupted;
                        changed = true;
                    }
                    if let Some(buffer) = &mut entry.buffer
                        && !buffer.closed
                    {
                        buffer.closed = true;
                        changed = true;
                    }
                }
            }
        }
        // Cancellation and asynchronous cleanup publish their own changes. A
        // no-op fence must not create a checkpoint on rejected history travel.
        if changed {
            self.notify();
        }
        first.map_or(Ok(()), Err)
    }

    pub async fn release_for_restore(&self) -> Result<(), Error> {
        let ids = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if state
                .entries
                .values()
                .any(|entry| entry.row.status_projection().is_pending())
            {
                return Err(Error::Busy);
            }
            state
                .entries
                .iter()
                .filter(|(_, entry)| {
                    entry.controller.is_some() || !entry.subordinate_cleanups.is_empty()
                })
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
        };
        for id in ids {
            self.cleanup_controller(id).await?;
        }
        Ok(())
    }

    pub fn restore(&self, rows: &[ExecutionSnapshot]) -> Result<(), Error> {
        Self::validate_rows(rows, &self.limits)?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.entries.values().any(|e| {
            e.row.status_projection().is_pending()
                || e.controller.is_some()
                || !e.subordinate_cleanups.is_empty()
        }) {
            return Err(Error::Busy);
        }
        for entry in state.entries.values_mut() {
            Self::refresh_revision(entry);
        }
        state.entries.clear();
        state.closed = false;
        for row in rows {
            let mut row = row.clone();
            let was_pending = row.status.is_pending();
            let delivery =
                row.delivery.unwrap_or(super::ExecutionDelivery {
                    exposed: row.output.as_ref().is_some_and(|output| {
                        output.end_cursor > output.start_cursor || was_pending
                    }),
                    released: row.output.as_ref().is_none_or(|output| {
                        output.end_cursor == output.start_cursor && !was_pending
                    }),
                });
            if row.status.is_pending() {
                row.status = ExecutionStatus::Interrupted;
                row.failure = None;
                row.diagnostic = Some(Error::lifecycle("execution interrupted").tool_diagnostic());
            }
            let mut buffer = None;
            if let Some(output) = &row.output {
                let mut restored = Buffer::restore(
                    output,
                    row.result.as_deref(),
                    self.limits.output_buffer_bytes,
                )?;
                restored.closed = true;
                buffer = Some(restored);
            }
            state.next_id = state
                .next_id
                .max(row.execution_id.0.checked_add(1).ok_or_else(|| {
                    crate::budget::reject(crate::LimitKind::Arithmetic, "execution id overflow")
                })?);
            let private = buffer.as_ref().is_some_and(Buffer::is_private);
            state.entries.insert(
                row.execution_id,
                Entry {
                    redaction: super::InvocationRedaction::default(),
                    admission_claimed: false,
                    row,
                    started: None,
                    cancellation: CancellationToken::new(),
                    buffer,
                    controller: None,
                    subordinate_cleanups: Vec::new(),
                    nonce: 0,
                    adopted: true,
                    exposed: delivery.exposed || was_pending,
                    released: private || (delivery.released && !was_pending),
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
        }
        drop(state);
        self.notify();
        Ok(())
    }
}
