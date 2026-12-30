//! Execution output streaming, private capture buffers, redaction, receipts and paging.
use super::{
    BufferedOutput, ExecutionController, ExecutionId, ExecutionStatus, OutputOptions, OutputPage,
    OutputWriter, ToolFailure, ToolFailureKind,
    buffer::{Buffer, CHUNK_BYTES, PageBuilder, validate_page_budget},
    registry::{Entry, ExecutionRegistry},
};
use crate::Error;
use std::sync::Arc;

impl ExecutionRegistry {
    pub fn open_output(
        self: &Arc<Self>,
        id: ExecutionId,
        options: OutputOptions,
        controller: Arc<dyn ExecutionController>,
    ) -> Result<(OutputWriter, BufferedOutput), Error> {
        self.open_output_with_kind(id, options, controller, None)
    }

    pub(crate) fn open_private_output(
        self: &Arc<Self>,
        id: ExecutionId,
        media_type: String,
        controller: Arc<dyn ExecutionController>,
    ) -> Result<(OutputWriter, BufferedOutput), Error> {
        self.open_output_with_kind(id, OutputOptions::default(), controller, Some(media_type))
    }

    fn open_output_with_kind(
        self: &Arc<Self>,
        id: ExecutionId,
        options: OutputOptions,
        controller: Arc<dyn ExecutionController>,
        private_mime: Option<String>,
    ) -> Result<(OutputWriter, BufferedOutput), Error> {
        let redaction = self.redaction(id)?;
        if options
            .channels
            .iter()
            .any(|channel| redaction.redact_text(channel) != *channel)
        {
            return Err(Error::tool("output channel contains a secret"));
        }
        let mut buffer = Buffer::new(options, self.limits.output_buffer_bytes)?;
        buffer.install_redaction(redaction);
        if let Some(media_type) = private_mime {
            let permit = self
                .private_allocations
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    crate::budget::reject(
                        crate::LimitKind::ToolOutput,
                        "private capture allocation limit reached",
                    )
                })?;
            buffer.install_private(media_type, permit)?;
        }
        let capabilities = controller.capabilities();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err(Error::Closed);
        }
        if state.buffers_used() >= self.limits.max_execution_buffers {
            let mut diagnostic = crate::observation::diagnostics::ToolDiagnostic::new(
                crate::observation::diagnostics::DiagnosticCode::OutputLimit,
                crate::observation::diagnostics::DiagnosticLayer::Runtime,
                crate::observation::diagnostics::DiagnosticPhase::OutputValidation,
            );
            diagnostic.limit_owner =
                Some(crate::observation::diagnostics::LimitOwner::ExecutionBuffers);
            return Err(Error::diagnostic(diagnostic));
        }
        let entry = state
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::tool("output requires an admitted execution"))?;
        if entry.buffer.is_some()
            || entry.controller.is_some()
            || entry.cleanup.is_some()
            || !entry.row.status_projection().is_pending()
        {
            return Err(Error::tool("execution already has output or is terminal"));
        }
        entry.buffer = Some(buffer);
        entry.row.capabilities = capabilities;
        entry.controller = Some(controller);
        let nonce = entry.nonce;
        drop(state);
        self.notify();
        Ok((
            OutputWriter::new(self, id, nonce),
            BufferedOutput {
                registry: self.clone(),
                id,
                nonce,
                adopted: false,
                include_output: false,
            },
        ))
    }

    pub(crate) fn install_redaction(
        &self,
        id: ExecutionId,
        redaction: super::InvocationRedaction,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get_mut(&id).ok_or(Error::Closed)?;
        if entry.buffer.is_some() || entry.worker.is_some() {
            return Err(Error::tool(
                "execution redaction must be installed before dispatch",
            ));
        }
        entry.redaction = redaction;
        Ok(())
    }

    pub(crate) fn merge_redaction(
        &self,
        id: ExecutionId,
        source: &super::InvocationRedaction,
    ) -> Result<(), Error> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get(&id).ok_or(Error::Closed)?;
        entry.redaction.merge(source)
    }

    pub(super) fn redaction(&self, id: ExecutionId) -> Result<super::InvocationRedaction, Error> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(state
            .entries
            .get(&id)
            .ok_or(Error::Closed)?
            .redaction
            .clone())
    }

    pub(super) fn append(
        &self,
        id: ExecutionId,
        nonce: u64,
        channel: Option<&str>,
        content: &str,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .filter(|e| e.nonce == nonce)
            .ok_or_else(|| Error::tool("stale output writer"))?;
        if entry.buffer.is_none() {
            return Err(Error::tool("execution has no output"));
        }
        let is_secret_capture = entry
            .capture
            .as_ref()
            .is_some_and(|capture| capture.spec.is_secret());
        if let Some(capture) = &mut entry.capture {
            capture.append_stream_chunk(channel, content);
        }
        // Never store unredacted streaming secret bytes inside `entry.buffer`
        // (which is readable and persisted by `recovery_snapshot()`).
        if !is_secret_capture {
            entry
                .buffer
                .as_mut()
                .expect("checked buffer.is_some()")
                .append(channel, content)?;
        }
        drop(state);
        self.notify();
        Ok(())
    }

    pub(super) fn append_private(
        &self,
        id: ExecutionId,
        nonce: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state
            .entries
            .get_mut(&id)
            .filter(|entry| entry.nonce == nonce)
            .and_then(|entry| entry.buffer.as_mut())
            .ok_or_else(|| Error::tool("stale private output writer"))?
            .append_private(bytes)?;
        drop(state);
        self.notify();
        Ok(())
    }

    /// Take a shared immutable backing while proving the exact execution and
    /// channel are still owned. The caller receives no borrow of the registry.
    pub(crate) fn private_output(
        &self,
        id: ExecutionId,
        session_id: &str,
        channel: &str,
        expected_mime: &str,
    ) -> Result<super::PrivateOutputLease, Error> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed {
            return Err(Error::Closed);
        }
        let entry = state
            .entries
            .get(&id)
            .filter(|entry| entry.row.session_id == session_id && entry.exposed)
            .ok_or_else(|| Error::tool("private output execution is not owned or exposed"))?;
        if entry.released || entry.row.status_projection().status != ExecutionStatus::Succeeded {
            return Err(Error::tool(
                "job redirect requires a successful terminal, unreleased execution",
            ));
        }
        entry
            .buffer
            .as_ref()
            .ok_or_else(|| Error::tool("execution has no retained private output"))?
            .private_output(channel, expected_mime)
    }

    pub(super) fn mark_truncated(&self, id: ExecutionId, nonce: u64) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .filter(|e| e.nonce == nonce)
            .ok_or_else(|| Error::tool("stale output writer"))?;
        entry
            .buffer
            .as_mut()
            .ok_or_else(|| Error::tool("execution has no output"))?
            .mark_truncated()?;
        drop(state);
        self.notify();
        Ok(())
    }

    pub(super) fn confirm_cancelled(&self, id: ExecutionId, nonce: u64) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .filter(|e| e.nonce == nonce)
            .ok_or_else(|| Error::tool("stale output writer"))?;
        if !entry.row.status_projection().is_pending() {
            return Ok(());
        }
        if let Some(buffer) = &mut entry.buffer {
            buffer.flush_redaction()?;
            buffer.closed = true;
        }
        entry.row.status = ExecutionStatus::Cancelled;
        entry.row.failure = None;
        entry.row.elapsed_ms = entry
            .started
            .map(|t| t.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
        drop(state);
        self.notify();
        Ok(())
    }

    pub(super) fn interrupt_producer(
        &self,
        id: ExecutionId,
        nonce: u64,
        _message: String,
        diagnostic: Option<crate::observation::diagnostics::ToolDiagnostic>,
    ) -> Result<(), Error> {
        use crate::observation::diagnostics::{
            DiagnosticCode, DiagnosticLayer, DiagnosticPhase, ToolDiagnostic,
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .filter(|e| e.nonce == nonce)
            .ok_or_else(|| Error::tool("stale output writer"))?;
        let buffer = entry
            .buffer
            .as_mut()
            .ok_or_else(|| Error::tool("execution has no output"))?;
        if buffer.closed {
            return Ok(());
        }
        buffer.flush_redaction()?;
        buffer.closed = true;
        entry.row.status = ExecutionStatus::Interrupted;
        entry.row.failure = None;
        entry.row.diagnostic = Some(diagnostic.map_or_else(
            || {
                ToolDiagnostic::new(
                    DiagnosticCode::ToolFailed,
                    DiagnosticLayer::Runtime,
                    DiagnosticPhase::Unknown,
                )
            },
            |diagnostic| entry.redaction.redact_diagnostic(diagnostic),
        ));
        entry.row.elapsed_ms = entry
            .started
            .map(|t| t.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
        drop(state);
        tracing::debug!(execution_id = id.0, "execution producer interrupted");
        self.notify();
        Ok(())
    }

    pub(super) fn finish_producer(
        &self,
        id: ExecutionId,
        nonce: u64,
        outcome: Result<(), ToolFailure>,
        diagnostic: Option<crate::observation::diagnostics::ToolDiagnostic>,
    ) -> Result<(), Error> {
        if let Err(failure) = &outcome {
            failure.validate()?;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .filter(|e| e.nonce == nonce)
            .ok_or_else(|| Error::tool("stale output writer"))?;
        let is_secret_capture = entry
            .capture
            .as_ref()
            .is_some_and(|capture| capture.spec.is_secret());
        if is_secret_capture
            && outcome.is_err()
            && let Some(capture) = &mut entry.capture
        {
            capture.wipe_buf();
        }
        let outcome = match outcome {
            Ok(()) => Ok(()),
            Err(failure) => {
                let mut redacted = failure.redacted(&entry.redaction)?;
                if is_secret_capture {
                    redacted.message =
                        "tool failed; output suppressed by _into secret capture".into();
                }
                Err(redacted)
            }
        };
        let buffer = entry
            .buffer
            .as_mut()
            .ok_or_else(|| Error::tool("execution has no output"))?;
        if buffer.closed {
            return Ok(());
        }
        buffer.flush_redaction()?;
        buffer.closed = true;
        entry.row.status = match &outcome {
            Ok(()) => ExecutionStatus::Succeeded,
            Err(failure) if failure.kind == ToolFailureKind::Cancelled => {
                ExecutionStatus::Cancelled
            }
            Err(_) => ExecutionStatus::Failed,
        };
        entry.row.failure = outcome.err();
        entry.row.diagnostic = diagnostic.map(|cause| entry.redaction.redact_diagnostic(cause));
        entry.row.elapsed_ms = entry
            .started
            .map(|t| t.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
        drop(state);
        self.notify();
        Ok(())
    }

    pub fn receipt(&self, id: ExecutionId, include_output: bool) -> Result<String, Error> {
        let capabilities = self.get(id)?.capabilities;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::tool("unknown execution handle"))?;
        self.receipt_from_entry(id, entry, include_output, capabilities)
    }

    pub(super) fn receipt_from_entry(
        &self,
        id: ExecutionId,
        entry: &mut Entry,
        include_output: bool,
        capabilities: super::ExecutionCapabilities,
    ) -> Result<String, Error> {
        let mut row = entry.row.metadata();
        row.output = entry.buffer.as_ref().map(Buffer::metadata);
        let mut receipt = serde_json::json!({"id":format!("{}/{}",row.session_id,id.0),"execution_id":id,"session_id":row.session_id,"tool":row.tool,"status":row.status,"capabilities":capabilities,"output":row.output,"failure":row.failure});
        if let Some(child) = &entry.row.delegate_child {
            receipt["delegate_child"] = serde_json::to_value(child)?;
        }
        if let Some(capture) = &entry.capture {
            receipt["capture"] = serde_json::to_value(capture.metadata())?;
        }
        if include_output
            && entry.capture.is_none()
            && !entry.buffer.as_ref().is_some_and(Buffer::is_private)
        {
            let overhead = serde_json::to_vec(&receipt)?.len();
            let budget = self
                .limits
                .max_tool_output_bytes
                .saturating_sub(overhead + 32);
            let revision = Self::refresh_revision(entry);
            let page = if let Some(buffer) = &entry.buffer {
                buffer.page(id, 0, budget, revision)?
            } else {
                page_final(entry, id, 0, budget, revision, None)?
            };
            receipt["initial"] = serde_json::to_value(page)?;
        }
        let text = serde_json::to_string(&receipt)?;
        crate::budget::check(
            crate::LimitKind::ToolOutput,
            text.len(),
            self.limits.max_tool_output_bytes,
        )?;
        Ok(text)
    }

    pub fn read(&self, id: ExecutionId, cursor: u64, maximum: usize) -> Result<OutputPage, Error> {
        self.read_capped(id, cursor, maximum, None)
    }

    pub(crate) fn read_capped(
        &self,
        id: ExecutionId,
        cursor: u64,
        maximum: usize,
        content_limit: Option<usize>,
    ) -> Result<OutputPage, Error> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .entries
            .get_mut(&id)
            .ok_or_else(|| Error::tool("unknown execution handle"))?;
        if let Some(capture) = &entry.capture
            && capture.spec.is_secret()
        {
            return Err(Error::Denied(
                format!(
                    "output is sealed by _into {}; inspect capture.committed_bytes via job status/wait",
                    capture.spec.placeholder()
                )
                .into(),
            ));
        }
        let revision = Self::refresh_revision(entry);
        if let Some(buffer) = &entry.buffer {
            buffer.page_capped(id, cursor, maximum, revision, content_limit)
        } else {
            page_final(entry, id, cursor, maximum, revision, content_limit)
        }
    }
}

/// Final results are immutable retained text. The page budget only bounds this read.
fn page_final(
    entry: &Entry,
    id: ExecutionId,
    cursor: u64,
    maximum: usize,
    revision: u64,
    content_limit: Option<usize>,
) -> Result<OutputPage, Error> {
    validate_page_budget(maximum)?;
    let source = entry.row.result.as_deref().unwrap_or_default();
    if cursor > source.len() as u64 {
        return Err(Error::tool("output cursor exceeds produced bytes"));
    }
    let mut offset = cursor as usize;
    if !source.is_char_boundary(offset) {
        return Err(Error::tool("output cursor must be a UTF-8 boundary"));
    }
    let mut page = PageBuilder::new(
        OutputPage {
            execution_id: id,
            chunks: Vec::new(),
            cursor,
            next_cursor: cursor,
            start_cursor: 0,
            end_cursor: source.len() as u64,
            closed: !entry.row.status_projection().is_pending(),
            revision,
            private_stdout: None,
        },
        maximum,
    )?;
    let mut remaining = content_limit.unwrap_or(usize::MAX);
    while offset < source.len() && remaining > 0 {
        let mut end = source
            .len()
            .min(offset.saturating_add(CHUNK_BYTES.min(maximum).min(remaining)));
        while !source.is_char_boundary(end) {
            end -= 1;
        }
        let written = page.push(None, &source[offset..end])?;
        if written == 0 || written < end - offset {
            break;
        }
        offset += written;
        remaining -= written;
    }
    Ok(page.finish())
}
