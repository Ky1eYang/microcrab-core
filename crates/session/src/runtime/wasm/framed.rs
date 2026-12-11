//! Bounded carriage of the arguments and ordinary result of one guest task.

#[cfg(test)]
mod tests;

use super::{AbiToolFailure, AbiToolOutput, RuntimeState, microcrab::session::types as abi};
use crate::{Error, LimitKind};
use microcrab_agent_wit::{FRAMED_INVOKE_INTERFACE_NAME, TOOL_CONTENT_INTERFACE_NAME};
use wasmtime::component::{
    Accessor, ComponentType, GuestTaskId, Instance, Lift, Linker, Lower, Resource, ResourceType,
    TypedFunc, WasmList,
    types::{Component as ComponentTypeInfo, ComponentItem},
};
use wasmtime::{AsContextMut, Engine, Store, StoreContextMut};

const FRAME_BYTES: usize = 64 * 1024;
// The borrow exists only for the foreground export. The task check is also
// required because jobs and later calls can execute in the same store.
const CALL_REP: u32 = 0;

pub(super) enum Invocation {}

#[derive(ComponentType, Lower, Clone, Copy)]
#[component(enum)]
#[repr(u8)]
enum TransferError {
    #[component(name = "unavailable")]
    Unavailable,
    #[component(name = "invalid")]
    Invalid,
    #[component(name = "limit")]
    Limit,
    #[component(name = "cancelled")]
    Cancelled,
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct Attachment {
    #[component(name = "attachment-type")]
    attachment_type: abi::AttachmentType,
    #[component(name = "media-type")]
    media_type: String,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
enum Piece {
    #[component(name = "text")]
    Text(WasmList<u8>),
    #[component(name = "begin-attachment")]
    BeginAttachment(Attachment),
    #[component(name = "attachment-bytes")]
    AttachmentBytes(WasmList<u8>),
    #[component(name = "end-attachment")]
    EndAttachment,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
pub(super) enum Completion {
    #[component(name = "final")]
    Final(Option<AbiToolFailure>),
    #[component(name = "process-job")]
    ProcessJob(abi::ProcessJob),
    #[component(name = "stream-job")]
    StreamJob(abi::StreamJob),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FramedInterfaces {
    pub(super) tool_content: String,
    pub(super) framed_invoke: String,
}

type GuestResult = Result<Completion, AbiToolFailure>;
pub(super) type Invoke = TypedFunc<(String, Resource<Invocation>), (GuestResult,)>;

pub(super) fn discover(
    component: &ComponentTypeInfo,
    engine: &Engine,
) -> Result<Option<FramedInterfaces>, Error> {
    let tool_content = super::find_unique_agent_interface(
        component.imports(engine).map(|(name, _)| name),
        TOOL_CONTENT_INTERFACE_NAME,
        "import",
    )?;
    let framed_invoke = super::find_unique_agent_interface(
        component.exports(engine).map(|(name, _)| name),
        FRAMED_INVOKE_INTERFACE_NAME,
        "export",
    )?;
    match (tool_content, framed_invoke) {
        (None, None) => Ok(None),
        (Some(tool_content), Some(framed_invoke)) => {
            let input = component.get_import(engine, &tool_content);
            let output = component.get_export(engine, &framed_invoke);
            if let (
                Some(input),
                Some(output),
            ) = (input, output)
                && let (
                    ComponentItem::ComponentInstance(_),
                    ComponentItem::ComponentInstance(interface),
                ) = (input.ty, output.ty)
                && let Some(export) = interface.get_export(engine, "invoke-framed")
                && let ComponentItem::ComponentFunc(function) = export.ty
                && function.async_()
            {
                return Ok(Some(FramedInterfaces {
                    tool_content,
                    framed_invoke,
                }));
            }
            Err(Error::wasm("invalid framed Agent tool content interfaces"))
        }
        _ => Err(Error::wasm(
            "framed Agent tool content requires the import and export pair",
        )),
    }
}

pub(super) fn bind(
    store: &mut Store<RuntimeState>,
    instance: &Instance,
    framed_invoke_interface: &str,
) -> wasmtime::Result<Invoke> {
    let interface = instance
        .get_export_index(&mut *store, None, framed_invoke_interface)
        .ok_or_else(|| {
            wasmtime::Error::msg(format!(
                "missing framed Agent interface {framed_invoke_interface}"
            ))
        })?;
    let export = instance
        .get_export_index(&mut *store, Some(&interface), "invoke-framed")
        .ok_or_else(|| wasmtime::Error::msg("missing invoke-framed export"))?;
    instance.get_typed_func(store, export)
}

pub(super) fn link(
    linker: &mut Linker<RuntimeState>,
    tool_content_interface: &str,
) -> wasmtime::Result<()> {
    let mut interface = linker.instance(tool_content_interface)?;
    interface.resource("invocation", ResourceType::host::<Invocation>(), |_, _| {
        Ok(())
    })?;
    interface.func_wrap("read-arguments", read_arguments)?;
    interface.func_wrap("write-result", write_result)?;
    Ok(())
}

pub(super) async fn invoke(
    func: Invoke,
    accessor: &Accessor<RuntimeState>,
    name: String,
    arguments: String,
    limit: usize,
) -> wasmtime::Result<GuestResult> {
    let call = accessor.with(|mut access| {
        let call = func.start_call_concurrent(
            access.as_context_mut(),
            (name, Resource::new_borrow(CALL_REP)),
        )?;
        access.data_mut().framed_content = Some(Content {
            task: call.task(),
            arguments,
            offset: 0,
            observed_eof: false,
            output: StagedResult::new(limit),
        });
        Ok::<_, wasmtime::Error>(call)
    })?;
    let (result,) = func.finish_call_concurrent(accessor, call).await?;
    Ok(result)
}

pub(super) struct Content {
    task: GuestTaskId,
    arguments: String,
    offset: usize,
    observed_eof: bool,
    output: StagedResult,
}

impl Content {
    pub(super) fn finish(
        self,
        result: GuestResult,
    ) -> Result<Result<AbiToolOutput, AbiToolFailure>, Error> {
        if let Some(fault) = self.output.fault {
            return Err(fault);
        }
        match result {
            Err(failure) if !self.output.started() => Ok(Err(failure)),
            Ok(completion) if self.observed_eof => {
                let output = match completion {
                    Completion::Final(failure) => {
                        AbiToolOutput::Final(self.output.finish(failure)?)
                    }
                    Completion::ProcessJob(job) if !self.output.started() => {
                        AbiToolOutput::ProcessJob(job)
                    }
                    Completion::StreamJob(job) if !self.output.started() => {
                        AbiToolOutput::StreamJob(job)
                    }
                    _ => {
                        return Err(Error::tool(
                            "framed Agent returned a Job after writing a final result",
                        ));
                    }
                };
                Ok(Ok(output))
            }
            Err(_) => Err(Error::tool(
                "framed Agent returned an error after writing a final result",
            )),
            Ok(_) => Err(Error::tool("framed Agent left tool arguments unread")),
        }
    }
}

fn authorize(
    store: &mut StoreContextMut<'_, RuntimeState>,
    resource: Resource<Invocation>,
) -> Result<(), TransferError> {
    let task = store
        .async_call_stack()
        .map_err(|_| TransferError::Unavailable)?
        .next();
    let state = store.data();
    let content = state
        .framed_content
        .as_ref()
        .ok_or(TransferError::Unavailable)?;
    if resource.rep() != CALL_REP || task != Some(content.task) {
        return Err(TransferError::Unavailable);
    }
    if state.cancellation.is_cancelled() || state.epoch_cancellation.is_cancelled() {
        return Err(TransferError::Cancelled);
    }
    if std::time::Instant::now() >= state.deadline {
        return Err(TransferError::Unavailable);
    }
    Ok(())
}

fn read_arguments(
    mut store: StoreContextMut<'_, RuntimeState>,
    (resource, max_bytes): (Resource<Invocation>, u32),
) -> wasmtime::Result<(Result<Vec<u8>, TransferError>,)> {
    if let Err(error) = authorize(&mut store, resource) {
        return Ok((Err(error),));
    }
    let content = store
        .data_mut()
        .framed_content
        .as_mut()
        .expect("authorized live content");
    let max_bytes = max_bytes as usize;
    if max_bytes == 0 || max_bytes > FRAME_BYTES {
        return Ok((Err(content
            .output
            .reject(Error::tool("invalid framed tool argument pull size"))),));
    }
    if content.output.fault.is_some() {
        return Ok((Err(TransferError::Invalid),));
    }
    let end = content.offset + max_bytes.min(content.arguments.len() - content.offset);
    let bytes = content.arguments.as_bytes()[content.offset..end].to_vec();
    content.offset = end;
    content.observed_eof |= bytes.is_empty();
    Ok((Ok(bytes),))
}

fn write_result(
    mut store: StoreContextMut<'_, RuntimeState>,
    (resource, piece): (Resource<Invocation>, Piece),
) -> wasmtime::Result<(Result<(), TransferError>,)> {
    if let Err(error) = authorize(&mut store, resource) {
        return Ok((Err(error),));
    }
    // Never copy a guest list until its actual length passes the frame limit.
    let bytes = match &piece {
        Piece::Text(bytes) | Piece::AttachmentBytes(bytes)
            if (1..=FRAME_BYTES).contains(&bytes.len()) =>
        {
            Some(bytes.as_le_slice(&store).to_vec())
        }
        _ => None,
    };
    let content = store
        .data_mut()
        .framed_content
        .as_mut()
        .expect("authorized live content");
    if content.output.fault.is_some() {
        return Ok((Err(TransferError::Invalid),));
    }
    let result = match (piece, bytes) {
        (Piece::Text(_), Some(bytes)) => content.output.text(&bytes),
        (Piece::BeginAttachment(metadata), _) => content.output.begin_attachment(metadata),
        (Piece::AttachmentBytes(_), Some(bytes)) => content.output.attachment_bytes(&bytes),
        (Piece::EndAttachment, _) => content.output.end_attachment(),
        _ => Err(Error::tool("invalid framed tool result chunk length")),
    };
    Ok((result.map_err(|error| content.output.reject(error)),))
}

pub(super) fn output_error(error: Error, known_write_committed: bool) -> Error {
    use crate::observation::diagnostics::{DiagnosticPhase, EffectKnowledge};
    if !known_write_committed && !matches!(&error, Error::Io(_)) {
        return error;
    }
    let mut diagnostic = error.tool_diagnostic();
    diagnostic.phase = DiagnosticPhase::OutputValidation;
    if known_write_committed {
        diagnostic.effects = EffectKnowledge::Committed;
    }
    Error::diagnostic(diagnostic)
}

fn check_staging(required: usize, limit: usize) -> Result<(), Error> {
    crate::budget::check(LimitKind::ToolOutput, required, limit).map_err(|error| match error {
        Error::Limit(limit) => Error::Limit(limit.with_label("framed WASM result staging bytes")),
        error => error,
    })
}

fn reserve_staging<T>(
    buffer: &mut Vec<T>,
    extra: usize,
    bytes: &mut usize,
    limit: usize,
) -> Result<(), Error> {
    let needed = buffer.len().saturating_add(extra);
    let current = buffer.capacity();
    if needed <= current {
        return Ok(());
    }
    let unit = std::mem::size_of::<T>();
    let additional = needed.saturating_sub(current).saturating_mul(unit);
    check_staging(bytes.saturating_add(additional), limit)?;
    let available = limit - *bytes;
    let target = needed
        .max(
            current
                .saturating_mul(2)
                .min(needed.saturating_add(FRAME_BYTES / unit)),
        )
        .min(current + available / unit);
    buffer
        .try_reserve_exact(target - buffer.len())
        .map_err(|error| {
            std::io::Error::other(format!(
                "framed WASM result staging allocation failed: {error}"
            ))
        })?;
    let additional = (buffer.capacity() - current).saturating_mul(unit);
    *bytes = bytes.saturating_add(additional);
    check_staging(*bytes, limit)
}

struct StagedResult {
    text: Vec<u8>,
    attachments: Vec<abi::MediaAttachment>,
    current: Option<abi::MediaAttachment>,
    bytes: usize,
    limit: usize,
    fault: Option<Error>,
}

impl StagedResult {
    fn new(limit: usize) -> Self {
        Self {
            text: Vec::new(),
            attachments: Vec::new(),
            current: None,
            bytes: 0,
            limit,
            fault: None,
        }
    }

    fn started(&self) -> bool {
        !self.text.is_empty() || self.current.is_some() || !self.attachments.is_empty()
    }

    fn reject(&mut self, error: Error) -> TransferError {
        let status = match error {
            Error::Limit(_) => TransferError::Limit,
            Error::Io(_) => TransferError::Unavailable,
            _ => TransferError::Invalid,
        };
        self.fault = Some(error);
        status
    }

    fn text(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.current.is_some() || !self.attachments.is_empty() {
            return Err(Error::tool(
                "framed tool result text must precede attachments",
            ));
        }
        reserve_staging(&mut self.text, bytes.len(), &mut self.bytes, self.limit)?;
        self.text.extend_from_slice(bytes);
        Ok(())
    }

    fn begin_attachment(&mut self, metadata: Attachment) -> Result<(), Error> {
        if self.current.is_some() {
            return Err(Error::tool(
                "framed tool attachment must end before another begins",
            ));
        }
        crate::admission::image::validate_attachment_mime(
            super::output::attachment_type(metadata.attachment_type),
            &metadata.media_type,
        )?;
        let next = self.bytes.saturating_add(metadata.media_type.capacity());
        check_staging(next, self.limit)?;
        self.bytes = next;
        reserve_staging(&mut self.attachments, 1, &mut self.bytes, self.limit)?;
        self.current = Some(abi::MediaAttachment {
            attachment_type: metadata.attachment_type,
            media_type: metadata.media_type,
            data: Vec::new(),
        });
        Ok(())
    }

    fn attachment_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let attachment = self.current.as_mut().ok_or_else(|| {
            Error::tool("framed tool result attachment bytes require an open attachment")
        })?;
        reserve_staging(
            &mut attachment.data,
            bytes.len(),
            &mut self.bytes,
            self.limit,
        )?;
        attachment.data.extend_from_slice(bytes);
        Ok(())
    }

    fn end_attachment(&mut self) -> Result<(), Error> {
        let attachment = self
            .current
            .take()
            .ok_or_else(|| Error::tool("framed tool result has no attachment to end"))?;
        self.attachments.push(attachment);
        Ok(())
    }

    fn finish(self, failure: Option<AbiToolFailure>) -> Result<abi::FinalOutput, Error> {
        if self.current.is_some() {
            return Err(Error::tool(
                "framed tool result left an attachment incomplete",
            ));
        }
        let content = String::from_utf8(self.text)
            .map_err(|_| Error::tool("framed tool result text is not UTF-8"))?;
        Ok(abi::FinalOutput {
            content,
            failure,
            attachments: self.attachments,
        })
    }
}
