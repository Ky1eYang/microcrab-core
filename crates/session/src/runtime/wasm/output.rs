//! Typed invocation result lifting for `microcrab:session/types@0.6.0`.
//! No guest pointer, JSON field or tool name is authority.

use super::{RuntimeState, microcrab::session0_6_0::types as abi};
use crate::{
    Error,
    runtime::execution::{
        ExecutionCapabilities, ExecutionController, FinalOutput, OutputOptions, ToolFailure,
        ToolFailureKind, ToolOutput,
    },
};
use async_trait::async_trait;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

#[allow(dead_code)]
pub(super) struct Entry {
    pub writer: crate::runtime::execution::OutputWriter,
    pub output: Option<crate::runtime::execution::BufferedOutput>,
    pub controller: Arc<Controller>,
    pub channels: Vec<String>,
    pub private_mime: Option<String>,
    pub cleanup: Option<(
        tokio::runtime::Handle,
        Arc<dyn crate::runtime::execution::process::ProcessControl>,
    )>,
    pub retained: std::collections::HashMap<u64, (Vec<String>, serde_json::Value)>,
    pub attached: bool,
}

impl Drop for Entry {
    fn drop(&mut self) {
        let Some((runtime, processes)) = self.cleanup.take() else {
            return;
        };
        let handles: Vec<_> = self.retained.keys().copied().collect();
        if handles.is_empty() {
            return;
        }
        runtime.spawn(async move {
            for id in handles {
                let handle =
                    microcrab_host_api::process::ProcessHandle(microcrab_host_api::HandleId(id));
                if processes.owns_process(handle)
                    && processes
                        .release_process(handle, CancellationToken::new())
                        .await
                        .is_err()
                {
                    tracing::warn!("Retained guest source cleanup failed");
                }
            }
        });
    }
}

pub(super) struct Controller {
    pub cancellation: CancellationToken,
    delegate: Mutex<Option<Arc<dyn ExecutionController>>>,
}

impl Controller {
    fn new() -> Self {
        Self {
            cancellation: CancellationToken::new(),
            delegate: Mutex::new(None),
        }
    }

    fn delegate(&self) -> Option<Arc<dyn ExecutionController>> {
        self.delegate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait]
impl ExecutionController for Controller {
    fn capabilities(&self) -> ExecutionCapabilities {
        self.delegate()
            .map_or_else(ExecutionCapabilities::default, |d| d.capabilities())
    }

    async fn write(&self, data: String, eof: bool, cancel: CancellationToken) -> Result<(), Error> {
        let delegate = self
            .delegate()
            .ok_or_else(|| Error::tool("execution does not support input"))?;
        delegate.write(data, eof, cancel).await
    }

    async fn cancel(&self, cancel: CancellationToken) -> Result<(), Error> {
        self.cancellation.cancel();
        if let Some(delegate) = self.delegate() {
            delegate.cancel(cancel).await?;
        }
        Ok(())
    }

    async fn release(&self, cancel: CancellationToken) -> Result<(), Error> {
        self.cancellation.cancel();
        if let Some(delegate) = self.delegate() {
            delegate.release(cancel).await?;
        }
        Ok(())
    }
}

// Session 0.5 Components can only return encoded images. Keep their exact ABI
// at the loader boundary and immediately adapt into the current result type.
#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
pub(super) struct LegacyMediaAttachment {
    #[component(name = "media-type")]
    media_type: String,
    data: Vec<u8>,
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(record)]
pub(super) struct LegacyFinalOutput {
    content: String,
    failure: Option<abi::ToolFailure>,
    attachments: Vec<LegacyMediaAttachment>,
}

#[derive(wasmtime::component::ComponentType, wasmtime::component::Lift)]
#[component(variant)]
pub(super) enum LegacyToolOutput {
    #[component(name = "final")]
    Final(LegacyFinalOutput),
    #[component(name = "process-job")]
    ProcessJob(abi::ProcessJob),
    #[component(name = "stream-job")]
    StreamJob(abi::StreamJob),
}

impl From<LegacyToolOutput> for abi::ToolOutput {
    fn from(output: LegacyToolOutput) -> Self {
        match output {
            LegacyToolOutput::Final(output) => Self::Final(abi::FinalOutput {
                content: output.content,
                failure: output.failure,
                attachments: output.attachments.into_iter().map(|attachment| abi::MediaAttachment {
                    attachment_type: abi::AttachmentType::Image,
                    media_type: attachment.media_type,
                    data: attachment.data,
                }).collect(),
            }),
            LegacyToolOutput::ProcessJob(job) => Self::ProcessJob(job),
            LegacyToolOutput::StreamJob(job) => Self::StreamJob(job),
        }
    }
}

pub(super) fn native_failure(value: abi::ToolFailure) -> Result<ToolFailure, Error> {
    let result = ToolFailure {
        kind: match value.kind {
            abi::FailureKind::Failed => ToolFailureKind::Failed,
            abi::FailureKind::Timeout => ToolFailureKind::Timeout,
            abi::FailureKind::Cancelled => ToolFailureKind::Cancelled,
        },
        code: value.code,
        message: value.message,
        retryable: value.retryable,
    };
    result.validate()?;
    Ok(result)
}

pub(super) struct Prepared {
    pub outcome: ToolOutput,
}

pub(super) fn attachment_type(value: abi::AttachmentType) -> microcrab_protocol::AttachmentType {
    use microcrab_protocol::AttachmentType;
    match value {
        abi::AttachmentType::Image => AttachmentType::Image,
        abi::AttachmentType::Audio => AttachmentType::Audio,
        abi::AttachmentType::Video => AttachmentType::Video,
        abi::AttachmentType::Binary => AttachmentType::Binary,
    }
}

pub(super) fn lift(
    state: &mut RuntimeState,
    value: Result<abi::ToolOutput, abi::ToolFailure>,
    framed: bool,
) -> Result<Prepared, Error> {
    match value {
        Err(failure) => Ok(Prepared {
            outcome: ToolOutput::failed(String::new(), native_failure(failure)?),
        }),
        Ok(abi::ToolOutput::Final(value)) => {
            let attachments = value
                .attachments
                .into_iter()
                .map(|attachment| {
                    let attachment = crate::runtime::execution::MediaAttachment {
                        attachment_type: attachment_type(attachment.attachment_type),
                        media_type: attachment.media_type,
                        data: attachment.data,
                    };
                    attachment.inspect()?;
                    Ok(attachment)
                })
                .collect::<Result<Vec<_>, Error>>()?;
            if !framed {
                crate::budget::check(
                    crate::LimitKind::ToolOutput,
                    value.content.len(),
                    state.max_output_bytes,
                )
                .map_err(|error| match error {
                    Error::Limit(limit) => Error::Limit(limit.with_label("WASM result bytes")),
                    error => error,
                })?;
            }
            Ok(Prepared {
                outcome: ToolOutput::Final(FinalOutput {
                    content: value.content,
                    failure: value.failure.map(native_failure).transpose()?,
                    attachments,
                }),
            })
        }
        Ok(abi::ToolOutput::ProcessJob(job)) => {
            if state.cancellation.is_cancelled() || state.epoch_cancellation.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let context = state
                .tool_context
                .clone()
                .filter(|ctx| ctx.subject.is_tool())
                .ok_or_else(|| Error::denied("ProcessJob requires an authorized tool invocation"))?;
            context
                .ensure_admitted(None)
                .map_err(|err| Error::denied(err.public_reason()))?;
            let runtime = state
                .runtime
                .clone()
                .ok_or_else(|| Error::tool("Runtime executor absent"))?;
            let handle = microcrab_host_api::process::ProcessHandle(microcrab_host_api::HandleId(
                job.process.id,
            ));
            let controller = Arc::new(Controller::new());
            if let Some(mime) = job.private_media_type {
                if job.process.pid.is_some()
                    || state.private_process_grants.remove(&job.process.id).as_deref()
                        != Some(mime.as_str())
                    || !context.processes.owns_private_process(handle)
                {
                    return Err(Error::denied(
                        "Private process job handle is foreign or ungranted",
                    ));
                }
                let (writer, output) = context.open_private_output(mime, controller.clone())?;
                let delegate = super::block_on_host(
                    &runtime,
                    context.attach_private_process_output(writer, handle),
                )?;
                *controller
                    .delegate
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(delegate);
                return Ok(Prepared {
                    outcome: ToolOutput::Buffered(output.with_initial_output(false)),
                });
            }
            if state.borrowed_processes.contains(&job.process.id)
                || state.process_grants.remove(&job.process.id).is_none()
                || !context.processes.owns_process(handle)
                || context.processes.process_pid(handle) != Some(job.process.pid)
            {
                return Err(Error::denied(
                    "Process job handle was not created by this invocation",
                ));
            }
            let channels = vec!["stdout".into(), "stderr".into()];
            let (writer, output) = context.open_output(
                OutputOptions {
                    channels: channels.clone(),
                },
                controller.clone(),
            )?;
            if job.truncated {
                writer.mark_truncated()?;
            }
            let delegate = super::block_on_host(
                &runtime,
                context.attach_process_job(
                    writer,
                    handle,
                    channels,
                    job.initial_stdout,
                    job.initial_stderr,
                    state.epoch_cancellation.clone(),
                ),
            )?;
            *controller
                .delegate
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(delegate);
            Ok(Prepared {
                outcome: ToolOutput::Buffered(output.with_initial_output(job.include_initial)),
            })
        }
        Ok(abi::ToolOutput::StreamJob(_)) => Err(Error::tool(
            "stream-job requires long-lived concurrent store",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(code: &str, message: impl Into<String>) -> abi::ToolFailure {
        abi::ToolFailure {
            kind: abi::FailureKind::Failed,
            code: code.into(),
            message: message.into(),
            retryable: false,
        }
    }

    fn png() -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        bytes.resize(128 * 1024, 0);
        bytes
    }

    fn final_media(
        attachments: Vec<abi::MediaAttachment>,
    ) -> Result<abi::ToolOutput, abi::ToolFailure> {
        Ok(abi::ToolOutput::Final(abi::FinalOutput {
            content: String::new(),
            failure: None,
            attachments,
        }))
    }

    #[test]
    fn final_media_preserves_bytes_independently_of_text_output_cap() {
        let mut state = super::super::tests::runtime_state(true);
        state.max_output_bytes = 1;
        let bytes = png();
        let prepared = lift(
            &mut state,
            final_media(vec![abi::MediaAttachment {
                attachment_type: abi::AttachmentType::Image,
                media_type: "image/png".into(),
                data: bytes.clone(),
            }]),
            false,
        )
        .unwrap();
        let ToolOutput::Final(output) = prepared.outcome else {
            panic!("media must remain Final")
        };
        assert_eq!(output.attachments[0].data, bytes);
        assert!(output.content.is_empty());
    }

    #[test]
    fn final_media_uses_actual_type_and_validates_format() {
        let mut state = super::super::tests::runtime_state(true);
        let attachments = [
            (abi::AttachmentType::Image, "image/png", png()),
            (abi::AttachmentType::Audio, "audio/mpeg", b"audio".to_vec()),
            (abi::AttachmentType::Video, "video/mp4", b"video".to_vec()),
            (abi::AttachmentType::Binary, "application/octet-stream", vec![0, 255]),
        ];
        let prepared = lift(&mut state, final_media(attachments.iter().map(|(kind, mime, bytes)| {
            abi::MediaAttachment {
                attachment_type: *kind,
                media_type: (*mime).into(),
                data: bytes.clone(),
            }
        }).collect()), false).unwrap();
        let ToolOutput::Final(output) = prepared.outcome else {
            panic!("media must remain Final")
        };
        assert_eq!(output.attachments.len(), attachments.len());
        for (actual, (_, mime, bytes)) in output.attachments.iter().zip(&attachments) {
            assert_eq!(actual.media_type, *mime);
            assert_eq!(&actual.data, bytes);
        }
        assert!(lift(&mut state, final_media(vec![abi::MediaAttachment {
            attachment_type: abi::AttachmentType::Image,
            media_type: "image/jpeg".into(),
            data: png(),
        }]), false).is_err());
    }

    #[test]
    fn typed_tool_failure_preserves_startup_timeout_and_retryability() {
        let reported = abi::ToolFailure {
            kind: abi::FailureKind::Timeout,
            code: "startup_timeout".into(),
            message: "Tool initialization exceeded its own deadline".into(),
            retryable: true,
        };
        let native = native_failure(reported).unwrap();
        assert_eq!(native.kind, ToolFailureKind::Timeout);
        assert_eq!(native.code, "startup_timeout");
        assert!(native.retryable);
    }

    #[test]
    fn guest_failure_bounds_are_validated_before_native_adoption() {
        let mut reported = failure("custom_code", "retained output is still meaningful");
        reported.code = "x".repeat(129);
        assert!(native_failure(reported).is_err());
        let reported = failure("custom_code", "x".repeat(4097));
        assert!(native_failure(reported).is_err());
        let reported = failure("custom_code", "x".repeat(4096));
        assert!(native_failure(reported).is_ok());
    }
}
