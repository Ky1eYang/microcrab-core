//! Protobuf `HostFrame` shared by the WebSocket relay and the gRPC carrier.
//! Routing fields and chunk bytes are protobuf. Nested contracts that already
//! have one serde schema travel as that JSON, unchanged between carriers.
use crate::{
    BindingScope, BridgeDiagnostic, ErrorCode, HostCause, HostDescriptor, HostRequest,
    MAX_CHUNK_BYTES, MAX_FRAME_BYTES, NativeControlFeatures, OperationReceipt, WebTransportFeatures,
    WireError, HostFrame,
};
mod file_read;
use microcrab_host_api::{HandleId, process::ProcessHandle};
use prost::Message;

#[allow(clippy::all, clippy::pedantic, clippy::nursery)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/microcrab.host.v1.rs"));
}

#[cfg(feature = "grpc")]
pub use pb::host_bridge_client::HostBridgeClient;
#[cfg(feature = "grpc")]
pub use pb::host_bridge_server::{HostBridge, HostBridgeServer};

fn invalid(message: impl Into<String>) -> WireError {
    WireError::new(ErrorCode::InvalidRequest, message)
}

fn json_bytes(value: &impl serde::Serialize) -> Result<Vec<u8>, WireError> {
    serde_json::to_vec(value).map_err(|_| invalid("cannot encode Host frame JSON"))
}

fn json_from_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, WireError> {
    serde_json::from_slice(bytes).map_err(|error| {
        invalid(format!(
            "Host frame JSON: {}",
            microcrab_protocol::diagnostic::json_reason(&error)
        ))
    })
}

fn code_name(code: &ErrorCode) -> Result<String, WireError> {
    match serde_json::to_value(code).map_err(|_| invalid("cannot encode Host error code"))? {
        serde_json::Value::String(name) => Ok(name),
        _ => Err(invalid("Host error code encoding is not a string")),
    }
}

fn code_from_name(name: &str) -> Result<ErrorCode, WireError> {
    serde_json::from_value(serde_json::Value::String(name.into())).map_err(|_| {
        invalid(format!(
            "unknown Host error code; received name is {} bytes; expected an ErrorCode variant",
            name.len()
        ))
    })
}

fn cause_name(cause: HostCause) -> Result<String, WireError> {
    match serde_json::to_value(cause).map_err(|_| invalid("cannot encode Host cause"))? {
        serde_json::Value::String(name) => Ok(name),
        _ => Err(invalid("Host cause encoding is not a string")),
    }
}

fn cause_from_name(name: &str) -> Result<HostCause, WireError> {
    serde_json::from_value(serde_json::Value::String(name.into())).map_err(|_| {
        invalid(format!(
            "unknown Host cause; received name is {} bytes; expected a HostCause variant",
            name.len()
        ))
    })
}

fn proto_error(error: &WireError) -> Result<pb::WireError, WireError> {
    Ok(pb::WireError {
        code: code_name(&error.code)?,
        message: error.message.clone(),
        cause: error.cause.map(cause_name).transpose()?,
    })
}

fn rust_error(error: pb::WireError) -> Result<WireError, WireError> {
    Ok(WireError {
        code: code_from_name(&error.code)?,
        message: microcrab_protocol::diagnostic::sanitize(&error.message, 4096),
        cause: error.cause.as_deref().map(cause_from_name).transpose()?,
    })
}

fn encode_message(frame: pb::HostFrame) -> Result<Vec<u8>, WireError> {
    let mut bytes = Vec::new();
    frame
        .encode(&mut bytes)
        .map_err(|_| invalid("cannot encode Host frame"))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(invalid("Host frame exceeds the protocol byte limit"));
    }
    Ok(bytes)
}

fn chunk(
    transfer_id: String,
    sequence: u32,
    data: Vec<u8>,
    eof: bool,
) -> Result<HostFrame, WireError> {
    if transfer_id.is_empty() || transfer_id.len() > 256 || data.len() > MAX_CHUNK_BYTES {
        return Err(invalid(
            "Host transfer chunk identity or payload is outside the protocol bound",
        ));
    }
    Ok(HostFrame::TransferChunk {
        transfer_id,
        sequence,
        data,
        eof,
    })
}

pub fn frame_to_proto(frame: &HostFrame) -> Result<pb::HostFrame, WireError> {
    frame_to_proto_with_web_transport_version(frame, None)
}

pub fn frame_from_proto(frame: pb::HostFrame) -> Result<HostFrame, WireError> {
    frame_from_proto_with_web_transport_version(frame).map(|(frame, _)| frame)
}

pub fn frame_from_proto_with_web_transport_version(
    frame: pb::HostFrame,
) -> Result<(HostFrame, Option<u32>), WireError> {
    frame_from_proto_with_web_transport_features(frame)
        .map(|(frame, features)| (frame, features.version))
}

pub fn frame_from_proto_with_web_transport_features(
    frame: pb::HostFrame,
) -> Result<(HostFrame, WebTransportFeatures), WireError> {
    frame_from_proto_with_native_control_features(frame)
        .map(|(frame, features)| (frame, features.web_transport))
}

pub fn frame_from_proto_with_native_control_features(
    frame: pb::HostFrame,
) -> Result<(HostFrame, NativeControlFeatures), WireError> {
    if frame.encoded_len() > MAX_FRAME_BYTES {
        return Err(invalid("Host frame exceeds the protocol byte limit"));
    }
    decode_proto(frame)
}

/// Encode one native frame. Callers send these bytes as one WebSocket binary
/// message or as one gRPC `HostFrame`.
pub fn encode_frame(frame: &HostFrame) -> Result<Vec<u8>, WireError> {
    encode_frame_with_web_transport_version(frame, None)
}

/// Attach an additive protobuf-only offer (Pair/Resume) or acknowledgment
/// (Hello). A Hello acknowledgment is emitted only after authentication by
/// the carrier; this codec neither validates a route nor grants capability.
pub fn encode_frame_with_web_transport_version(
    frame: &HostFrame,
    version: Option<u32>,
) -> Result<Vec<u8>, WireError> {
    encode_frame_with_web_transport_features(frame, WebTransportFeatures { version, ws_pull: false })
}

pub fn encode_frame_with_web_transport_features(
    frame: &HostFrame,
    features: WebTransportFeatures,
) -> Result<Vec<u8>, WireError> {
    encode_message(frame_to_proto_with_web_transport_features(frame, features)?)
}

pub fn encode_frame_with_native_control_features(
    frame: &HostFrame,
    features: NativeControlFeatures,
) -> Result<Vec<u8>, WireError> {
    encode_message(frame_to_proto_with_native_control_features(frame, features)?)
}

pub fn frame_to_proto_with_web_transport_version(
    frame: &HostFrame,
    version: Option<u32>,
) -> Result<pb::HostFrame, WireError> {
    frame_to_proto_with_web_transport_features(frame, WebTransportFeatures { version, ws_pull: false })
}

pub fn frame_to_proto_with_web_transport_features(
    frame: &HostFrame,
    features: WebTransportFeatures,
) -> Result<pb::HostFrame, WireError> {
    frame_to_proto_with_native_control_features(
        frame,
        NativeControlFeatures {
            web_transport: features,
            ..Default::default()
        },
    )
}

pub fn frame_to_proto_with_native_control_features(
    frame: &HostFrame,
    features: NativeControlFeatures,
) -> Result<pb::HostFrame, WireError> {
    use pb::host_frame::Body;
    if features != NativeControlFeatures::default()
        && !matches!(frame, HostFrame::Pair { .. } | HostFrame::Resume { .. } | HostFrame::Hello { .. })
    {
        return Err(invalid("native features require a Control handshake frame"));
    }
    let WebTransportFeatures { version, ws_pull } = features.web_transport;
    let file_read_version = features.file_read_version;
    let body = match frame {
        HostFrame::Inspect { request } => {
            request.validate()?;
            let authentication = match frame_to_proto(&request.handshake())?.body {
                Some(Body::Pair(pair)) => pb::inspect::Authentication::Pair(pair),
                Some(Body::Resume(resume)) => pb::inspect::Authentication::Resume(resume),
                _ => return Err(invalid("inspection requires authentication")),
            };
            Body::Inspect(pb::Inspect {
                request_id: request.request_id.clone(),
                authentication: Some(authentication),
            })
        }
        HostFrame::Inspected { request_id, result } => Body::Inspected(pb::Inspected {
            request_id: request_id.clone(),
            result: Some(match result {
                Ok(descriptor) => pb::inspected::Result::DescriptorJson(json_bytes(descriptor)?),
                Err(error) => pb::inspected::Result::Error(proto_error(error)?),
            }),
        }),
        HostFrame::HandshakeRejected { error } => Body::HandshakeRejected(pb::HandshakeRejected {
            error: Some(proto_error(error)?),
        }),
        HostFrame::Pair {
            token,
            scope,
            directory,
            expected_host_id,
            expected_workspace_id,
            expected_descriptor_digest,
            expected_workspace_root,
        } => Body::Pair(pb::Pair {
            token: token.clone(),
            scope_json: json_bytes(scope)?,
            directory: directory.clone(),
            expected_host_id: expected_host_id.clone(),
            expected_workspace_id: expected_workspace_id.clone(),
            expected_descriptor_digest: expected_descriptor_digest.clone(),
            expected_workspace_root: expected_workspace_root.clone(),
            web_transport_version: version,
            web_transport_ws_pull: ws_pull.then_some(true),
            file_read_version,
        }),
        HostFrame::Resume {
            credential,
            scope,
            directory,
            expected_host_id,
            expected_workspace_id,
            expected_descriptor_digest,
            expected_workspace_root,
        } => Body::Resume(pb::Resume {
            credential: credential.clone(),
            scope_json: json_bytes(scope)?,
            directory: directory.clone(),
            expected_host_id: expected_host_id.clone(),
            expected_workspace_id: expected_workspace_id.clone(),
            expected_descriptor_digest: expected_descriptor_digest.clone(),
            expected_workspace_root: expected_workspace_root.clone(),
            web_transport_version: version,
            web_transport_ws_pull: ws_pull.then_some(true),
            file_read_version,
        }),
        HostFrame::WorkspaceBound {
            descriptor,
            project_id,
            backend_id,
        } => Body::WorkspaceBound(pb::WorkspaceBound {
            descriptor_json: json_bytes(descriptor)?,
            project_id: project_id.clone(),
            backend_id: backend_id.clone(),
        }),
        HostFrame::Hello {
            descriptor,
            credential,
            lease_generation,
        } => Body::Hello(pb::Hello {
            descriptor_json: json_bytes(descriptor)?,
            credential: credential.clone(),
            lease_generation: lease_generation.clone(),
            web_transport_version: version,
            web_transport_ws_pull: ws_pull.then_some(true),
            file_read_version,
        }),
        HostFrame::Request {
            request_id,
            operation_id,
            lease_generation,
            remaining_budget_ms,
            method,
        } => Body::Request(pb::Request {
            request_id: request_id.clone(),
            operation_id: operation_id.clone(),
            lease_generation: lease_generation.clone(),
            remaining_budget_ms: *remaining_budget_ms,
            method_name: method.method_name().into(),
            method_json: json_bytes(method)?,
        }),
        HostFrame::FileReadRequest {
            read_id,
            lease_generation,
            request,
        } => Body::FileReadRequest(file_read::encode_request(read_id, lease_generation, request)?),
        HostFrame::FileReadReply {
            read_id,
            lease_generation,
            reply,
        } => Body::FileReadReply(file_read::encode_reply(read_id, lease_generation, reply)?),
        HostFrame::Response {
            request_id,
            operation_id,
            result,
        } => Body::Response(pb::Response {
            request_id: request_id.clone(),
            operation_id: operation_id.clone(),
            result: Some(match result {
                Ok(value) => pb::response::Result::OkJson(json_bytes(value)?),
                Err(error) => pb::response::Result::Error(proto_error(error)?),
            }),
        }),
        HostFrame::Cancel {
            request_id,
            lease_generation,
        } => Body::Cancel(pb::Cancel {
            request_id: request_id.clone(),
            lease_generation: lease_generation.clone(),
        }),
        HostFrame::Status {
            request_id,
            operation_id,
            lease_generation,
        } => Body::Status(pb::Status {
            request_id: request_id.clone(),
            operation_id: operation_id.clone(),
            lease_generation: lease_generation.clone(),
        }),
        HostFrame::Receipt {
            request_id,
            receipt,
        } => Body::Receipt(pb::Receipt {
            request_id: request_id.clone(),
            receipt_json: receipt.as_ref().map(json_bytes).transpose()?,
        }),
        HostFrame::Diagnostic { event } => Body::Diagnostic(pb::Diagnostic {
            event_json: json_bytes(event)?,
        }),
        HostFrame::ProcessChanged {
            lease_generation,
            handle,
            revision,
        } => Body::ProcessChanged(pb::ProcessChanged {
            lease_generation: lease_generation.clone(),
            handle: handle.0.0,
            revision: *revision,
        }),
        HostFrame::Ping { lease_generation } => Body::Ping(pb::Ping {
            lease_generation: lease_generation.clone(),
        }),
        HostFrame::Pong { lease_generation } => Body::Pong(pb::Pong {
            lease_generation: lease_generation.clone(),
        }),
        HostFrame::TransferChunk {
            transfer_id,
            sequence,
            data,
            eof,
        } => {
            chunk(transfer_id.clone(), *sequence, data.clone(), *eof)?;
            Body::TransferChunk(pb::TransferChunk {
                transfer_id: transfer_id.clone(),
                sequence: *sequence,
                data: data.clone(),
                eof: *eof,
            })
        }
        HostFrame::Detach { lease_generation } => Body::Detach(pb::Detach {
            lease_generation: lease_generation.clone(),
        }),
    };
    let frame = pb::HostFrame { body: Some(body) };
    if frame.encoded_len() > MAX_FRAME_BYTES {
        return Err(invalid("Host frame exceeds the protocol byte limit"));
    }
    Ok(frame)
}

/// Decode one native frame produced by [`encode_frame`].
pub fn decode_frame(bytes: &[u8]) -> Result<HostFrame, WireError> {
    decode_frame_with_web_transport_version(bytes).map(|(frame, _)| frame)
}

/// Return the optional raw version for authenticated Control callers only.
/// Legacy callers can keep decoding just the original `HostFrame`.
pub fn decode_frame_with_web_transport_version(
    bytes: &[u8],
) -> Result<(HostFrame, Option<u32>), WireError> {
    decode_frame_with_web_transport_features(bytes)
        .map(|(frame, features)| (frame, features.version))
}

pub fn decode_frame_with_web_transport_features(
    bytes: &[u8],
) -> Result<(HostFrame, WebTransportFeatures), WireError> {
    decode_frame_with_native_control_features(bytes)
        .map(|(frame, features)| (frame, features.web_transport))
}

pub fn decode_frame_with_native_control_features(
    bytes: &[u8],
) -> Result<(HostFrame, NativeControlFeatures), WireError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(invalid("Host frame exceeds the protocol byte limit"));
    }
    let frame = pb::HostFrame::decode(bytes)
        .map_err(|error| invalid(format!("Host protobuf decoding failed: {error}")))?;
    decode_proto(frame)
}

fn decode_proto(frame: pb::HostFrame) -> Result<(HostFrame, NativeControlFeatures), WireError> {
    let Some(body) = frame.body else {
        return Err(invalid("Host frame has no body"));
    };
    use pb::host_frame::Body;
    let (version, ws_pull, file_read_version) = match &body {
        Body::Pair(frame) => (
            frame.web_transport_version,
            frame.web_transport_ws_pull,
            frame.file_read_version,
        ),
        Body::Resume(frame) => (
            frame.web_transport_version,
            frame.web_transport_ws_pull,
            frame.file_read_version,
        ),
        Body::Hello(frame) => (
            frame.web_transport_version,
            frame.web_transport_ws_pull,
            frame.file_read_version,
        ),
        _ => (None, None, None),
    };
    let features = NativeControlFeatures {
        web_transport: WebTransportFeatures {
            version,
            ws_pull: ws_pull == Some(true),
        },
        file_read_version,
    };
    let frame = match body {
        Body::Inspect(frame) => {
            let body = match frame.authentication {
                Some(pb::inspect::Authentication::Pair(pair)) => Body::Pair(pair),
                Some(pb::inspect::Authentication::Resume(resume)) => Body::Resume(resume),
                None => return Err(invalid("inspection has no authentication")),
            };
            let handshake = frame_from_proto(pb::HostFrame { body: Some(body) })?;
            HostFrame::Inspect {
                request: crate::InspectRequest::new(frame.request_id, &handshake)?,
            }
        }
        Body::Inspected(frame) => HostFrame::Inspected {
            request_id: frame.request_id,
            result: match frame.result {
                Some(pb::inspected::Result::DescriptorJson(bytes)) => {
                    Ok(json_from_slice::<HostDescriptor>(&bytes)?)
                }
                Some(pb::inspected::Result::Error(error)) => Err(rust_error(error)?),
                None => return Err(invalid("inspection reply has no result")),
            },
        },
        Body::HandshakeRejected(frame) => HostFrame::HandshakeRejected {
            error: rust_error(
                frame
                    .error
                    .ok_or_else(|| invalid("handshake rejection has no error"))?,
            )?,
        },
        Body::Pair(frame) => HostFrame::Pair {
            token: frame.token,
            scope: json_from_slice::<BindingScope>(&frame.scope_json)?,
            directory: frame.directory,
            expected_host_id: frame.expected_host_id,
            expected_workspace_id: frame.expected_workspace_id,
            expected_descriptor_digest: frame.expected_descriptor_digest,
            expected_workspace_root: frame.expected_workspace_root,
        },
        Body::Resume(frame) => HostFrame::Resume {
            credential: frame.credential,
            scope: json_from_slice::<BindingScope>(&frame.scope_json)?,
            directory: frame.directory,
            expected_host_id: frame.expected_host_id,
            expected_workspace_id: frame.expected_workspace_id,
            expected_descriptor_digest: frame.expected_descriptor_digest,
            expected_workspace_root: frame.expected_workspace_root,
        },
        Body::WorkspaceBound(frame) => HostFrame::WorkspaceBound {
            descriptor: json_from_slice::<HostDescriptor>(&frame.descriptor_json)?,
            project_id: frame.project_id,
            backend_id: frame.backend_id,
        },
        Body::Hello(frame) => HostFrame::Hello {
            descriptor: json_from_slice::<HostDescriptor>(&frame.descriptor_json)?,
            credential: frame.credential,
            lease_generation: frame.lease_generation,
        },
        Body::Request(frame) => {
            let method = json_from_slice::<HostRequest>(&frame.method_json)?;
            if method.method_name() != frame.method_name {
                return Err(invalid(
                    "Host request method name does not match its payload",
                ));
            }
            HostFrame::Request {
                request_id: frame.request_id,
                operation_id: frame.operation_id,
                lease_generation: frame.lease_generation,
                remaining_budget_ms: frame.remaining_budget_ms,
                method,
            }
        }
        Body::FileReadRequest(frame) => file_read::decode_request(frame)?,
        Body::FileReadReply(frame) => file_read::decode_reply(frame)?,
        Body::Response(frame) => HostFrame::Response {
            request_id: frame.request_id,
            operation_id: frame.operation_id,
            result: match frame.result {
                Some(pb::response::Result::OkJson(bytes)) => {
                    Ok(json_from_slice::<serde_json::Value>(&bytes)?)
                }
                Some(pb::response::Result::Error(error)) => Err(rust_error(error)?),
                None => return Err(invalid("Host response has no result")),
            },
        },
        Body::Cancel(frame) => HostFrame::Cancel {
            request_id: frame.request_id,
            lease_generation: frame.lease_generation,
        },
        Body::Status(frame) => HostFrame::Status {
            request_id: frame.request_id,
            operation_id: frame.operation_id,
            lease_generation: frame.lease_generation,
        },
        Body::Receipt(frame) => HostFrame::Receipt {
            request_id: frame.request_id,
            receipt: frame
                .receipt_json
                .as_deref()
                .map(json_from_slice::<OperationReceipt>)
                .transpose()?,
        },
        Body::Diagnostic(frame) => HostFrame::Diagnostic {
            event: json_from_slice::<BridgeDiagnostic>(&frame.event_json)?,
        },
        Body::ProcessChanged(frame) => HostFrame::ProcessChanged {
            lease_generation: frame.lease_generation,
            handle: ProcessHandle(HandleId(frame.handle)),
            revision: frame.revision,
        },
        Body::Ping(frame) => HostFrame::Ping {
            lease_generation: frame.lease_generation,
        },
        Body::Pong(frame) => HostFrame::Pong {
            lease_generation: frame.lease_generation,
        },
        Body::TransferChunk(frame) => {
            chunk(frame.transfer_id, frame.sequence, frame.data, frame.eof)?
        }
        Body::Detach(frame) => HostFrame::Detach {
            lease_generation: frame.lease_generation,
        },
    };
    Ok((frame, features))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_CHUNK_BYTES;

    #[test]
    fn ping_request_and_chunk_round_trip() {
        let scope = BindingScope::project("backend".into(), "binding".into(), "project".into());
        let frames = [
            HostFrame::Ping {
                lease_generation: "7".into(),
            },
            HostFrame::Request {
                request_id: "request".into(),
                operation_id: "operation".into(),
                lease_generation: "7".into(),
                remaining_budget_ms: 30,
                method: HostRequest::ShellDrain {
                    handle: ProcessHandle(HandleId((1_u64 << 53) - 1)),
                    max_bytes: MAX_CHUNK_BYTES as u32,
                },
            },
            HostFrame::TransferChunk {
                transfer_id: "transfer".into(),
                sequence: 0,
                data: vec![0, 255, 42],
                eof: true,
            },
            HostFrame::Response {
                request_id: "request".into(),
                operation_id: "operation".into(),
                result: Err(WireError::new(ErrorCode::Cancelled, "stopped")
                    .with_cause(Some(HostCause::HostOperationContextDeadlineExceeded))),
            },
            HostFrame::Pair {
                token: String::new(),
                scope,
                directory: Some(".".into()),
                expected_host_id: None,
                expected_workspace_id: None,
                expected_descriptor_digest: None,
                expected_workspace_root: None,
            },
        ];
        for frame in frames {
            let bytes = encode_frame(&frame).unwrap();
            let decoded = decode_frame(&bytes).unwrap();
            let again = encode_frame(&decoded).unwrap();
            assert_eq!(bytes, again);
        }
    }

    #[test]
    fn mutation_method_payloads_round_trip_and_only_commit_is_an_effect() {
        use microcrab_host_api::{FileMutation, MoveRequest};
        let mutation = FileMutation::Move(MoveRequest {
            path: "source".into(),
            destination: "destination".into(),
            expected_version: "a".repeat(64),
            content: "final\r\n".into(),
        });
        let preflight = HostRequest::PreflightMutations {
            requests: vec![mutation.clone()],
        };
        assert!(!preflight.is_mutation());
        assert_eq!(
            serde_json::to_value(&preflight).unwrap()["params"]["requests"][0]["move"]["destination"],
            "destination"
        );
        let commit = HostRequest::Mutate(mutation);
        assert!(commit.is_mutation());
        assert_eq!(
            serde_json::to_value(&commit).unwrap()["params"]["move"]["content"],
            "final\r\n"
        );
        for method in [preflight, commit] {
            let name = method.method_name();
            let frame = HostFrame::Request {
                request_id: "r".into(),
                operation_id: "o".into(),
                lease_generation: "1".into(),
                remaining_budget_ms: 5000,
                method,
            };
            let bytes = encode_frame(&frame).unwrap();
            let decoded = decode_frame(&bytes).unwrap();
            assert!(
                matches!(&decoded, HostFrame::Request { method, .. } if method.method_name() == name)
            );
            assert_eq!(encode_frame(&decoded).unwrap(), bytes);
            let mut proto = frame_to_proto(&frame).unwrap();
            if let Some(pb::host_frame::Body::Request(request)) = &mut proto.body {
                request.method_name = "write".into();
            }
            assert!(
                frame_from_proto(proto)
                    .unwrap_err()
                    .message
                    .contains("does not match")
            );
        }
    }

    #[test]
    fn typed_glob_round_trips_without_changing_the_carrier_envelope() {
        use microcrab_host_api::{GlobEntry, GlobEntryKind, GlobOutput, GlobRequest};
        let request = HostRequest::Glob(GlobRequest {
            root: ".".into(),
            pattern: "**/*".into(),
            include_hidden: false,
            include_ignored: false,
            include_directories: true,
            max_results: 10,
        });
        assert!(!request.is_mutation());
        let frame = HostFrame::Request {
            request_id: "r".into(),
            operation_id: "o".into(),
            lease_generation: "1".into(),
            remaining_budget_ms: 5000,
            method: request,
        };
        let bytes = encode_frame(&frame).unwrap();
        let decoded = decode_frame(&bytes).unwrap();
        assert!(
            matches!(&decoded, HostFrame::Request { method: HostRequest::Glob(r), .. } if r.include_directories)
        );
        assert_eq!(encode_frame(&decoded).unwrap(), bytes);
        let output = GlobOutput {
            entries: vec![
                GlobEntry {
                    path: "file".into(),
                    kind: GlobEntryKind::File,
                },
                GlobEntry {
                    path: "dir".into(),
                    kind: GlobEntryKind::Directory,
                },
                GlobEntry {
                    path: "link".into(),
                    kind: GlobEntryKind::Symlink,
                },
            ],
            truncated: true,
        };
        let response = HostFrame::Response {
            request_id: "r".into(),
            operation_id: "o".into(),
            result: Ok(serde_json::to_value(&output).unwrap()),
        };
        let decoded = decode_frame(&encode_frame(&response).unwrap()).unwrap();
        let HostFrame::Response {
            result: Ok(value), ..
        } = decoded
        else {
            panic!("expected glob success")
        };
        assert!(value.get("paths").is_none());
        assert_eq!(serde_json::from_value::<GlobOutput>(value).unwrap(), output);
        let omitted: GlobRequest = serde_json::from_value(serde_json::json!({
            "root":".","pattern":"*","include_hidden":false,"include_ignored":false,"max_results":10
        }))
        .unwrap();
        assert!(!omitted.include_directories);
    }

    #[test]
    fn inspection_negotiates_separately_and_legacy_pair_fields_stay_optional() {
        // Build the historical protobuf payload directly: new optional fields
        // must decode as absent, while an unknown inspection body cannot be Pair.
        let pair = HostFrame::Pair {
            token: "secret".into(),
            scope: BindingScope::project("backend".into(), "binding".into(), "project".into()),
            directory: None,
            expected_host_id: None,
            expected_workspace_id: None,
            expected_descriptor_digest: None,
            expected_workspace_root: None,
        };
        let value = serde_json::to_value(&pair).unwrap();
        assert!(value.get("expected_descriptor_digest").is_none());
        assert!(value.get("expected_workspace_root").is_none());
        let request = crate::InspectRequest::new("inspect-1".into(), &pair).unwrap();
        assert!(!format!("{:?}", request.authentication).contains("secret"));
        let frames = [
            HostFrame::Inspect { request },
            HostFrame::Inspected {
                request_id: "inspect-1".into(),
                result: Err(WireError::new(ErrorCode::PairingDenied, "pairing denied")),
            },
            HostFrame::HandshakeRejected {
                error: WireError::new(ErrorCode::BindingMismatch, "descriptor changed"),
            },
        ];
        for frame in frames {
            let bytes = encode_frame(&frame).unwrap();
            assert_eq!(bytes, encode_frame(&decode_frame(&bytes).unwrap()).unwrap());
        }
        let mut guarded = pair.clone();
        if let HostFrame::Pair {
            expected_descriptor_digest,
            expected_workspace_root,
            ..
        } = &mut guarded
        {
            *expected_descriptor_digest = Some("a".repeat(64));
            *expected_workspace_root = Some("/workspace".into());
        }
        let bytes = encode_frame(&guarded).unwrap();
        assert_eq!(bytes, encode_frame(&decode_frame(&bytes).unwrap()).unwrap());
        assert!(crate::InspectRequest::new("bad/request".into(), &pair).is_err());
        assert!(
            crate::InspectRequest::new(
                "inspect-2".into(),
                &HostFrame::Ping {
                    lease_generation: "1".into()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn web_transport_offer_is_protobuf_only_and_cannot_negotiate_inspection() {
        use crate::{WEB_TRANSPORT_V1, web_transport_v1_negotiated};
        let pair = HostFrame::Pair {
            token: "secret".into(),
            scope: BindingScope::project("backend".into(), "binding".into(), "project".into()),
            directory: None,
            expected_host_id: None,
            expected_workspace_id: None,
            expected_descriptor_digest: None,
            expected_workspace_root: None,
        };
        let legacy = encode_frame(&pair).unwrap();
        assert_eq!(decode_frame_with_web_transport_version(&legacy).unwrap().1, None);
        let offered = encode_frame_with_web_transport_version(&pair, Some(WEB_TRANSPORT_V1)).unwrap();
        assert_ne!(offered, legacy);
        assert_eq!(encode_frame(&decode_frame(&offered).unwrap()).unwrap(), legacy);
        assert_eq!(decode_frame_with_web_transport_version(&offered).unwrap().1, Some(WEB_TRANSPORT_V1));
        let v1_only = WebTransportFeatures { version: Some(WEB_TRANSPORT_V1), ws_pull: false };
        assert_eq!(decode_frame_with_web_transport_features(&offered).unwrap().1, v1_only);
        assert_eq!(encode_frame_with_web_transport_features(&pair, v1_only).unwrap(), offered);
        let pull_offer = encode_frame_with_web_transport_features(&pair, WebTransportFeatures::V1).unwrap();
        assert_eq!(decode_frame_with_web_transport_features(&pull_offer).unwrap().1, WebTransportFeatures::V1);
        assert_eq!(decode_frame_with_web_transport_version(&pull_offer).unwrap().1, Some(WEB_TRANSPORT_V1));
        assert_eq!(encode_frame(&decode_frame(&pull_offer).unwrap()).unwrap(), legacy);
        let inspect = HostFrame::Inspect { request: crate::InspectRequest::new("inspect-1".into(), &pair).unwrap() };
        assert!(frame_to_proto_with_web_transport_version(&inspect, Some(WEB_TRANSPORT_V1)).is_err());
        assert!(frame_to_proto_with_web_transport_features(&inspect, WebTransportFeatures::V1).is_err());
        let mut proto = frame_to_proto(&inspect).unwrap();
        let Some(pb::host_frame::Body::Inspect(inspect)) = &mut proto.body else { unreachable!() };
        let Some(pb::inspect::Authentication::Pair(pair)) = &mut inspect.authentication else { unreachable!() };
        pair.web_transport_version = Some(WEB_TRANSPORT_V1);
        pair.web_transport_ws_pull = Some(true);
        assert_eq!(frame_from_proto_with_web_transport_features(proto).unwrap().1, WebTransportFeatures::default());
        assert!(web_transport_v1_negotiated(Some(WEB_TRANSPORT_V1), Some(WEB_TRANSPORT_V1)));
        assert!(!web_transport_v1_negotiated(Some(WEB_TRANSPORT_V1), None));
        assert!(!web_transport_v1_negotiated(None, Some(WEB_TRANSPORT_V1)));
        assert!(!web_transport_v1_negotiated(Some(WEB_TRANSPORT_V1 + 1), Some(WEB_TRANSPORT_V1 + 1)));
    }

    #[test]
    fn oversized_chunk_is_rejected() {
        let frame = HostFrame::TransferChunk {
            transfer_id: "transfer".into(),
            sequence: 1,
            data: vec![0; MAX_CHUNK_BYTES + 1],
            eof: false,
        };
        assert!(encode_frame(&frame).is_err());
    }
}
