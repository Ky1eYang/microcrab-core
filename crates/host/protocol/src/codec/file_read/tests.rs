use crate::{
    BindingScope, ErrorCode, FILE_READ_V1, FileReadPart, FileReadReply, FileReadRequest,
    HostDescriptor, HostFrame, InspectRequest, MAX_CHUNK_BYTES, MAX_FRAME_BYTES,
    NativeControlFeatures, PROTOCOL_VERSION, WebTransportFeatures, WireError, decode_frame,
    decode_frame_with_native_control_features, descriptor_fingerprint, descriptor_matches_pin,
    encode_frame, encode_frame_with_native_control_features, file_read_v1_negotiated,
    frame_from_proto, frame_to_proto, pb,
};
use microcrab_host_api::{HostInfo, OsFamily};
use prost::Message;

const READ_ID: [u8; 16] = [
    0x7b, 0x83, 0x3c, 0x76, 0x48, 0x8c, 0x4c, 0x10, 0x87, 0x24, 0xc3, 0x5d, 0xe7, 0x5a, 0x07, 0x3f,
];

fn request(request: FileReadRequest) -> HostFrame {
    HostFrame::FileReadRequest {
        read_id: READ_ID,
        lease_generation: "23".into(),
        request,
    }
}

fn reply(reply: FileReadReply) -> HostFrame {
    HostFrame::FileReadReply {
        read_id: READ_ID,
        lease_generation: "23".into(),
        reply,
    }
}

#[test]
fn typed_commands_and_results_round_trip_on_both_carrier_codecs() {
    let frames = [
        request(FileReadRequest::Open {
            path: "test.bin".into(),
        }),
        request(FileReadRequest::Pull { offset: 0 }),
        request(FileReadRequest::Pull { offset: u64::MAX }),
        request(FileReadRequest::Retire),
        reply(FileReadReply::Opened(Ok(()))),
        reply(FileReadReply::Opened(Err(WireError::new(
            ErrorCode::Denied,
            "file denied",
        )))),
        reply(FileReadReply::Pulled {
            offset: u64::MAX - MAX_CHUNK_BYTES as u64,
            result: Ok(FileReadPart::Data(vec![255; MAX_CHUNK_BYTES])),
        }),
        reply(FileReadReply::Pulled {
            offset: u64::MAX,
            result: Ok(FileReadPart::Eof),
        }),
        reply(FileReadReply::Pulled {
            offset: 0,
            result: Err(WireError::new(ErrorCode::Io, "file read failed")),
        }),
        reply(FileReadReply::Retired),
    ];
    for frame in frames {
        let proto = frame_to_proto(&frame).unwrap();
        let bytes = encode_frame(&frame).unwrap();
        assert_eq!(proto.encode_to_vec(), bytes);
        assert!(bytes.len() <= MAX_FRAME_BYTES);
        assert_eq!(
            encode_frame(&frame_from_proto(proto).unwrap()).unwrap(),
            bytes
        );
        assert_eq!(encode_frame(&decode_frame(&bytes).unwrap()).unwrap(), bytes);
        assert!(serde_json::to_value(&frame).is_err());
    }
}

#[test]
fn physical_frame_bound_counts_actual_protobuf_envelope() {
    fn open(path_len: usize) -> HostFrame {
        request(FileReadRequest::Open {
            path: "x".repeat(path_len),
        })
    }
    let path_len = MAX_FRAME_BYTES - 256;
    let baseline = frame_to_proto(&open(path_len)).unwrap().encoded_len();
    let exact_path_len = path_len + MAX_FRAME_BYTES - baseline;
    let exact = encode_frame(&open(exact_path_len)).unwrap();
    assert_eq!(exact.len(), 128 * 1024);
    assert!(decode_frame(&exact).is_ok());
    assert!(frame_to_proto(&open(exact_path_len + 1)).is_err());

    let mut over = pb::HostFrame::decode(exact.as_slice()).unwrap();
    let Some(pb::host_frame::Body::FileReadRequest(request)) = &mut over.body else {
        panic!("expected a file read request");
    };
    let Some(pb::file_read_request::Action::OpenPath(path)) = &mut request.action else {
        panic!("expected file read Open");
    };
    path.push('x');
    let bytes = over.encode_to_vec();
    assert_eq!(bytes.len(), 128 * 1024 + 1);
    assert!(frame_from_proto(over).is_err());
    assert!(decode_frame(&bytes).is_err());
}

#[test]
fn malformed_identity_result_and_raw_data_are_rejected() {
    for (offset, len) in [(0, 0), (0, MAX_CHUNK_BYTES + 1), (u64::MAX, 1)] {
        assert!(
            frame_to_proto(&reply(FileReadReply::Pulled {
                offset,
                result: Ok(FileReadPart::Data(vec![0; len])),
            }))
            .is_err()
        );
        let proto = pb::HostFrame {
            body: Some(pb::host_frame::Body::FileReadReply(pb::FileReadReply {
                read_id: READ_ID.to_vec(),
                lease_generation: "23".into(),
                action: Some(pb::file_read_reply::Action::Pulled(pb::FileReadPulled {
                    offset: Some(offset),
                    result: Some(pb::file_read_pulled::Result::Data(vec![0; len])),
                })),
            })),
        };
        assert!(frame_from_proto(proto).is_err());
    }
    for read_id in [vec![1; 15], vec![0; 16]] {
        let proto = pb::HostFrame {
            body: Some(pb::host_frame::Body::FileReadRequest(pb::FileReadRequest {
                read_id,
                lease_generation: "23".into(),
                action: Some(pb::file_read_request::Action::PullOffset(0)),
            })),
        };
        assert!(frame_from_proto(proto).is_err());
    }
    let missing_offset = pb::HostFrame {
        body: Some(pb::host_frame::Body::FileReadReply(pb::FileReadReply {
            read_id: READ_ID.to_vec(),
            lease_generation: "23".into(),
            action: Some(pb::file_read_reply::Action::Pulled(pb::FileReadPulled {
                offset: None,
                result: Some(pb::file_read_pulled::Result::Eof(pb::FileReadUnit {})),
            })),
        })),
    };
    assert!(frame_from_proto(missing_offset).is_err());
}

#[test]
fn handshake_features_preserve_the_descriptor_and_do_not_escape_inspect() {
    let scope = BindingScope::project("backend".into(), "binding".into(), "project".into());
    let pair = HostFrame::Pair {
        token: "token".into(),
        scope: scope.clone(),
        directory: None,
        expected_host_id: None,
        expected_workspace_id: None,
        expected_descriptor_digest: None,
        expected_workspace_root: None,
    };
    let resume = HostFrame::Resume {
        credential: "credential".into(),
        scope,
        directory: None,
        expected_host_id: None,
        expected_workspace_id: None,
        expected_descriptor_digest: None,
        expected_workspace_root: None,
    };
    let mut descriptor = HostDescriptor {
        protocol_version: PROTOCOL_VERSION,
        host_id: "host".into(),
        workspace_id: "workspace".into(),
        bridge_instance_id: "instance".into(),
        workspace_root: "/workspace".into(),
        platform: "linux".into(),
        info: HostInfo {
            os_family: OsFamily::Unix,
            os: "linux".into(),
            arch: "x86_64".into(),
            shell: "/bin/bash".into(),
            path_separator: "/".into(),
            newline: "\n".into(),
            capabilities: vec!["read".into()],
            resources: None,
            virtual_shell: None,
            description: None,
        },
        tool_capabilities: vec!["read".into()],
        supported_primitives: vec!["filesystem.open".into()],
        descriptor_digest: String::new(),
    };
    descriptor.descriptor_digest = descriptor_fingerprint(&descriptor).unwrap();
    let pin = descriptor.descriptor_digest.clone();
    let hello = HostFrame::Hello {
        descriptor,
        credential: "credential".into(),
        lease_generation: "23".into(),
    };
    let features = NativeControlFeatures {
        web_transport: WebTransportFeatures::V1,
        file_read_version: Some(FILE_READ_V1),
    };
    for frame in [&pair, &resume, &hello] {
        let legacy = encode_frame(frame).unwrap();
        let (_, absent) = decode_frame_with_native_control_features(&legacy).unwrap();
        assert_eq!(absent, NativeControlFeatures::default());
        let encoded = encode_frame_with_native_control_features(frame, features).unwrap();
        let (decoded, actual) = decode_frame_with_native_control_features(&encoded).unwrap();
        assert_eq!(actual, features);
        assert_eq!(encode_frame(&decoded).unwrap(), legacy);
        if let HostFrame::Hello { descriptor, .. } = decoded {
            assert!(descriptor_matches_pin(&descriptor, &pin).unwrap());
        }
    }
    let inspect = HostFrame::Inspect {
        request: InspectRequest::new("inspection".into(), &pair).unwrap(),
    };
    assert!(encode_frame_with_native_control_features(&inspect, features).is_err());
    let mut proto = frame_to_proto(&inspect).unwrap();
    let Some(pb::host_frame::Body::Inspect(inspect)) = &mut proto.body else {
        panic!("expected inspection");
    };
    let Some(pb::inspect::Authentication::Pair(pair)) = &mut inspect.authentication else {
        panic!("expected nested Pair");
    };
    pair.file_read_version = Some(FILE_READ_V1);
    let (frame, actual) =
        decode_frame_with_native_control_features(&proto.encode_to_vec()).unwrap();
    assert!(matches!(frame, HostFrame::Inspect { .. }));
    assert_eq!(actual, NativeControlFeatures::default());
    assert!(file_read_v1_negotiated(
        Some(FILE_READ_V1),
        Some(FILE_READ_V1)
    ));
    assert!(!file_read_v1_negotiated(Some(FILE_READ_V1), None));
    assert!(!file_read_v1_negotiated(None, Some(FILE_READ_V1)));
    assert!(!file_read_v1_negotiated(
        Some(FILE_READ_V1 + 1),
        Some(FILE_READ_V1 + 1)
    ));
}
