use super::*;
use microcrab_protocol::{ImageSource, ToolCall, Usage};
fn image() -> InputPart {
    let mut data = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    InputPart::Image {
        source: ImageSource::Data {
            media_type: "image/png".into(),
            data,
        },
    }
}
fn pending() -> Context {
    let mut context = Context::new(
        "frozen".into(),
        vec![ToolDefinition {
            attachment_types: Vec::new(),
            name: "image".into(),
            description: "inspect".into(),
            parameters: serde_json::json!({"type":"object"}),
        }],
        65536,
    )
    .unwrap();
    context
        .admit_user("inspect", &serde_json::json!({}))
        .unwrap();
    context
        .append_response(&Response {
            content: String::new(),
            tool_calls: vec![ToolCall {
                id: "call".into(),
                name: "image".into(),
                arguments: serde_json::json!({}),
                provider_metadata: None,
            }],
            usage: Usage::default(),
            provider_metadata: None,
        })
        .unwrap();
    context
}
#[test]
fn tool_media_roundtrips_exact_data_and_measurement() {
    let mut context = pending();
    context
        .append_tool_result_with_parts("call".into(), "caption".into(), vec![image()])
        .unwrap();
    assert!(
        TokenEstimate::conservative_text(&context.content(32).unwrap(), "route".into(), 4096)
            .unwrap()
            .is_none()
    );
    let snapshot = context.snapshot().unwrap();
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    let restored = Context::from_snapshot(serde_json::from_slice(&bytes).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_vec(&restored.snapshot().unwrap()).unwrap(),
        bytes
    );
    assert_eq!(
        context.measure().unwrap().bytes,
        restored.measure().unwrap().bytes
    );
    assert!(
        matches!(&restored.items().last().unwrap(), ContentItem::Tool { parts, .. } if parts == &vec![image()])
    );
    let measurement = context.measure().unwrap();
    let exact =
        serde_json::json!({"system":context.system,"items":context.items,"tools":context.tools})
            .to_string()
            .len();
    assert_eq!(measurement.bytes, exact);
}
#[test]
fn invalid_tool_media_never_mutates_pending_history_and_restore_rejects_route_hints() {
    for parts in [
        vec![InputPart::Image {
            source: ImageSource::Url {
                url: "https://example.invalid/routehint".into(),
            },
        }],
        vec![InputPart::Image {
            source: ImageSource::Data {
                media_type: "image/png".into(),
                data: vec![1, 2, 3],
            },
        }],
    ] {
        let mut context = pending();
        let before = context.measure().unwrap().fingerprint;
        assert!(
            context
                .append_tool_result_with_parts("call".into(), "caption".into(), parts)
                .is_err()
        );
        assert_eq!(context.measure().unwrap().fingerprint, before);
        assert_eq!(context.pending_call_ids(), ["call"]);
    }
    let mut context = pending();
    context
        .append_tool_result_with_parts("call".into(), "caption".into(), vec![image()])
        .unwrap();
    let mut snapshot = context.snapshot().unwrap();
    if let Some(ContentItem::Tool { parts, .. }) = snapshot.items.last_mut() {
        *parts = vec![InputPart::Image {
            source: ImageSource::Attachment {
                attachment_id: "ephemeral".into(),
            },
        }];
    }
    assert!(Context::from_snapshot(snapshot).is_err());
}
#[test]
fn mixed_tool_attachments_preserve_exact_payloads_through_reopen() {
    use microcrab_protocol::AttachmentType;
    let mut context = pending();
    let mut parts = vec![image(); 17];
    parts.extend([
        (AttachmentType::Audio, "audio/mpeg"),
        (AttachmentType::Video, "video/mp4"),
        (AttachmentType::Binary, "application/octet-stream"),
    ].map(|(attachment_type, media_type)| InputPart::Attachment {
        attachment_type,
        media_type: media_type.into(),
        data: vec![0, 1, 255],
    }));
    context.append_tool_result_with_parts("call".into(), "caption".into(), parts.clone()).unwrap();
    let encoded = serde_json::to_vec(&context.snapshot().unwrap()).unwrap();
    let restored = Context::from_snapshot(serde_json::from_slice(&encoded).unwrap()).unwrap();
    assert!(matches!(restored.items().last(), Some(ContentItem::Tool { parts: actual, .. }) if actual == &parts));
}
