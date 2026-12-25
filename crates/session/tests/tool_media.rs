//! Native typed media dispatch and metadata observation.
use microcrab_protocol::{
    AttachmentType, HookPayload, ImageSource, InputPart, Response, ToolCall, ToolDefinition, Usage,
};
use microcrab_session::context::{Content, ContentItem};
use microcrab_session::runtime::execution::{FinalOutput, MediaAttachment, ToolOutput};
use microcrab_session::runtime::tool::{AllowTools, Tool, ToolContext};
use microcrab_session::runtime::{BuiltinTool, Runtime, ToolRegistration};
use microcrab_session::{
    Auditor, Client, DynReference, Error, Limits, Reference, ReferenceCapabilities,
    ReferenceContent, ReferenceEntry, ReferenceError, ReferenceProjection, Session,
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;
fn png() -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    bytes
}
struct ImageTool {
    effects: Arc<AtomicUsize>,
    attachment_types: Vec<AttachmentType>,
}
#[async_trait::async_trait]
impl Tool for ImageTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            attachment_types: self.attachment_types.clone(),
            name: "native_image".into(),
            description: "inspect native image".into(),
            parameters: json!({"type":"object"}),
        }
    }
    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        self.effects.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::Final(FinalOutput {
            content: "caption".into(),
            failure: None,
            attachments: vec![MediaAttachment {
                attachment_type: AttachmentType::Image,
                media_type: "image/png".into(),
                data: png(),
            }],
        }))
    }
}
struct Model {
    seen: Arc<Mutex<Vec<Content>>>,
    calls: Vec<ToolCall>,
}

fn native_image_call() -> ToolCall {
    ToolCall {
        id: "image-call".into(),
        name: "native_image".into(),
        arguments: json!({}),
        provider_metadata: None,
    }
}
#[async_trait::async_trait]
impl Client for Model {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let mut seen = self.seen.lock().unwrap();
        seen.push(content.clone());
        let (content, tool_calls) = match seen.len() {
            1 => ("working", self.calls.clone()),
            2 => ("answer", Vec::new()),
            3 => ("follow-up answer", Vec::new()),
            round => panic!("unexpected model round {round}"),
        };
        Ok(Response {
            content: content.into(),
            tool_calls,
            usage: Usage::default(),
            provider_metadata: None,
        })
    }
}
fn runtime(effects: Arc<AtomicUsize>, attachment_types: Vec<AttachmentType>) -> Runtime {
    Runtime::new(
        vec![ToolRegistration::External(Arc::new(ImageTool {
            effects,
            attachment_types,
        }))],
        Arc::new(AllowTools::new(["native_image"])),
    )
    .unwrap()
}
#[tokio::test]
async fn unadvertised_media_still_reaches_the_model_without_a_reservation() {
    let effects = Arc::new(AtomicUsize::new(0));
    let session = Session::builder(
        Model {
            seen: Arc::new(Mutex::new(vec![])),
            calls: vec![native_image_call()],
        },
        runtime(effects.clone(), Vec::new()),
    )
    .limits(Limits {
        max_context_bytes: 1024 * 1024,
        ..Limits::default()
    })
    .build()
    .unwrap();
    session.submit("inspect").await.unwrap();
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    assert!(!session.is_faulted());
    session.close().await.unwrap();
}
#[tokio::test]
async fn native_image_enters_context_as_data_and_audit_as_metadata_only() {
    let effects = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(vec![]));
    let (sender, mut records) = tokio::sync::mpsc::unbounded_channel();
    let session = Session::builder(
        Model {
            seen: seen.clone(),
            calls: vec![native_image_call()],
        },
        runtime(effects.clone(), vec![AttachmentType::Image]),
    )
    .limits(Limits {
        max_tool_output_bytes: 8,
        ..Limits::default()
    })
    .auditor(Arc::new(microcrab_auditor::ChannelAuditor::from_sender(
        sender,
    )))
    .build()
    .unwrap();
    session.submit("inspect").await.unwrap();
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    {
        let messages = seen.lock().unwrap();
        let result = messages[1]
            .items
            .iter()
            .find_map(|item| {
                if let ContentItem::Tool { content, parts, .. } = item {
                    Some((content, parts))
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(result.0, "caption");
        assert!(
            matches!(&result.1[0],InputPart::Image {source:ImageSource::Data {data,..}} if data==&png())
        );
    }
    let mut observed = false;
    while let Ok(record) = records.try_recv() {
        if let HookPayload::ToolResult {
            result: Some(result),
            error: None,
        } = record.payload
        {
            let metadata: Value = serde_json::from_str(&result).unwrap();
            assert_eq!(metadata["content"], "caption");
            assert_eq!(metadata["images"][0]["width"], 1);
            assert_eq!(metadata["images"][0]["byte_len"], png().len());
            assert!(metadata["images"][0].get("data").is_none());
            observed = true;
        }
    }
    assert!(observed);
    session.close().await.unwrap();
}

struct ImageReference {
    image: Vec<u8>,
    reads: Arc<Mutex<Vec<String>>>,
}

fn reference_call(id: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: "reference".into(),
        arguments,
        provider_metadata: None,
    }
}

#[async_trait::async_trait]
impl Reference for ImageReference {
    fn kind(&self) -> &str {
        "media"
    }

    fn capabilities(&self) -> ReferenceCapabilities {
        ReferenceCapabilities::read_only()
    }

    async fn load(&self, _: CancellationToken) -> Result<(), ReferenceError> {
        Ok(())
    }

    fn list(&self) -> Result<Vec<ReferenceEntry>, ReferenceError> {
        Ok(Vec::new())
    }

    fn projections(&self) -> Result<ReferenceProjection, ReferenceError> {
        Ok(ReferenceProjection::empty())
    }

    async fn expand(
        &self,
        id: &str,
        _: CancellationToken,
    ) -> Result<Option<ReferenceContent>, ReferenceError> {
        self.reads.lock().unwrap().push(id.to_owned());
        if id == "media-limited" {
            return Err(ReferenceError::limit("private adapter limit details"));
        }
        Ok((id == "media-png").then(|| {
            ReferenceContent::binary(id, "image/png", self.image.clone(), Some(1), Some(1))
        }))
    }
}

#[tokio::test]
async fn reference_expand_delivers_incident_size_and_allows_next_input() {
    let mut image = png();
    image.resize(131_634, 0);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runtime = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Reference)],
        Arc::new(AllowTools::new(["reference"])),
    )
    .unwrap();
    let session = Session::builder(
        Model {
            seen: seen.clone(),
            calls: vec![reference_call(
                "expand-png",
                json!({"action": "expand", "id": "media-png"}),
            )],
        },
        runtime,
    )
    .limits(Limits {
        max_tool_image_bytes: 64,
        ..Limits::default()
    })
    .references(vec![
        DynReference::new(ImageReference {
            image: image.clone(),
            reads: Arc::default(),
        })
        .unwrap(),
    ])
    .build()
    .unwrap();
    session.submit("inspect the attachment").await.unwrap();
    session.submit("continue").await.unwrap();
    assert!(!session.is_faulted());
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].tools[0].attachment_types, [AttachmentType::Image]);
        let mut results = seen[1].items.iter().filter_map(|item| match item {
            ContentItem::Tool {
                call_id,
                content,
                parts,
            } if call_id == "expand-png" => Some((content, parts)),
            _ => None,
        });
        let (content, parts) = results.next().unwrap();
        assert!(results.next().is_none());
        assert_eq!(
            parts,
            &[InputPart::Image {
                source: ImageSource::Data {
                    media_type: "image/png".into(),
                    data: image,
                }
            }]
        );
        let content: Value = serde_json::from_str(content).unwrap();
        assert_eq!(content["items"][0]["byte_len"], 131_634);
        assert_eq!(content["items"][0]["image_index"], 0);
    }
    session.close().await.unwrap();
}

#[tokio::test]
async fn reference_expand_limit_settles_only_its_call_and_allows_next_input() {
    let image = png();
    let reads = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runtime = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Reference)],
        Arc::new(AllowTools::new(["reference"])),
    )
    .unwrap();
    let session = Session::builder(
        Model {
            seen: seen.clone(),
            calls: vec![
                reference_call(
                    "limited",
                    json!({"action": "expand", "id": "media-limited"}),
                ),
                reference_call("sibling", json!({"action": "expand", "id": "media-png"})),
                reference_call(
                    "malformed",
                    json!({"action": "expand", "id": "media-png", "ids": ["media-png"]}),
                ),
            ],
        },
        runtime,
    )
    .references(vec![
        DynReference::new(ImageReference {
            image: image.clone(),
            reads: reads.clone(),
        })
        .unwrap(),
    ])
    .build()
    .unwrap();

    let answer = session.submit("expand the references").await.unwrap();
    assert_eq!(answer.content, "answer");
    assert_eq!(answer.rounds, 2);
    let follow_up = session.submit("continue").await.unwrap();
    assert_eq!(follow_up.content, "follow-up answer");
    assert_eq!(follow_up.rounds, 1);
    assert!(!session.is_faulted());
    assert!(!session.has_continuation());
    assert_eq!(*reads.lock().unwrap(), ["media-limited", "media-png"]);

    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        let results: Vec<_> = seen[1]
            .items
            .iter()
            .filter_map(|item| match item {
                ContentItem::Tool {
                    call_id,
                    content,
                    parts,
                } => Some((
                    call_id.as_str(),
                    serde_json::from_str::<Value>(content).unwrap(),
                    parts.as_slice(),
                )),
                _ => None,
            })
            .collect();
        let byte_len = image.len();
        let image_part = [InputPart::Image {
            source: ImageSource::Data {
                media_type: "image/png".into(),
                data: image,
            },
        }];
        let limit_reason = "Reference byte budget exceeded";
        let malformed_reason =
            "tool error: reference expand accepts either [redacted] or [redacted], not both";
        assert_eq!(
            results,
            [
                (
                    "limited",
                    json!({
                        "error": limit_reason,
                        "diagnostic": {
                            "code": "output_limit", "layer": "runtime", "phase": "output_validation",
                            "effects": "not_started", "reason": limit_reason,
                        },
                    }),
                    &[][..]
                ),
                (
                    "sibling",
                    json!({
                        "action": "expand",
                        "items": [{
                            "id": "media-png", "media_type": "image/png", "kind": "image",
                            "image_index": 0, "width": 1, "height": 1, "byte_len": byte_len,
                        }],
                    }),
                    image_part.as_slice()
                ),
                (
                    "malformed",
                    json!({
                        "error": malformed_reason,
                        "diagnostic": {
                            "code": "invalid_argument", "layer": "runtime", "phase": "validation",
                            "effects": "not_started", "reason": malformed_reason,
                        },
                    }),
                    &[][..]
                ),
            ],
        );
        assert!(matches!(
            seen[2]
                .items
                .iter()
                .rev()
                .find(|item| matches!(item, ContentItem::User { .. })),
            Some(ContentItem::User { parts, .. })
                if matches!(parts.as_slice(), [InputPart::Text { text }] if text == "continue")
        ));
    }
    session.close().await.unwrap();
}
