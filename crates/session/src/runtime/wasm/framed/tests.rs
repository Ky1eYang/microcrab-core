use super::*;

#[test]
fn framed_staging_preserves_text_and_typed_media_across_frame_boundaries() {
    let text = "é🦀".repeat(FRAME_BYTES / 3 * 9 + 9);
    let media: Vec<u8> = (0..(FRAME_BYTES * 18 + 1))
        .map(|i| (i % 251) as u8)
        .collect();
    let mut staged = StagedResult::new(4 * 1024 * 1024);
    for bytes in text.as_bytes().chunks(FRAME_BYTES - 1) {
        staged.text(bytes).unwrap();
    }
    staged
        .begin_attachment(Attachment {
            attachment_type: abi::AttachmentType::Binary,
            media_type: "application/octet-stream".into(),
        })
        .unwrap();
    for bytes in media.chunks(FRAME_BYTES) {
        staged.attachment_bytes(bytes).unwrap();
    }
    staged.end_attachment().unwrap();
    let output = staged.finish(None).unwrap();
    assert!(output.content.len() > 1024 * 1024);
    assert!(output.attachments[0].data.len() > 1024 * 1024);
    assert_eq!(output.content, text);
    assert_eq!(output.attachments.len(), 1);
    assert_eq!(output.attachments[0].media_type, "application/octet-stream");
    assert_eq!(output.attachments[0].data, media);
}

#[test]
fn framed_staging_rejects_incomplete_or_invalid_content() {
    let mut staged = StagedResult::new(FRAME_BYTES);
    staged
        .begin_attachment(Attachment {
            attachment_type: abi::AttachmentType::Image,
            media_type: "image/png".into(),
        })
        .unwrap();
    assert!(staged.text(b"late text").is_err());
    assert!(
        staged
            .finish(None)
            .unwrap_err()
            .to_string()
            .contains("incomplete")
    );

    let mut invalid_text = StagedResult::new(FRAME_BYTES);
    invalid_text.text(&[0xc3]).unwrap();
    assert!(
        invalid_text
            .finish(None)
            .unwrap_err()
            .to_string()
            .contains("UTF-8")
    );
}

#[test]
fn framed_staging_checks_cumulative_bytes_before_append() {
    let mut staged = StagedResult::new(FRAME_BYTES + 1);
    staged.text(&vec![0; FRAME_BYTES]).unwrap();
    assert!(matches!(staged.text(&[0, 1]), Err(Error::Limit(_))));
    staged.text(&[2]).unwrap();
    assert_eq!(staged.text.len(), FRAME_BYTES + 1);
    assert_eq!(staged.text[FRAME_BYTES], 2);
}

#[tokio::test]
async fn framed_import_checks_the_current_guest_task() {
    let mut config = wasmtime::Config::new();
    config
        .wasm_component_model(true)
        .wasm_component_model_async(true)
        .wasm_component_model_async_stackful(true);
    let engine = wasmtime::Engine::new(&config).unwrap();
    let mut state = super::super::tests::runtime_state(true);
    state.deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut store = Store::new(&engine, state);
    let component = wat::parse_str(r#"(component
      (import "microcrab:agent/tool-content@0.12.0" (instance $content
        (export "invocation" (type $resource (sub resource)))
        (type $code_raw (enum "unavailable" "invalid" "limit" "cancelled"))
        (export "transfer-error" (type $code (eq $code_raw)))
        (type $read (result (list u8) (error $code)))
        (export "read-arguments" (func (param "call" (borrow $resource)) (param "max-bytes" u32) (result $read)))))
      (alias export $content "invocation" (type $resource))
      (alias export $content "read-arguments" (func $read))
      (core module $mem
        (memory (export "memory") 1)
        (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 64))
      (core instance $mem (instantiate $mem))
      (core func $read (canon lower (func $read)
        (memory (core memory $mem "memory")) (realloc (core func $mem "realloc"))))
      (core func $drop (canon resource.drop $resource))
      (core func $return (canon task.return (result u32)))
      (core module $core
        (import "env" "memory" (memory 1))
        (import "env" "read" (func $read (param i32 i32 i32)))
        (import "env" "drop" (func $drop (param i32)))
        (import "env" "return" (func $return (param i32)))
        (func (export "probe") (param i32)
          local.get 0 i32.const 1 i32.const 0 call $read
          local.get 0 call $drop
          i32.const 0 i32.load8_u call $return))
      (core instance $i (instantiate $core (with "env" (instance
        (export "memory" (memory $mem "memory"))
        (export "read" (func $read))
        (export "drop" (func $drop))
        (export "return" (func $return))))))
      (type $probe (func async (param "call" (borrow $resource)) (result u32)))
      (func (export "probe") (type $probe)
        (canon lift (core func $i "probe") async)))"#).unwrap();
    let component = wasmtime::component::Component::new(&engine, component).unwrap();
    let mut linker = Linker::new(&engine);
    link(&mut linker, microcrab_agent_wit::TOOL_CONTENT_INTERFACE).unwrap();
    let instance = linker
        .instantiate_async(&mut store, &component)
        .await
        .unwrap();
    let probe = instance
        .get_typed_func::<(Resource<Invocation>,), (u32,)>(&mut store, "probe")
        .unwrap();
    store
        .run_concurrent(async |accessor| {
            let (expected, foreign) = accessor.with(|mut access| {
                let expected = probe
                    .start_call_concurrent(
                        access.as_context_mut(),
                        (Resource::new_borrow(CALL_REP),),
                    )
                    .unwrap();
                let foreign = probe
                    .start_call_concurrent(
                        access.as_context_mut(),
                        (Resource::new_borrow(CALL_REP),),
                    )
                    .unwrap();
                access.data_mut().framed_content = Some(Content {
                    task: expected.task(),
                    arguments: "{}".into(),
                    offset: 0,
                    observed_eof: false,
                    output: StagedResult::new(FRAME_BYTES),
                });
                (expected, foreign)
            });
            assert_eq!(
                probe
                    .finish_call_concurrent(accessor, foreign)
                    .await
                    .unwrap(),
                (1,)
            );
            assert_eq!(
                probe
                    .finish_call_concurrent(accessor, expected)
                    .await
                    .unwrap(),
                (0,)
            );
            accessor.with(|mut access| {
                assert_eq!(access.data_mut().framed_content.take().unwrap().offset, 1);
            });
            assert_eq!(
                probe
                    .call_concurrent(accessor, (Resource::new_borrow(CALL_REP),))
                    .await
                    .unwrap(),
                (1,)
            );
        })
        .await
        .unwrap();
}
