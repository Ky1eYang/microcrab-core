#![cfg(feature = "wasm")]

use super::{RecordingHost, component_source, context};
use crate::typed_agent_fixture::{self, InitializedTool as _};
use microcrab_session::{
    Error,
    runtime::{
        execution::ToolOutput,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::json;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn component(body: &str) -> Vec<u8> {
    let inline = typed_agent_fixture::resolved_text(
        &component_source("unreachable", 1),
        typed_agent_fixture::READY_INIT_BODY,
        &super::fixture_catalog(),
        0,
        true,
    );
    let (inline, _) = inline.trim_end().rsplit_once(')').unwrap();
    wat::parse_str(format!(r#"{inline}
      (alias export $fixture_session_types "attachment-type" (type $framed_attachment_type))
      (alias export $fixture_session_types "process-job" (type $framed_process_job))
      (alias export $fixture_session_types "stream-job" (type $framed_stream_job))
      (import "microcrab:agent/tool-content@0.13.0" (instance $content
        (export "attachment-type" (type $kind (eq $framed_attachment_type)))
        (export "invocation" (type $resource (sub resource)))
        (type $error (enum "unavailable" "invalid" "limit" "cancelled"))
        (export "transfer-error" (type $fault (eq $error)))
        (type $metadata (record (field "attachment-type" $kind) (field "media-type" string)))
        (export "attachment" (type $attachment (eq $metadata)))
        (type $bytes (list u8))
        (type $piece (variant (case "text" $bytes) (case "begin-attachment" $attachment)
          (case "attachment-bytes" $bytes) (case "end-attachment")))
        (export "result-piece" (type $result_piece (eq $piece)))
        (type $borrow (borrow $resource))
        (type $read (result $bytes (error $fault)))
        (type $write (result (error $fault)))
        (export "read-arguments" (func (param "call" $borrow) (param "max-bytes" u32) (result $read)))
        (export "write-result" (func (param "call" $borrow) (param "piece" $result_piece) (result $write)))))
      (alias export $content "invocation" (type $invocation))
      (alias export $content "read-arguments" (func $pull))
      (alias export $content "write-result" (func $push))
      (type $call (borrow $invocation))
      (type $final (option $fixture_failure))
      (type $completion (variant (case "final" $final)
        (case "process-job" $framed_process_job) (case "stream-job" $framed_stream_job)))
      (type $reply (result $completion (error $fixture_failure)))
      (core module $framed_memory_mod
        (memory (export "memory") 40)
        (data (i32.const 64) "application/octet-stream")
        (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 4096))
      (core instance $framed_memory (instantiate $framed_memory_mod))
      (core func $pull_core (canon lower (func $pull)
        (memory (core memory $framed_memory "memory")) (realloc (core func $framed_memory "realloc"))))
      (core func $push_core (canon lower (func $push) (memory (core memory $framed_memory "memory"))))
      (core func $drop_core (canon resource.drop $invocation))
      (core func $return_core (canon task.return (result $reply) (memory (core memory $framed_memory "memory"))))
      (core module $foreground_module
        (import "env" "memory" (memory 40))
        (import "env" "pull" (func $read (param i32 i32 i32)))
        (import "env" "push" (func $write (param i32 i32 i32 i32 i32 i32)))
        (import "env" "drop" (func $drop (param i32)))
        (import "env" "return" (func $return (param i32 i32 i64 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (func (export "invoke-framed") (param i32 i32) (param $call i32)
          (local $remaining i32)
          (block $eof (loop $more
            local.get $call i32.const 65536 i32.const 16 call $read
            i32.const 16 i32.load8_u if unreachable end
            i32.const 24 i32.load i32.eqz br_if $eof
            local.get $call i32.const 0 i32.const 20 i32.load i32.const 24 i32.load i32.const 0 i32.const 32 call $write
            i32.const 32 i32.load8_u if unreachable end
            br $more))
          {body}
          local.get $call call $drop
          i32.const 0 i32.const 0 i64.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0
          i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 call $return))
      (core instance $foreground (instantiate $foreground_module
        (with "env" (instance
          (export "memory" (memory $framed_memory "memory"))
          (export "pull" (func $pull_core)) (export "push" (func $push_core))
          (export "drop" (func $drop_core)) (export "return" (func $return_core))))))
      (type $invoke_framed (func async (param "name" string) (param "call" $call) (result $reply)))
      (func $framed_func (type $invoke_framed)
        (canon lift (core func $foreground "invoke-framed") async
          (memory (core memory $framed_memory "memory")) (realloc (core func $framed_memory "realloc"))))
      (instance $framed_exports
        (export "invocation" (type $invocation))
        (export "tool-failure" (type $fixture_failure))
        (export "process-job" (type $framed_process_job))
        (export "stream-job" (type $framed_stream_job))
        (export "completion" (type $completion))
        (export "invoke-framed" (func $framed_func)))
      (export "microcrab:agent/framed-invoke@0.13.0" (instance $framed_exports)))"#)).unwrap()
}

const BEGIN: &str = "local.get $call i32.const 1 i32.const 3 i32.const 64 i32.const 24 i32.const 32 call $write\n i32.const 32 i32.load8_u if unreachable end";

async fn run(
    body: &str,
    args: serde_json::Value,
    cancellation: CancellationToken,
) -> Result<ToolOutput, Error> {
    let agent = WasmAgent::load(
        &component(body),
        WasmLimits::default(),
        Arc::new(RecordingHost::default()),
    )?;
    agent.tools()[0]
        .execute_initialized(args, context(cancellation))
        .await
}

#[tokio::test]
async fn framed_invocation_preserves_large_arguments_text_and_media() {
    let args = json!({"text": "λ🦀".repeat(180_000)});
    let expected = serde_json::to_string(&args).unwrap();
    let body = format!(
        r#"{BEGIN}
        i32.const 4096 i32.const 171 i32.const 65536 memory.fill
        i32.const 17 local.set $remaining
        (loop $media
          local.get $call i32.const 2 i32.const 4096 i32.const 65536 i32.const 0 i32.const 32 call $write
          i32.const 32 i32.load8_u if unreachable end
          local.get $remaining i32.const 1 i32.sub local.tee $remaining br_if $media)
        local.get $call i32.const 3 i32.const 0 i32.const 0 i32.const 0 i32.const 32 call $write
        i32.const 32 i32.load8_u if unreachable end"#
    );
    let ToolOutput::Final(output) = run(&body, args, CancellationToken::new()).await.unwrap()
    else {
        panic!("expected ordinary final output");
    };
    assert!(expected.len() > 1024 * 1024);
    assert_eq!(output.content, expected);
    assert!(output.failure.is_none());
    assert_eq!(output.attachments.len(), 1);
    assert_eq!(output.attachments[0].media_type, "application/octet-stream");
    assert_eq!(output.attachments[0].data, vec![171; 65536 * 17]);
}

#[tokio::test]
async fn framed_invocation_rejects_incomplete_results_and_oversized_frames() {
    let error = run(BEGIN, json!({}), CancellationToken::new())
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("attachment incomplete"),
        "{error}"
    );
    let error = run(
        "local.get $call i32.const 0 i32.const 4096 i32.const 65537 i32.const 0 i32.const 32 call $write",
        json!({}), CancellationToken::new(),
    ).await.unwrap_err();
    assert!(error.to_string().contains("chunk length"), "{error}");
    let error = run(
        "local.get $call i32.const 0 i32.const 4096 i32.const 1048577 i32.const 0 i32.const 32 call $write",
        json!({}), CancellationToken::new(),
    ).await.unwrap_err();
    assert!(
        !error.to_string().contains("chunk length"),
        "fuel must reject before import validation: {error}"
    );
    assert!(
        matches!(error, Error::Wasm(_) | Error::Diagnostic(_)),
        "{error}"
    );
}

#[tokio::test]
async fn framed_invocation_cancels_after_argument_transfer() {
    let cancel = CancellationToken::new();
    let agent = WasmAgent::load(
        &component("(loop $wait br $wait)"),
        WasmLimits::default(),
        Arc::new(RecordingHost::default()),
    )
    .unwrap();
    let tool = &agent.tools()[0];
    let arguments = json!({"text":"included in the staged result"});
    let scope = tool
        .admitted_context(arguments.clone(), context(cancel.clone()))
        .await
        .unwrap();
    let cancel_task = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        cancel.cancel();
    });
    let error = tool.execute(arguments, scope.clone()).await.unwrap_err();
    cancel_task.await.unwrap();
    assert!(matches!(error, Error::Cancelled), "{error}");
    scope.fail_detached_execution(&error).await.unwrap();
}
