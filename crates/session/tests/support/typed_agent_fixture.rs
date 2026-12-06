//! Typed 0.11 fixture ABI for Final-only handwritten components.
//!
//! Older fixture bodies deliberately exercise small core functions. This adapter
//! preserves their content/trap/import behavior while lifting the actual typed
//! Final result. It is test construction code, never runtime result inference.
use microcrab_session::runtime::execution::ToolOutput;

/// Direct embedding fixtures register the actual tool and obtain the same opaque
/// Runtime admission used by Session. Initialization has independent authority.
#[async_trait::async_trait]
pub trait InitializedTool: Send + Sync {
    async fn execute_initialized(
        &self,
        arguments: serde_json::Value,
        context: microcrab_session::runtime::tool::ToolContext,
    ) -> Result<ToolOutput, microcrab_session::Error>;
    async fn admitted_context(
        &self,
        arguments: serde_json::Value,
        context: microcrab_session::runtime::tool::ToolContext,
    ) -> Result<microcrab_session::runtime::tool::ToolContext, microcrab_session::Error>;
}
#[async_trait::async_trait]
impl InitializedTool for std::sync::Arc<dyn microcrab_session::runtime::tool::Tool> {
    async fn execute_initialized(
        &self,
        arguments: serde_json::Value,
        context: microcrab_session::runtime::tool::ToolContext,
    ) -> Result<ToolOutput, microcrab_session::Error> {
        let context = self.admitted_context(arguments.clone(), context).await?;
        let result = self.execute(arguments, context.clone()).await;
        match &result {
            Ok(output) => context.complete_detached_output(output).await?,
            Err(error) => context.fail_detached_execution(error).await?,
        }
        result
    }
    async fn admitted_context(
        &self,
        arguments: serde_json::Value,
        mut context: microcrab_session::runtime::tool::ToolContext,
    ) -> Result<microcrab_session::runtime::tool::ToolContext, microcrab_session::Error> {
        use microcrab_session::{
            policy::Action,
            runtime::{Runtime, ToolRegistration, tool::AllowTools},
        };
        static ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let attempt = ATTEMPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let runtime = Runtime::new(
            vec![ToolRegistration::Wasm(self.clone())],
            std::sync::Arc::new(AllowTools::new([self.definition().name])),
        )?;
        let controller = runtime.permission_controller();
        let snapshot = controller.snapshot().map_err(admission_error)?;
        let mut config = snapshot.config;
        config.initialization = Action::Allow;
        runtime
            .replace_permissions(snapshot.revision, config)
            .map_err(admission_error)?;
        if context.call_id.is_empty() {
            context.call_id = format!("fixture-call-{attempt}");
        }
        context.tool = self.definition().name;
        context.ensure_detached_execution()?;
        let issuer = issuer();
        runtime
            .admit_invocation(
                &microcrab_protocol::ToolCall {
                    provider_metadata: None,
                    id: context.call_id.clone(),
                    name: context.tool.clone(),
                    arguments: arguments.clone(),
                },
                &mut context,
                &issuer,
            )
            .await
            .map_err(admission_error)?;
        if let Some(lifecycle) = self.wasm_lifecycle() {
            let mut init = context.clone();
            init.subject = microcrab_session::policy::InvocationSubject::AgentInit {
                component: lifecycle.component().into(),
                generation: lifecycle.generation(&context.state)?,
                attempt,
            };
            init.tool.clear();
            init.call_id = format!("fixture-init-{attempt}");
            init.execution_id = None;
            init.execution_progress = None;
            init.cancellation = context.cancellation.child_token();
            init.admission = None;
            init.ensure_detached_execution()?;
            runtime
                .admit_initialization(&lifecycle, &mut init, &issuer)
                .await
                .map_err(admission_error)?;
            match lifecycle.initialize(init.clone()).await {
                Ok(_excluded) => {
                    init.complete_detached_output(&ToolOutput::text("ready"))
                        .await?
                }
                Err(error) => {
                    init.fail_detached_execution(&error).await?;
                    return Err(error);
                }
            }
        }
        Ok(context)
    }
}

#[allow(dead_code)]
pub fn admission_error(
    error: microcrab_session::policy::PermissionError,
) -> microcrab_session::Error {
    match error {
        microcrab_session::policy::PermissionError::Cancelled => {
            microcrab_session::Error::Cancelled
        }
        error => {
            microcrab_session::Error::denied_with_private(error.public_reason(), error.to_string())
        }
    }
}

pub fn issuer() -> microcrab_session::context::Content {
    microcrab_session::context::Content {
        epoch: 0,
        subagent: None,
        system: "Direct WASM fixture admission".into(),
        items: vec![],
        tools: vec![],
        max_output_tokens: 1024,
        max_bytes: 65536,
        turn_id: None,
        round: None,
    }
}

// Shared WAT fixture targets use different subsets of the helpers.
#[allow(dead_code)]
pub fn final_text(output: ToolOutput) -> String {
    match output {
        ToolOutput::Final(output) => {
            assert!(
                output.failure.is_none(),
                "expected a successful Final fixture result"
            );
            output.content
        }
        ToolOutput::Buffered(_) => panic!("expected Final fixture output"),
    }
}

pub const READY_INIT_BODY: &str = r#"
  (local $result i32)
  i32.const 0 i32.const 0 i32.const 4 i32.const 20 call $realloc
  local.tee $result i32.const 0 i32.const 20 memory.fill
  local.get $result
"#;

pub fn component(text: &str) -> Vec<u8> {
    component_with_init(text, READY_INIT_BODY)
}

/// The supplied core body must return a canonical init-result pointer. It may
/// call $invoke (the original fixture entry) to exercise imported operations.
pub fn component_with_init(text: &str, init_body: &str) -> Vec<u8> {
    wat::parse_str(component_text_with_init(text, init_body))
        .expect("valid typed 0.11 fixture component")
}

pub fn component_text_with_init(text: &str, init_body: &str) -> String {
    component_text_with_abi(text, init_body, false)
}

pub fn component_legacy(text: &str) -> Vec<u8> {
    wat::parse_str(component_text_with_abi(text, READY_INIT_BODY, true))
        .expect("valid typed 0.10 fixture component")
}

fn component_text_with_abi(text: &str, init_body: &str, legacy: bool) -> String {
    let desc_start = text
        .find("(func (export \"describe\") (param \"host-info\"")
        .expect("fixture exports describe");
    let invoke_start = text
        .find("(func (export \"invoke\") (param \"host-info\"")
        .expect("fixture exports invoke");
    let invoke = &text[invoke_start..];
    let core_start = invoke
        .find("(canon lift (core func ")
        .expect("invoke canonical lift")
        + "(canon lift (core func ".len();
    let source = &invoke[core_start..];
    let source_instance = source.split_whitespace().next().unwrap();
    let memory_start = invoke.find("(memory (core memory ").expect("invoke memory")
        + "(memory (core memory ".len();
    let memory_instance = invoke[memory_start..].split_whitespace().next().unwrap();
    let realloc_start =
        invoke.find("(realloc (core func ").expect("invoke realloc") + "(realloc (core func ".len();
    let realloc_instance = invoke[realloc_start..].split_whitespace().next().unwrap();
    let post_return_binding = if let Some(pr_start) = invoke.find("(post-return (core func ") {
        let after = &invoke[pr_start + "(post-return (core func ".len()..];
        let mut parts = after.splitn(3, |c: char| c.is_whitespace() || c == ')');
        let pr_inst = parts.next().unwrap();
        let pr_fn = parts.next().unwrap();
        Some((pr_inst.to_string(), pr_fn.to_string()))
    } else {
        None
    };
    let host_info_import = if text.contains("\"microcrab:host/host-info@0.2.0\"") {
        ""
    } else {
        r#"
      (import "microcrab:host/host-info@0.2.0" (instance $fixture_host_info
        (type $comm_err_code (enum "absent" "unavailable" "rejected" "cancelled"))
        (export "communication-error-code" (type $comm_err_code_exp (eq $comm_err_code)))
        (type $comm_err (record (field "code" $comm_err_code_exp) (field "message" string)))
        (export "communication-error" (type $comm_err_exp (eq $comm_err)))
        (type $host_info_res (result string (error $comm_err_exp)))
        (export "host-info" (func (result $host_info_res)))
      ))
"#
    };
    let session_types = if legacy {
        "microcrab:session/types@0.5.0"
    } else {
        "microcrab:session/types@0.6.0"
    };
    let media = if legacy {
        r#"(type $media_raw (record (field "media-type" string) (field "data" (list u8))))"#
    } else {
        r#"(type $attachment_kind_raw (enum "image" "audio" "video" "binary"))
        (export "attachment-type" (type $attachment_kind (eq $attachment_kind_raw)))
        (type $media_raw (record (field "attachment-type" $attachment_kind)
          (field "media-type" string) (field "data" (list u8))))"#
    };
    let types = format!(
        r#"{host_info_import}
      (import "{session_types}" (instance $fixture_session_types
        (type $kind_raw (enum "failed" "timeout" "cancelled"))
        (export "failure-kind" (type $kind (eq $kind_raw)))
        (type $failure_raw (record (field "kind" $kind)
          (field "code" string) (field "message" string) (field "retryable" bool)))
        (export "tool-failure" (type $failure (eq $failure_raw)))
        {media}
        (export "media-attachment" (type $media (eq $media_raw)))
        (type $final_raw (record (field "content" string) (field "failure" (option $failure))
          (field "attachments" (list $media))))
        (export "final-output" (type $final (eq $final_raw)))
        (type $opt_u32 (option u32))
        (type $ph_raw (record (field "id" u64) (field "pid" $opt_u32)))
        (export "process-handle" (type $ph (eq $ph_raw)))
        (type $bytes (list u8))
        (type $opt_str (option string))
        (type $pj_raw (record (field "process" $ph) (field "initial-stdout" $bytes)
          (field "initial-stderr" $bytes) (field "truncated" bool)
          (field "include-initial" bool) (field "private-media-type" $opt_str)))
        (export "process-job" (type $pj (eq $pj_raw)))
        (type $chunk_raw (record (field "channel" string) (field "content" string)))
        (export "output-chunk" (type $chunk (eq $chunk_raw)))
        (type $events_stream (stream $chunk))
        (type $term_res (result (error $failure)))
        (type $term_future (future $term_res))
        (type $sj_raw (record (field "initial" string) (field "events" $events_stream) (field "terminal" $term_future)))
        (export "stream-job" (type $sj (eq $sj_raw)))
        (type $output_raw (variant (case "final" $final) (case "process-job" $pj) (case "stream-job" $sj)))
        (export "tool-output" (type (eq $output_raw)))))
      (alias export $fixture_session_types "tool-failure" (type $fixture_failure_alias))
      (import "tool-failure" (type $fixture_failure (eq $fixture_failure_alias)))
      (alias export $fixture_session_types "tool-output" (type $fixture_output_alias))
      (import "tool-output" (type $fixture_output (eq $fixture_output_alias)))
      (type $fixture_init_error_raw (record (field "code" string) (field "message" string)))
      (import "init-error" (type $fixture_init_error (eq $fixture_init_error_raw)))
      (type $fixture_init_result_raw (variant (case "ready") (case "failed" $fixture_init_error)))
      (import "init-result" (type $fixture_init_result (eq $fixture_init_result_raw)))
"#
    );
    let host_info_alias = if text.contains("\"microcrab:host/host-info@0.2.0\"") {
        // Fixture declared its own import; expect $host instance.
        "(alias export $host \"host-info\" (func $fixture_host_info_fn))"
    } else {
        "(alias export $fixture_host_info \"host-info\" (func $fixture_host_info_fn))"
    };
    let host_info_binding = format!(
        r#"
      {host_info_alias}
      (core func $fixture_host_info_core (canon lower (func $fixture_host_info_fn)
        (memory (core memory {memory_instance} "memory"))
        (realloc (core func {realloc_instance} "realloc"))
        string-encoding=utf8))"#
    );
    let post_return_core = match &post_return_binding {
        Some((pr_inst, pr_fn)) => {
            format!("(alias core export {pr_inst} {pr_fn} (core func $fixture_source_post_return))")
        }
        None => "(core module $fixture_nop_mod (func (export \"post_return\") (param i32)))\n      (core instance $fixture_nop_inst (instantiate $fixture_nop_mod))\n      (alias core export $fixture_nop_inst \"post_return\" (core func $fixture_source_post_return))".to_string(),
    };
    let adapter = format!(
        r#"
      {host_info_binding}
      (core func $fixture_task_return_init (canon task.return (result $fixture_init_result)
        (memory (core memory {memory_instance} "memory")) string-encoding=utf8))
      (type $fixture_invoke_ret (result $fixture_output (error $fixture_failure)))
      (core func $fixture_task_return_invoke (canon task.return (result $fixture_invoke_ret)
        (memory (core memory {memory_instance} "memory")) string-encoding=utf8))
      (core module $fixture_adapter_module
        (import "env" "host_info" (func $host_info (param i32)))
        (import "env" "task_return_init" (func $task_return_init (param i32 i32 i32 i32 i32)))
        (import "env" "task_return_invoke" (func $task_return_invoke (param i32 i32 i64 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32)))
        (import "source" "memory" (memory 0))
        (import "source" "describe" (func $describe (param i32 i32) (result i32)))
        (import "source" "invoke" (func $invoke (param i32 i32 i32 i32 i32 i32) (result i32)))
        (import "source" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
        (import "source" "post_return" (func $post_return (param i32)))
        (func $get_host_info (result i32)
          (local $hp i32)
          i32.const 0 i32.const 0 i32.const 4 i32.const 16 call $realloc
          local.tee $hp
          call $host_info
          local.get $hp i32.load8_u
          if
            local.get $hp i32.const 4 i32.add i32.const 0 i32.store
            local.get $hp i32.const 8 i32.add i32.const 0 i32.store
          end
          local.get $hp)
        (func (export "describe") (result i32)
          (local $hp i32)
          call $get_host_info local.set $hp
          local.get $hp i32.const 4 i32.add i32.load
          local.get $hp i32.const 8 i32.add i32.load
          call $describe)
        (func $inner_init (result i32) {init_body})
        (func (export "init")
          (local $old i32)
          call $inner_init local.set $old
          local.get $old i32.load8_u
          local.get $old i32.const 4 i32.add i32.load
          local.get $old i32.const 8 i32.add i32.load
          local.get $old i32.const 12 i32.add i32.load
          local.get $old i32.const 16 i32.add i32.load
          call $task_return_init)
        (func (export "invoke") (param $name_ptr i32) (param $name_len i32) (param $args_ptr i32) (param $args_len i32)
          (local $hp i32) (local $old i32) (local $code i32)
          call $get_host_info local.set $hp
          local.get $hp i32.const 4 i32.add i32.load
          local.get $hp i32.const 8 i32.add i32.load
          local.get $name_ptr local.get $name_len local.get $args_ptr local.get $args_len
          call $invoke local.set $old
          local.get $old i32.load8_u
          if
            i32.const 0 i32.const 0 i32.const 1 i32.const 16 call $realloc
            local.tee $code
            i64.const 0x5f65727574786966 i64.store
            local.get $code i32.const 8 i32.add i32.const 0x6c696166 i32.store
            local.get $code i32.const 12 i32.add i32.const 0x6465 i32.store16
            i32.const 1
            i32.const 0
            local.get $code i64.extend_i32_u
            i32.const 14
            local.get $old i32.const 4 i32.add i32.load
            local.get $old i32.const 8 i32.add i32.load
            i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0
            call $task_return_invoke
          else
            i32.const 0
            i32.const 0
            local.get $old i32.const 4 i32.add i32.load i64.extend_i32_u
            local.get $old i32.const 8 i32.add i32.load
            i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0
            call $task_return_invoke
          end
          local.get $old call $post_return))
      (alias core export {source_instance} "describe" (core func $fixture_source_describe))
      (alias core export {source_instance} "invoke" (core func $fixture_source_invoke))
      (alias core export {memory_instance} "memory" (core memory $fixture_source_memory))
      (alias core export {realloc_instance} "realloc" (core func $fixture_source_realloc))
      {post_return_core}
      (core instance $fixture_adapter (instantiate $fixture_adapter_module
        (with "env" (instance
          (export "host_info" (func $fixture_host_info_core))
          (export "task_return_init" (func $fixture_task_return_init))
          (export "task_return_invoke" (func $fixture_task_return_invoke))))
        (with "source" (instance
          (export "memory" (memory $fixture_source_memory))
          (export "describe" (func $fixture_source_describe))
          (export "invoke" (func $fixture_source_invoke))
          (export "realloc" (func $fixture_source_realloc))
          (export "post_return" (func $fixture_source_post_return))))))
      (type $fixture_init_ty (func async (result $fixture_init_result)))
      (func (export "init") (type $fixture_init_ty)
        (canon lift (core func $fixture_adapter "init")
          (memory (core memory {memory_instance} "memory"))
          string-encoding=utf8 async))
"#
    );
    let middle = text[desc_start..invoke_start]
        .replacen(
            "(func (export \"describe\") (param \"host-info\" string)",
            "(func (export \"describe\")",
            1,
        )
        .replacen(
            &format!("(canon lift (core func {source_instance} \"describe\")"),
            "(canon lift (core func $fixture_adapter \"describe\")",
            1,
        );
    let invoke = if let Some(pr_start) = invoke.find("(post-return (core func ") {
        let bytes = invoke.as_bytes();
        let mut depth = 0usize;
        let mut pr_end = pr_start;
        for (i, &b) in bytes[pr_start..].iter().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        pr_end = pr_start + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        format!("{}{}", &invoke[..pr_start], &invoke[pr_end..])
    } else {
        invoke.to_string()
    };
    let invoke = invoke
        .replacen(
            "(func (export \"invoke\") (param \"host-info\" string) (param \"name\" string) (param \"arguments\" string)\n        (result (result string (error string)))",
            "(type $fixture_invoke_ty (func async (param \"name\" string) (param \"arguments\" string) (result $fixture_invoke_ret)))\n      (func (export \"invoke\") (type $fixture_invoke_ty)",
            1,
        )
        .replacen(
            "(func (export \"invoke\") (param \"host-info\" string) (param \"name\" string) (param \"arguments\" string)\r\n        (result (result string (error string)))",
            "(type $fixture_invoke_ty (func async (param \"name\" string) (param \"arguments\" string) (result $fixture_invoke_ret)))\r\n      (func (export \"invoke\") (type $fixture_invoke_ty)",
            1,
        )
        .replacen(
            "(param \"host-info\" string) (param \"name\" string) (param \"arguments\" string)\n         (result (result string (error string)))",
            "(type $fixture_invoke_ty_inline (func async (param \"name\" string) (param \"arguments\" string) (result $fixture_invoke_ret)))",
            1,
        )
        .replacen(
            "(param \"host-info\" string) (param \"name\" string) (param \"arguments\" string)\r\n         (result (result string (error string)))",
            "(type $fixture_invoke_ty_inline (func async (param \"name\" string) (param \"arguments\" string) (result $fixture_invoke_ret)))",
            1,
        );
    let invoke = if invoke.contains("$fixture_invoke_ty") {
        invoke
    } else {
        // Normalize any whitespace between (export "invoke") and (result ...).
        let lift_pos = invoke.find("(canon lift").expect("invoke canon lift");
        format!(
            "(type $fixture_invoke_ty (func async (param \"name\" string) (param \"arguments\" string) (result $fixture_invoke_ret)))\n      (func (export \"invoke\") (type $fixture_invoke_ty)\n        {}",
            &invoke[lift_pos..]
        )
    };
    let invoke = invoke
        .replacen(
            &format!("(canon lift (core func {source_instance} \"invoke\")"),
            "(canon lift (core func $fixture_adapter \"invoke\")",
            1,
        )
        .replacen(
            "(realloc (core func ",
            "string-encoding=utf8 async (realloc (core func ",
            1,
        );
    let mut typed = String::with_capacity(text.len() + types.len() + adapter.len());
    typed.push_str(&text[..desc_start]);
    typed.push_str(&adapter);
    typed.push_str(&middle);
    typed.push_str(&invoke);
    typed.replacen("(component", &format!("(component{types}"), 1)
}
