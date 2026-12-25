//! Typed 0.13 fixture ABI for Final-only handwritten components.
//!
//! Older fixture bodies deliberately exercise small core functions. This adapter
//! preserves their content/trap/import behavior while lifting the actual typed
//! Final result. It is test construction code, never runtime result inference.
use microcrab_session::runtime::execution::ToolOutput;

/// Load built `universal.wasm` from env override, `CARGO_TARGET_DIR`, or standard workspace paths.
pub(crate) fn universal_wasm_bytes() -> Vec<u8> {
    if let Some(path) = std::env::var_os("MICROCRAB_UNIVERSAL_WASM") {
        return std::fs::read(path).expect("read MICROCRAB_UNIVERSAL_WASM");
    }
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
        let candidate = std::path::PathBuf::from(target_dir).join("universal.wasm");
        if candidate.is_file() {
            return std::fs::read(candidate).expect("read CARGO_TARGET_DIR/universal.wasm");
        }
    }
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "../../../target/root-build/core/universal.wasm",
        "../../target/universal.wasm",
        "../../../target/universal.wasm",
    ] {
        let candidate = manifest_dir.join(rel);
        if candidate.is_file() {
            return std::fs::read(candidate).expect("read built universal.wasm");
        }
    }
    panic!(
        "universal.wasm not found; build it with `cargo xtask wasm agents -p microcrab-agent-universal --release` or set MICROCRAB_UNIVERSAL_WASM"
    );
}

/// Admit Resolve with the selected Host so maintained Guests may probe available tools.
pub(crate) async fn resolve_guest(
    bytes: &[u8],
    host: std::sync::Arc<dyn microcrab_host_api::Host>,
    agent: &str,
    mode: &str,
    bootstrap: Option<&microcrab_session::runtime::wasm::ResolveBootstrap>,
) -> microcrab_session::runtime::wasm::WasmAgent {
    use microcrab_session::{
        SessionState,
        execution::process::ProcessRegistry,
        runtime::{
            Runtime,
            tool::{DenyAll, ToolContext},
            wasm::{WasmAgent, WasmLimits},
        },
    };
    let limits = WasmLimits::default();
    let prepared = match bootstrap {
        Some(view) => WasmAgent::prepare_restored(bytes, limits, host.clone(), agent, mode, view),
        None => WasmAgent::prepare_selected(bytes, limits, host.clone(), agent, mode),
    }
    .unwrap();
    let runtime = Runtime::new(vec![], std::sync::Arc::new(DenyAll)).unwrap();
    let mut ctx = ToolContext::detached(SessionState::new(Default::default()), Default::default());
    ctx.session_id = format!("{agent}-resolve-test");
    ctx.processes = ProcessRegistry::new(ctx.session_id.clone(), Some(host), Default::default());
    ctx.agent = agent.into();
    ctx.mode = Some(mode.into());
    ctx.subject = prepared.resolution_subject();
    ctx.call_id = format!("resolve:{mode}");
    ctx.ensure_detached_execution().unwrap();
    let resolved = prepared.resolve(&runtime, ctx.clone()).await.unwrap();
    ctx.complete_detached_output(&ToolOutput::text("resolved"))
        .await
        .unwrap();
    resolved
}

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
        use microcrab_session::runtime::{Runtime, ToolRegistration, tool::AllowTools};
        static ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let attempt = ATTEMPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let runtime = Runtime::new(
            vec![ToolRegistration::Wasm(self.clone())],
            std::sync::Arc::new(AllowTools::new([self.definition().name])),
        )?;
        let runtime = match self.wasm_lifecycle() {
            Some(binding) => runtime.with_agent_binding(binding)?,
            None => runtime,
        };
        let controller = runtime.permission_controller();
        let snapshot = controller.snapshot().map_err(admission_error)?;
        let config = snapshot.config;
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
                .admit_initialization(&lifecycle, &mut init)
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

/// Keep the fixture's Host calls and traps, but expose only the current
/// preparation ABI. Separate memory keeps payloads clear of fixture scratch data.
pub fn resolved_text(
    text: &str,
    init: &str,
    catalog: &str,
    selected: usize,
    section: bool,
) -> String {
    resolved_abi(text, init, catalog, selected, section, false, None)
}

pub fn resolved_component(text: &str, init: &str, catalog: &str) -> Vec<u8> {
    wat::parse_str(resolved_text(text, init, catalog, 0, true)).expect("valid Resolve fixture")
}

/// The probe returns a nonzero word at result + 12 to select the alternate payload.
pub fn varying_component(text: &str, catalog: &str, alternate: &str) -> Vec<u8> {
    wat::parse_str(resolved_abi(
        text,
        READY_INIT_BODY,
        catalog,
        0,
        true,
        false,
        Some(alternate),
    ))
    .expect("valid environment-dependent Resolve fixture")
}

fn resolution_parts(catalog: &str, selected: usize) -> (Vec<serde_json::Value>, Vec<u8>, Vec<u8>) {
    use serde_json::{Value, json};
    // Preserve malformed values so that rejection is exercised by the loader.
    let mut agents: Vec<Value> = serde_json::from_str(catalog).expect("fixture JSON");
    let mut identities = Vec::new();
    let mut resolved = Vec::new();
    let mut projection = Vec::new();
    for (index, agent) in agents.iter_mut().enumerate() {
        let name = agent["name"].take();
        let mut modes = agent["modes"].take();
        let mut permissions = Vec::new();
        for mode in modes.as_array_mut().unwrap() {
            let fields = mode.as_object_mut().unwrap();
            fields.entry("prompt").or_insert(json!(""));
            fields.entry("description").or_insert(json!(""));
            if let Some(rules) = fields.remove("permissions")
                && rules != json!([])
            {
                permissions.push(json!({"mode": mode["name"], "permissions": rules}));
            }
        }
        let identity = json!({"name":name, "modes":modes});
        if selected == index {
            let mode = &modes[0]["name"];
            let fields = agent.as_object_mut().unwrap();
            fields.remove("name");
            fields.remove("modes");
            let tools = fields.remove("tools").unwrap();
            if tools != json!([]) || !permissions.is_empty() {
                projection = serde_json::to_vec(&json!({
                    "agent":name, "mode":mode, "tools":tools, "permissions":permissions,
                }))
                .unwrap();
            }
            agent["identity"] = identity.clone();
            agent["mode"] = mode.clone();
            agent["availability"] = json!("ready");
            resolved = serde_json::to_vec(agent).unwrap();
        }
        identities.push(identity);
    }
    (identities, resolved, projection)
}

fn resolved_abi(
    text: &str,
    init: &str,
    catalog: &str,
    selected: usize,
    section: bool,
    legacy: bool,
    alternate: Option<&str>,
) -> String {
    let (identities, resolved, projection) = resolution_parts(catalog, selected);
    let escape = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|b| format!("\\{b:02x}"))
            .collect::<String>()
    };
    let outer = if section {
        format!(
            r#"(@custom "microcrab:agent-catalog@1" "{}")"#,
            escape(&serde_json::to_vec(&identities).unwrap())
        )
    } else {
        String::new()
    };
    let project = if projection.is_empty() {
        ""
    } else {
        r#"
      (func (export "project-tools") (result $resolution_result)
        (canon lift (core func $prepare "project") (memory (core memory $payload "memory"))))"#
    };
    let projected_at = 32 + resolved.len();
    let mut heap = projected_at + projection.len();
    let mut alternate_data = String::new();
    let mut select_payload = String::new();
    let mut project_payload = String::new();
    // A multi-mode fixture must report the requested mode in both exports.
    // Keep the selected projection beside its Resolve result on this instance.
    if alternate.is_none()
        && let Some(modes) = identities
            .get(selected)
            .and_then(|agent| agent["modes"].as_array())
    {
        for mode in modes.iter().skip(1) {
            let Some(name) = mode["name"].as_str() else {
                continue;
            };
            let for_mode = |payload: &[u8]| {
                if payload.is_empty() {
                    return Vec::new();
                }
                let mut value: serde_json::Value = serde_json::from_slice(payload).unwrap();
                value["mode"] = mode["name"].clone();
                serde_json::to_vec(&value).unwrap()
            };
            let metadata = for_mode(&resolved);
            let tools = for_mode(&projection);
            let start = heap;
            let tool_start = start + metadata.len();
            heap = tool_start + tools.len();
            alternate_data.push_str(&format!(
                r#"(data (i32.const {start}) "{}") (data (i32.const {tool_start}) "{}")"#,
                escape(&metadata),
                escape(&tools)
            ));
            let mut matches = format!("local.get 3 i32.const {} i32.eq", name.len());
            for (offset, byte) in name.bytes().enumerate() {
                matches.push_str(&format!(
                    " local.get 2 i32.load8_u offset={offset} i32.const {byte} i32.eq i32.and"
                ));
            }
            select_payload.push_str(&format!(
                r#"
              {matches} if
                i32.const 16 i32.const {tool_start} i32.store
                i32.const 0 i32.const {start} i32.const {} call $return return
              end"#,
                metadata.len()
            ));
            project_payload.push_str(&format!(
                r#"
              i32.const 16 i32.load i32.const {tool_start} i32.eq if
                i32.const 4 i32.const {tool_start} i32.store
                i32.const 8 i32.const {} i32.store i32.const 0 return
              end"#,
                tools.len()
            ));
        }
    }
    if let Some(alternate) = alternate {
        let (other, metadata, tools) = resolution_parts(alternate, selected);
        assert_eq!(identities, other);
        assert_eq!(projection.is_empty(), tools.is_empty());
        let start = heap;
        let tool_start = start + metadata.len();
        heap = tool_start + tools.len();
        alternate_data = format!(
            r#"(data (i32.const {start}) "{}") (data (i32.const {tool_start}) "{}")"#,
            escape(&metadata),
            escape(&tools)
        );
        select_payload = format!(
            r#"
          local.get $result i32.load 1 offset=12
          if
            i32.const 16 i32.const 1 i32.store
            i32.const 0 i32.const {start} i32.const {} call $return return
          end"#,
            metadata.len()
        );
        project_payload = format!(
            r#"
          i32.const 16 i32.load
          if
            i32.const 4 i32.const {tool_start} i32.store
            i32.const 8 i32.const {} i32.store i32.const 0 return
          end"#,
            tools.len()
        );
    }
    let exports = format!(
        r#"
      {outer}
      (type $resolution_result (result string (error string)))
      (core module $payload_module
        (memory (export "memory") {pages})
        (global $next (mut i32) (i32.const {heap}))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          global.get $next global.get $next local.get 3 i32.add global.set $next)
        (data (i32.const 32) "{metadata}")
        {alternate_data}
        (data (i32.const {projected_at}) "{tools}"))
      (core instance $payload (instantiate $payload_module))
      (core func $resolution_return (canon task.return (result $resolution_result)
        (memory (core memory $payload "memory")) string-encoding=utf8))
      (core module $prepare_module
        (import "env" "memory" (memory 1))
        (import "env" "source" (memory 0))
        (import "env" "probe" (func $probe (result i32)))
        (import "env" "return" (func $return (param i32 i32 i32)))
        (func (export "resolve") (param i32 i32 i32 i32 i32 i32)
          (local $result i32) (local $len i32)
          call $probe local.tee $result i32.load8_u 1
          if
            local.get $result i32.load 1 offset=8 local.set $len
            i32.const 32 local.get $result i32.load 1 offset=4 local.get $len memory.copy 0 1
            i32.const 1 i32.const 32 local.get $len call $return return
          end
          {select_payload}
          i32.const 0 i32.const 32 i32.const {metadata_len} call $return)
        (func (export "project") (result i32)
          {project_payload}
          i32.const 4 i32.const {projected_at} i32.store
          i32.const 8 i32.const {tools_len} i32.store i32.const 0))
      (core instance $prepare (instantiate $prepare_module (with "env" (instance
        (export "memory" (memory $payload "memory"))
        (export "source" (memory $fixture_source_memory))
        (export "probe" (func $fixture_adapter "describe"))
        (export "return" (func $resolution_return))))))
      (type $resolve_ty (func async (param "agent" string) (param "mode" string)
        (param "bootstrap" string) (result $resolution_result)))
      (func (export "resolve") (type $resolve_ty)
        (canon lift (core func $prepare "resolve") (memory (core memory $payload "memory"))
          (realloc (core func $payload "realloc")) string-encoding=utf8 async))
      {project}
    "#,
        pages = heap.div_ceil(65536) + 1,
        metadata = escape(&resolved),
        tools = escape(&projection),
        metadata_len = resolved.len(),
        tools_len = projection.len()
    );
    component_text_with_abi(text, init, legacy, &exports)
}

pub fn component_legacy(text: &str, catalog: &str) -> Vec<u8> {
    wat::parse_str(resolved_abi(
        text,
        READY_INIT_BODY,
        catalog,
        0,
        true,
        true,
        None,
    ))
    .expect("Resolve fixture with retired Session types")
}

fn component_text_with_abi(text: &str, init_body: &str, legacy: bool, exports: &str) -> String {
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
      (type $origin_raw (enum "new" "fork" "delegate"))
      (import "creation-origin" (type $origin (eq $origin_raw)))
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
        (func $inner_init (param $origin i32) (result i32) {init_body})
        (func (export "on-session-created") (param $origin i32)
          (local $old i32)
          local.get $origin call $inner_init local.set $old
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
      (type $fixture_init_ty (func async (param "origin" $origin) (result $fixture_init_result)))
      (func (export "on-session-created") (type $fixture_init_ty)
        (canon lift (core func $fixture_adapter "on-session-created")
          (memory (core memory {memory_instance} "memory"))
          string-encoding=utf8 async))
"#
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
    typed.push_str(exports);
    typed.push_str(&invoke);
    typed.replacen("(component", &format!("(component{types}"), 1)
}
