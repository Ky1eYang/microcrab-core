#![cfg(feature = "wasm")]
//! Integration tests for `v0.5.19` Rhai `session::request_compact` (self-compact)
//! and the unified settled Round-boundary pipeline.
use microcrab_agent_types::{AgentInfo, CompactTrigger, LifecycleEventKind};
use microcrab_auditor::{NoopAuditor, VariableView};
use microcrab_host_api::Host;
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Response, ToolCall, Usage};
use microcrab_session::{
    Auditor, ChildFactory, ChildSession, Children, Client, DelegateUsage, DynReference, Error,
    OwnedDelegateExecutor, Reference, ReferenceCapabilities, ReferenceContent, ReferenceEntry,
    ReferenceError, ReferenceProjection, Session, SessionKind,
    context::{AutoCompactionPolicy, Content, TokenEstimate, TokenEstimator},
    policy::{PermissionConfig, SessionPermission},
    runtime::{
        BuiltinTool, Runtime, ToolRegistration,
        execution::process::ProcessControl,
        journal::MemoryJournal,
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

struct FileBackedReadOnlyRef {
    path: std::path::PathBuf,
    loads: Arc<AtomicUsize>,
}

fn tool_call(id: &str, name: &str) -> ToolCall {
    ToolCall {
        id: id.into(),
        name: name.into(),
        arguments: json!({}),
        provider_metadata: None,
    }
}

#[async_trait::async_trait]
impl Reference for FileBackedReadOnlyRef {
    fn kind(&self) -> &str {
        "readonly_doc"
    }

    fn capabilities(&self) -> ReferenceCapabilities {
        let mut caps = ReferenceCapabilities::read_only();
        caps.refresh = true;
        caps
    }

    async fn load(&self, _cancel: CancellationToken) -> Result<(), ReferenceError> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn refresh(&self, _cancel: CancellationToken) -> Result<(), ReferenceError> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn list(&self) -> Result<Vec<ReferenceEntry>, ReferenceError> {
        Ok(vec![])
    }

    fn projections(&self) -> Result<ReferenceProjection, ReferenceError> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|err| ReferenceError::failed(err.to_string()))?;
        Ok(ReferenceProjection {
            exact: Some(json!({ "text": text })),
            short_model: None,
        })
    }

    async fn expand(
        &self,
        _id: &str,
        _cancel: CancellationToken,
    ) -> Result<Option<ReferenceContent>, ReferenceError> {
        Ok(None)
    }
}

struct ScriptedResponse {
    content: String,
    tool_calls: Vec<ToolCall>,
    usage: Usage,
}

impl ScriptedResponse {
    fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            tool_calls: vec![],
            usage: Usage::default(),
        }
    }

    fn tools(tool_calls: Vec<ToolCall>) -> Self {
        Self {
            content: String::new(),
            tool_calls,
            usage: Usage::default(),
        }
    }
}

struct ScriptedClient {
    replies: Mutex<VecDeque<ScriptedResponse>>,
    requests: Mutex<Vec<Content>>,
    calls: AtomicUsize,
}

impl ScriptedClient {
    fn new(replies: Vec<ScriptedResponse>) -> Self {
        Self {
            replies: Mutex::new(VecDeque::from(replies)),
            requests: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Client for ScriptedClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn Auditor,
        _vars: &dyn VariableView,
        _cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.requests.lock().unwrap().push(content.clone());
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let next = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| ScriptedResponse::text(format!("reply-{idx}")));
        Ok(Response {
            provider_metadata: None,
            content: next.content,
            tool_calls: next.tool_calls,
            usage: next.usage,
        })
    }
}

struct AlwaysHighPressureEstimator;

impl TokenEstimator for AlwaysHighPressureEstimator {
    fn estimate(&self, content: &Content) -> Result<Option<TokenEstimate>, Error> {
        let Some(mut estimate) =
            TokenEstimate::conservative_text(content, "fixture:model:default".into(), 40_000)?
        else {
            return Ok(None);
        };
        estimate.input_tokens = 39_500;
        Ok(Some(estimate))
    }
}

fn hex_escape(s: &str) -> String {
    s.bytes().map(|b| format!("\\{b:02x}")).collect()
}

const READY_INIT: &str = r#"
  (local $result i32)
  i32.const 0 i32.const 0 i32.const 4 i32.const 20 call $realloc
  local.tee $result i32.const 0 i32.const 20 memory.fill
  local.get $result
"#;

#[derive(Clone, Copy)]
enum SelfCompactHookMode {
    /// Asserts trigger == SelfTriggered & hint-json == Some; writes SELF_MEM.md + updates REF.md to v2;
    /// returns Compact(Some("SELF_REWRITTEN_SUMMARY")). BeforeEnterEpoch mounts SELF_MEM.md.
    PersistRewriteAndMount,
    /// Returns Ack on all subscribed events (used for Delegated & AutoSuppress tests).
    AckOnly,
    /// Returns Err(failure { code: "hook-fail", message: "disk full" }) on AfterCompactSummary.
    AbortAfterCompact,
}

fn self_compact_component_wat(
    events: &[LifecycleEventKind],
    hook_mode: SelfCompactHookMode,
) -> String {
    let event_names: Vec<&'static str> = events.iter().map(|e| e.as_str()).collect();
    let catalog = json!([{
        "name": "self-compact-agent",
        "modes": [
            {"name": "build", "role": "both"}
        ],
        "variables": {"rules": [], "hints": []},
        "tools": [
            {"name": "ping", "description": "ping tool", "parameters": {"type": "object"}},
            {"name": "self_compact", "description": "request self-compact", "parameters": {"type": "object"}},
            {"name": "dup_compact", "description": "call request_compact twice", "parameters": {"type": "object"}}
        ],
        "lifecycle_events": event_names
    }])
    .to_string();

    let escaped_catalog = hex_escape(&catalog);
    let ping_reply = "PING_RESULT_42";
    let escaped_ping = hex_escape(ping_reply);
    let self_script = r#"let r = session::request_compact(#{ instructions: "keep ping result", hint: #{ memory_file: "SELF_MEM.md" } }); if r.scheduled != true { throw "expected scheduled=true"; } "scheduled""#;
    let escaped_self = hex_escape(self_script);
    let dup_script =
        r#"let a = session::request_compact(); let b = session::request_compact(); "both""#;
    let escaped_dup = hex_escape(dup_script);
    let mount_script = r#"refs::mount_host([#{ path: "SELF_MEM.md", format: "markdown", target_kind: "references" }]); vars::set("before_enter_seen", "yes"); "ok""#;
    let escaped_mount = hex_escape(mount_script);

    let mem_path = "SELF_MEM.md";
    let mem_body = "# Self Compact Memory\nPERSISTED_MEMORY_BODY\n";
    let ref_path = "REF.md";
    let ref_v2 = "v2";
    let rewritten = "SELF_REWRITTEN_SUMMARY";
    let abort_code = "hook-fail";
    let abort_msg = "disk full";
    let ok_str = "ok";

    let escaped_mem_path = hex_escape(mem_path);
    let escaped_mem_body = hex_escape(mem_body);
    let escaped_ref_path = hex_escape(ref_path);
    let escaped_ref_v2 = hex_escape(ref_v2);
    let escaped_rewritten = hex_escape(rewritten);
    let escaped_abort_code = hex_escape(abort_code);
    let escaped_abort_msg = hex_escape(abort_msg);
    let escaped_ok = hex_escape(ok_str);

    let on_event_wat = match hook_mode {
        SelfCompactHookMode::AckOnly => {
            r#"(call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#.to_owned()
        }
        SelfCompactHookMode::AbortAfterCompact => format!(
            r#"
            (if (i32.eq (local.get $tag) (i32.const 0))
              (then
                (call $return
                  (i32.const 1)
                  (i32.const 10240) (i32.const {abort_code_len})
                  (i32.const 10496) (i32.const {abort_msg_len}))
                (return)))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            abort_code_len = abort_code.len(),
            abort_msg_len = abort_msg.len(),
        ),
        SelfCompactHookMode::PersistRewriteAndMount => format!(
            r#"
            ;; case 0: after-compact-summary
            (if (i32.eq (local.get $tag) (i32.const 0))
              (then
                ;; Verify trigger == SelfTriggered (enum index 2) and hint-json.has == 1 ($p7)
                (if (i32.ne (i32.wrap_i64 (local.get $p1)) (i32.const 2)) (then unreachable))
                (if (i32.ne (local.get $p7) (i32.const 1)) (then unreachable))
                ;; Write SELF_MEM.md and update REF.md to v2 so Stage 3 refresh picks it up
                (call $write (i32.const 7168) (i32.const {mem_path_len}) (i32.const 7424) (i32.const {mem_body_len}) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $write (i32.const 7680) (i32.const {ref_path_len}) (i32.const 7936) (i32.const {ref_v2_len}) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return
                  (i32.const 0)
                  (i32.const 1)
                  (i32.const 1)
                  (i32.const 8192)
                  (i32.const {rewritten_len}))
                (return)))
            ;; case 1: before-enter-epoch
            (if (i32.eq (local.get $tag) (i32.const 1))
              (then
                ;; Initial preparation precedes creation of the compact summary file.
                (if (i64.eqz (local.get $p1))
                  (then
                    (if (i64.ne (local.get $p2) (i64.const 4)) (then unreachable))
                    (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                    (return)))
                ;; Compact is the only subsequent transition in this fixture.
                (if (i64.ne (local.get $p2) (i64.const 0)) (then unreachable))
                (if (i64.ne (local.get $p1) (i64.const 1)) (then unreachable))
                (call $eval (i32.const 3072) (i32.const {mount_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                (return)))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            mem_path_len = mem_path.len(),
            mem_body_len = mem_body.len(),
            ref_path_len = ref_path.len(),
            ref_v2_len = ref_v2.len(),
            rewritten_len = rewritten.len(),
            mount_len = mount_script.len(),
        ),
    };

    let base = format!(
        r#"(component
      (import "microcrab:host/host-info@0.2.0" (instance $host
        (type $code (enum "absent" "unavailable" "rejected" "cancelled"))
        (export "communication-error-code" (type $code_public (eq $code)))
        (type $error (record (field "code" $code_public) (field "message" string)))
        (export "communication-error" (type $error_public (eq $error)))
        (export "host-info" (func (result (result string (error $error_public)))))))
      (alias export $host "host-info" (func $host_info))
      (import "microcrab:session/session@0.6.0" (instance $session
        (type $err_code_raw (enum "absent" "unavailable" "denied" "invalid-argument" "limit" "cancelled" "script-error"))
        (export "error-code" (type $err_code (eq $err_code_raw)))
        (type $err_raw (record (field "code" $err_code) (field "message" string)))
        (export "session-error" (type $serr (eq $err_raw)))
        (export "eval-rhai" (func (param "script" string) (param "args-json" (option string)) (result (result string (error $serr)))))))
      (alias export $session "eval-rhai" (func $eval))
      (import "microcrab:host/types@0.2.0" (instance $types
        (type $category (enum "not-found" "permission" "timeout" "cancelled" "conflict" "unsupported" "io"))
        (export "error-category" (type $category_public (eq $category)))
        (type $error (record (field "category" $category_public) (field "retryable" bool) (field "message" string)))
        (export "host-error" (type (eq $error)))))
      (alias export $types "host-error" (type $host_error))
      (import "microcrab:host/fs@0.2.0" (instance $fs
        (alias outer 1 $host_error (type $error))
        (export "host-error" (type $error_public (eq $error)))
        (export "atomic-write" (func (param "path" string) (param "data" (list u8))
          (result (result (error $error_public)))))))
      (alias export $fs "atomic-write" (func $atomic_write))

      (core module $storage
        (memory (export "memory") 4)
        (global $heap (mut i32) (i32.const 65536))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $old i32)
          global.get $heap local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and local.tee $old
          local.get 3 i32.add global.set $heap local.get $old))
      (core instance $memory (instantiate $storage))
      (core func $lower_info (canon lower (func $host_info)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core func $lower_eval (canon lower (func $eval)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core func $lower_write (canon lower (func $atomic_write)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))

      (core module $code
        (import "memory" "memory" (memory 4))
        (import "host" "info" (func $host_info (param i32)))
        (import "host" "eval" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (data (i32.const 1024) "{escaped_catalog}")
        (data (i32.const 4096) "{escaped_self}")
        (data (i32.const 5120) "{escaped_ping}")
        (data (i32.const 6144) "{escaped_ok}")
        (data (i32.const 9216) "{escaped_dup}")
        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func $err (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 1 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func $run_eval (param $sptr i32) (param $slen i32) (result i32)
          (call $eval (local.get $sptr) (local.get $slen) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
          (if (result i32) (i32.load8_u (i32.const 256))
            (then
              (call $err (i32.load (i32.const 264)) (i32.load (i32.const 268))))
            (else
              (call $ok (i32.load (i32.const 260)) (i32.load (i32.const 264))))))
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const {catalog_len} call $ok)
        (func (export "invoke")
          (param $hptr i32) (param $hlen i32) (param $nptr i32) (param $nlen i32) (param $aptr i32) (param $alen i32)
          (result i32)
          ;; 'p' = 112 -> ping
          (if (i32.eq (i32.load8_u (local.get $nptr)) (i32.const 112))
            (then (return (call $ok (i32.const 5120) (i32.const {ping_len})))))
          ;; 'd' = 100 -> dup_compact
          (if (i32.eq (i32.load8_u (local.get $nptr)) (i32.const 100))
            (then (return (call $run_eval (i32.const 9216) (i32.const {dup_len})))))
          ;; 's' = 115 -> self_compact
          (if (i32.eq (i32.load8_u (local.get $nptr)) (i32.const 115))
            (then (return (call $run_eval (i32.const 4096) (i32.const {self_len})))))
          i32.const 6144 i32.const {ok_len} call $ok))

      (core instance $functions
        (export "info" (func $lower_info))
        (export "eval" (func $lower_eval)))
      (core instance $instance (instantiate $code
        (with "memory" (instance $memory)) (with "host" (instance $functions))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc")))))"#,
        catalog_len = catalog.len(),
        ping_len = ping_reply.len(),
        dup_len = dup_script.len(),
        self_len = self_script.len(),
        ok_len = ok_str.len(),
    );

    let mut wrapped =
        crate::typed_agent_fixture::resolved_text(&base, READY_INIT, &catalog, 0, true);
    let export = format!(
        r#"
      (type $lc_trigger (enum "user" "auto" "self-triggered"))
      (type $lc_reason (enum "compact" "rollback" "environment-refresh" "protocol-change" "initial"))
      (type $lc_opt_str (option string))
      (type $lc_compact_ev (record
        (field "trigger" $lc_trigger)
        (field "summary" string)
        (field "instructions" $lc_opt_str)
        (field "hint-json" $lc_opt_str)))
      (type $lc_epoch_ev (record
        (field "epoch-id" u64)
        (field "reason" $lc_reason)))
      (type $lc_restored_ev (record (field "epoch-id" u64)))
      (type $lc_close_ev (record (field "epoch-id" u64)))
      (type $lc_turn_ev (record (field "epoch-id" u64) (field "turn-id" u64)))
      (type $lc_origin (enum "user" "framework" "agent" "external"))
      (type $lc_started_ev (record (field "epoch-id" u64) (field "turn-id" u64) (field "origin" $lc_origin)))
      (type $lc_settlement (enum "completed" "cancelled" "failed" "budget-ended"))
      (type $lc_ended_ev (record (field "epoch-id" u64) (field "turn-id" u64) (field "outcome" $lc_settlement)))
      (type $lc_mode_ev (record (field "from-mode" $lc_opt_str) (field "to-mode" string)))
      (type $lc_event (variant
        (case "after-compact-summary" $lc_compact_ev)
        (case "before-enter-epoch" $lc_epoch_ev)
        (case "on-session-restored" $lc_restored_ev)
        (case "before-session-close" $lc_close_ev)
        (case "on-turn-ended" $lc_ended_ev)
        (case "on-mode-changed" $lc_mode_ev)
        (case "before-turn-complete" $lc_turn_ev)
        (case "on-turn-started" $lc_started_ev)))
      (type $lc_decision (record (field "summary" $lc_opt_str)))
      (type $lc_outcome (variant (case "ack") (case "compact" $lc_decision)))
      (type $lc_failure (record (field "code" string) (field "message" string)))
      (type $lc_result (result $lc_outcome (error $lc_failure)))
      (core func $lc_return (canon task.return (result $lc_result)
        (memory (core memory $memory "memory")) string-encoding=utf8))
      (core module $lc_module
        (import "env" "memory" (memory 4))
        (import "env" "eval" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (import "env" "write" (func $write (param i32 i32 i32 i32 i32)))
        (import "env" "return" (func $return (param i32 i32 i32 i32 i32)))
        (data (i32.const 3072) "{escaped_mount}")
        (data (i32.const 7168) "{escaped_mem_path}")
        (data (i32.const 7424) "{escaped_mem_body}")
        (data (i32.const 7680) "{escaped_ref_path}")
        (data (i32.const 7936) "{escaped_ref_v2}")
        (data (i32.const 8192) "{escaped_rewritten}")
        (data (i32.const 10240) "{escaped_abort_code}")
        (data (i32.const 10496) "{escaped_abort_msg}")
        (func (export "on-event")
          (param $tag i32) (param $p1 i64) (param $p2 i64) (param $p3 i32) (param $p4 i32)
          (param $p5 i32) (param $p6 i32) (param $p7 i32) (param $p8 i32) (param $p9 i32)
          {on_event_wat}))
      (core instance $lc_env
        (export "memory" (memory $memory "memory"))
        (export "eval" (func $lower_eval))
        (export "write" (func $lower_write))
        (export "return" (func $lc_return)))
      (core instance $lc_core (instantiate $lc_module (with "env" (instance $lc_env))))
      (type $lc_func (func async (param "event" $lc_event) (result $lc_result)))
      (func $lc_on_event (type $lc_func)
        (canon lift (core func $lc_core "on-event")
          (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))
          string-encoding=utf8 async))
      (instance $lc_inst
        (export "compact-trigger" (type $lc_trigger))
        (export "epoch-reason" (type $lc_reason))
        (export "compact-summary-event" (type $lc_compact_ev))
        (export "enter-epoch-event" (type $lc_epoch_ev))
        (export "session-restored-event" (type $lc_restored_ev))
        (export "session-close-event" (type $lc_close_ev))
        (export "turn-settlement" (type $lc_settlement))
        (export "turn-ended-event" (type $lc_ended_ev))
        (export "turn-completion-event" (type $lc_turn_ev))
        (export "turn-origin" (type $lc_origin))
        (export "turn-started-event" (type $lc_started_ev))
        (export "mode-changed-event" (type $lc_mode_ev))
        (export "lifecycle-event" (type $lc_event))
        (export "compact-decision" (type $lc_decision))
        (export "lifecycle-outcome" (type $lc_outcome))
        (export "failure" (type $lc_failure))
        (export "on-event" (func $lc_on_event)))
      (export "microcrab:agent/lifecycle@0.13.0" (instance $lc_inst))
    )"#
    );
    wrapped.pop();
    wrapped.push_str(&export);
    wrapped
}

async fn build_self_compact_session(
    dir: &tempfile::TempDir,
    kind: SessionKind,
    events: &[LifecycleEventKind],
    hook_mode: SelfCompactHookMode,
    replies: Vec<ScriptedResponse>,
    refs: Vec<DynReference>,
    auto_compaction: Option<(AutoCompactionPolicy, Arc<dyn TokenEstimator>)>,
) -> (Session, Arc<ScriptedClient>, Arc<MemoryJournal>) {
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = self_compact_component_wat(events, hook_mode);
    let bytes = wat::parse_str(&wat).expect("valid self-compact WAT component");
    let agent = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let allowed = ["ping", "self_compact", "dup_compact"];
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(AllowTools::new(allowed)),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let perms = PermissionConfig {
        agent: "self-compact-agent".into(),
        mode: "build".into(),
        overrides: AllowTools::new(allowed).initial_overrides(),
        ..Default::default()
    };
    let journal = Arc::new(MemoryJournal::default());
    let client = Arc::new(ScriptedClient::new(replies));
    let mut builder = Session::builder_arc(client.clone(), runtime)
        .kind(kind)
        .journal_arc(journal.clone())
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .references(refs);
    if let Some((policy, estimator)) = auto_compaction {
        builder = builder.auto_compaction(policy, estimator);
    }
    let session = builder.build().unwrap();
    session.select_mode("build").await.unwrap();
    session.start().await.unwrap();
    (session, client, journal)
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_tool_and_self_compact_runs_unified_pipeline_and_refreshes_epoch_refs() {
    let dir = tempfile::TempDir::new().unwrap();
    let ref_path = dir.path().join("REF.md");
    std::fs::write(&ref_path, "v1").unwrap();
    let ref_loads = Arc::new(AtomicUsize::new(0));
    let ro_ref = DynReference::new(FileBackedReadOnlyRef {
        path: ref_path.clone(),
        loads: ref_loads.clone(),
    })
    .unwrap();

    let (session, client, _journal) = build_self_compact_session(
        &dir,
        SessionKind::Interactive,
        &[
            LifecycleEventKind::AfterCompactSummary,
            LifecycleEventKind::BeforeEnterEpoch,
        ],
        SelfCompactHookMode::PersistRewriteAndMount,
        vec![
            // Call 1 (Round 1): parallel sibling tool + self_compact request
            ScriptedResponse::tools(vec![
                tool_call("c_ping", "ping"),
                tool_call("c_sc", "self_compact"),
            ]),
            // Call 2 (Stage 1): summary OneShot
            ScriptedResponse::text("RAW_MODEL_SUMMARY"),
            // Call 3 (Round 2): final response in the compacted Epoch
            ScriptedResponse::text("DONE"),
        ],
        vec![ro_ref],
        None,
    )
    .await;

    let turn = session.submit("please run and compact").await.unwrap();
    assert_eq!(turn.content, "DONE");
    assert_eq!(client.calls.load(Ordering::SeqCst), 3);

    {
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].epoch, 0);
        assert_eq!(requests[1].epoch, 0);
        assert_eq!(requests[2].epoch, 1);
        // Stage 1 compact request must see the parallel `ping` tool output and requested instructions.
        let compact_req_json = serde_json::to_string(&requests[1]).unwrap();
        assert!(
            compact_req_json.contains("PING_RESULT_42"),
            "expected parallel ping result in Stage 1 compact request: {compact_req_json}"
        );
        assert!(
            compact_req_json.contains("keep ping result"),
            "expected custom instructions in Stage 1 compact request: {compact_req_json}"
        );

        // Round 2 follow-up request must see rewritten summary, refreshed read-only ref v2, and mounted SELF_MEM.md.
        let next_req_json = serde_json::to_string(&requests[2]).unwrap();
        assert!(
            next_req_json.contains("SELF_REWRITTEN_SUMMARY"),
            "expected rewritten summary in Round 2 request: {next_req_json}"
        );
        assert!(
            next_req_json.contains("v2"),
            "expected refreshed read-only REF.md=v2 in Round 2 request: {next_req_json}"
        );
        let next = serde_json::to_value(&requests[2]).unwrap();
        let expected_path = if cfg!(windows) {
            "self_mem.md"
        } else {
            "SELF_MEM.md"
        };
        assert!(
            next["items"].as_array().unwrap().iter().any(|item| {
                item.pointer("/State/state/references")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|references| {
                        references.iter().any(|reference| {
                            reference["path"] == expected_path
                                && reference["subjects"].as_array().is_some_and(|subjects| {
                                    subjects
                                        .iter()
                                        .any(|subject| subject["title"] == "Self Compact Memory")
                                })
                        })
                    })
            }),
            "expected hook-mounted {expected_path} with its markdown title in Round 2"
        );
    }
    let written_mem = std::fs::read_to_string(dir.path().join("SELF_MEM.md")).unwrap();
    assert!(written_mem.contains("PERSISTED_MEMORY_BODY"));

    let marker = session.compaction().expect("compaction marker installed");
    assert_eq!(marker.summary, "SELF_REWRITTEN_SUMMARY");
    assert_eq!(marker.trigger, Some(CompactTrigger::SelfTriggered));
    assert_eq!(session.state().epoch_id, 1);
    let snap = session.context_snapshot().unwrap();
    assert_eq!(snap.epoch, 1);
    assert!(!snap.pending_epoch);
    assert_eq!(
        session.state().variables.get("before_enter_seen"),
        Some(&json!("yes"))
    );
    assert!(ref_loads.load(Ordering::SeqCst) >= 2);
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn oneshot_denies_self_compact_while_delegated_child_allows_it_and_duplicate_in_round_hits_limit()
 {
    // 1. OneShot Session builder itself forbids installing an Agent/tool dispatch.
    let dir_one = tempfile::TempDir::new().unwrap();
    let host_one: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir_one.path(), Default::default()).unwrap());
    let wat_one = self_compact_component_wat(
        &[LifecycleEventKind::AfterCompactSummary],
        SelfCompactHookMode::AckOnly,
    );
    let bytes_one = wat::parse_str(&wat_one).unwrap();
    let agent_one = WasmAgent::load(&bytes_one, WasmLimits::default(), host_one.clone()).unwrap();
    let runtime_one = Runtime::new(
        agent_one
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(AllowTools::new(["self_compact"])),
    )
    .unwrap()
    .with_agent_binding(agent_one.lifecycle())
    .unwrap();
    let one_err = Session::builder_arc(Arc::new(ScriptedClient::new(vec![])), runtime_one)
        .kind(SessionKind::OneShot)
        .host(host_one)
        .agent(agent_one.agents()[0].clone())
        .build()
        .err()
        .expect("OneShot session must reject Agent/tool dispatch");
    assert!(
        one_err
            .to_string()
            .contains("one-shot functional Sessions cannot install Agent/tool dispatch"),
        "unexpected OneShot build error: {one_err}"
    );

    // 2. Delegated child Session allows self_compact, and duplicate request in same script hits Limit while first still executes.
    struct DelegatedFactory {
        wasm_bytes: Vec<u8>,
        host: Arc<dyn Host>,
        child_client: Arc<ScriptedClient>,
        spawned: Mutex<Vec<Session>>,
    }

    #[async_trait::async_trait]
    impl ChildFactory for DelegatedFactory {
        async fn create(
            &self,
            _: Option<&str>,
            target: &str,
            requested_mode: Option<&str>,
            _: &str,
            processes: Arc<dyn ProcessControl>,
        ) -> Result<ChildSession, Error> {
            let agent =
                WasmAgent::load(&self.wasm_bytes, WasmLimits::default(), self.host.clone())?;
            let info: AgentInfo = agent
                .agents()
                .iter()
                .find(|a| a.name == target)
                .cloned()
                .ok_or_else(|| Error::config("unknown child target"))?;
            let mode = requested_mode
                .map(str::to_owned)
                .unwrap_or_else(|| info.modes[0].name.clone());
            let allowed = ["ping", "self_compact", "dup_compact"];
            let runtime = Runtime::new(
                agent
                    .tools()
                    .into_iter()
                    .map(ToolRegistration::Wasm)
                    .collect(),
                Arc::new(AllowTools::new(allowed)),
            )?
            .with_agent_binding(agent.lifecycle())?;
            let perms = PermissionConfig {
                agent: info.name.clone(),
                mode: mode.clone(),
                overrides: AllowTools::new(allowed).initial_overrides(),
                ..Default::default()
            };
            let id = "delegated-sc-child".to_owned();
            let session = Session::builder_arc(self.child_client.clone(), runtime)
                .session_id(id.clone())
                .kind(SessionKind::Delegated)
                .is_main(false)
                .processes_parent(processes)
                .journal_arc(Arc::new(MemoryJournal::default()))
                .host(self.host.clone())
                .agent(info)
                .permissions(perms)
                .build()?;
            self.spawned.lock().unwrap().push(session.clone());
            struct NoopUsage;
            impl DelegateUsage for NoopUsage {
                fn total(&self) -> Usage {
                    Usage::default()
                }
            }
            Ok(ChildSession {
                id,
                session,
                mode,
                ledger: Arc::new(NoopUsage),
                auditor: Arc::new(NoopAuditor),
            })
        }
    }

    let dir_del = tempfile::TempDir::new().unwrap();
    let host_del: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir_del.path(), Default::default()).unwrap());
    let wat_del = self_compact_component_wat(
        &[LifecycleEventKind::AfterCompactSummary],
        SelfCompactHookMode::AckOnly,
    );
    // Both owners must bind the same bytes. Only Delegate creation sets the
    // child's invocation marker; New leaves the parent instance unmarked.
    let child_setup = READY_INIT.replacen(
        "(local $result i32)",
        "(local $result i32) local.get $origin i32.const 2 i32.eq if i32.const 32768 i32.const 1 i32.store else local.get $origin if unreachable end end",
        1,
    );
    assert!(wat_del.contains(READY_INIT));
    // The child must actually run creation before its first invocation.
    let guarded = wat_del.replacen(READY_INIT, &child_setup, 1).replacen(
        ";; 'd' = 100 -> dup_compact",
        "i32.const 32768 i32.load i32.const 1 i32.ne if unreachable end",
        1,
    );
    assert!(guarded.contains("i32.const 32768 i32.load"));
    let component = wat::parse_str(guarded).unwrap();
    let parent_agent =
        WasmAgent::load(&component, WasmLimits::default(), host_del.clone()).unwrap();
    let child_client = Arc::new(ScriptedClient::new(vec![
        ScriptedResponse::tools(vec![tool_call("c_dup", "dup_compact")]),
        ScriptedResponse::text("DELEGATED_SUMMARY"),
        ScriptedResponse::text("delegated finished"),
    ]));
    let factory = Arc::new(DelegatedFactory {
        wasm_bytes: component,
        host: host_del.clone(),
        child_client: child_client.clone(),
        spawned: Mutex::new(vec![]),
    });
    let executor = Arc::new(OwnedDelegateExecutor::new(
        Children::default(),
        factory.clone(),
    ));
    let mut parent_tools: Vec<ToolRegistration> = parent_agent
        .tools()
        .into_iter()
        .map(ToolRegistration::Wasm)
        .collect();
    parent_tools.push(ToolRegistration::Builtin(BuiltinTool::Delegate));
    let parent_runtime = Runtime::new(
        parent_tools,
        Arc::new(AllowTools::new([
            "ping",
            "self_compact",
            "dup_compact",
            "delegate",
        ])),
    )
    .unwrap()
    .with_agent_binding(parent_agent.lifecycle())
    .unwrap()
    .with_delegate_executor(executor);
    let parent_perms = PermissionConfig {
        agent: "self-compact-agent".into(),
        mode: "build".into(),
        overrides: AllowTools::new(["ping", "self_compact", "dup_compact", "delegate"])
            .initial_overrides(),
        ..Default::default()
    };
    let parent_client = Arc::new(ScriptedClient::new(vec![
        ScriptedResponse::tools(vec![ToolCall {
            id: "c_del".into(),
            name: "delegate".into(),
            arguments: json!({
                "action": "start",
                "target": "self-compact-agent",
                "mode": "build",
                "input": "compact inside delegated child",
                "interaction": "return"
            }),
            provider_metadata: None,
        }]),
        ScriptedResponse::text("parent waiting"),
        ScriptedResponse::text("parent completed"),
    ]));
    let info = parent_agent.agents()[0].clone();
    let parent = Session::builder_arc(parent_client.clone(), parent_runtime)
        .journal_arc(Arc::new(MemoryJournal::default()))
        .host(host_del)
        .agent(info.clone())
        .catalog(vec![info])
        .permissions(parent_perms)
        .build()
        .unwrap();
    parent.select_mode("build").await.unwrap();
    parent.start().await.unwrap();
    let mut changes = parent.executions().subscribe();
    let mut parent_res = parent.submit("delegate to child").await;
    while matches!(parent_res, Err(Error::StateObservationConflict)) {
        parent_res = parent.resume().await;
    }
    parent_res.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while parent.executions().has_pending() {
            changes.changed().await.unwrap();
        }
    })
    .await
    .expect("delegated child execution timed out");

    let parent_r2 = serde_json::to_string(&parent_client.requests.lock().unwrap()[1]).unwrap();
    let child = factory
        .spawned
        .lock()
        .unwrap()
        .pop()
        .unwrap_or_else(|| panic!("child not spawned; parent round 2 request: {parent_r2}"));
    assert_eq!(child.kind(), SessionKind::Delegated);
    let child_activity = child.subscribe_activity().borrow().clone();
    assert_eq!(
        child_client.calls.load(Ordering::SeqCst),
        3,
        "child_activity={child_activity:?}, parent_r2={parent_r2}"
    );
    {
        let del_reqs = child_client.requests.lock().unwrap();
        let dup_err_json = serde_json::to_string(&del_reqs[1]).unwrap();
        assert!(
            dup_err_json.contains("Unattended round budget exhausted")
                || dup_err_json.contains("already requested in this Round"),
            "expected duplicate request limit error surfaced in tool result/compact context: {dup_err_json}"
        );
    }
    let marker = child.compaction().expect("delegated compaction installed");
    assert_eq!(marker.summary, "DELEGATED_SUMMARY");
    assert_eq!(marker.trigger, Some(CompactTrigger::SelfTriggered));
    let _ = child.close().await;
    parent.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn self_compact_suppresses_auto_compaction_in_same_round() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut r1 = ScriptedResponse::tools(vec![tool_call("c_sc", "self_compact")]);
    r1.usage = Usage {
        input_tokens: Some(34_000),
        output_tokens: Some(7),
        samples: 1,
        ..Default::default()
    };
    let policy = AutoCompactionPolicy {
        enabled: true,
        turn_threshold: 0.01,
        round_threshold: 0.02,
        headroom_tokens: 0,
    };
    let (session, client, _j) = build_self_compact_session(
        &dir,
        SessionKind::Interactive,
        &[LifecycleEventKind::AfterCompactSummary],
        SelfCompactHookMode::AckOnly,
        vec![
            r1,
            ScriptedResponse::text("SELF_OVER_AUTO_SUMMARY"),
            ScriptedResponse::text("DONE_NO_DOUBLE_COMPACT"),
        ],
        vec![],
        Some((policy, Arc::new(AlwaysHighPressureEstimator))),
    )
    .await;

    let turn = session.submit("trigger both").await.unwrap();
    assert_eq!(turn.content, "DONE_NO_DOUBLE_COMPACT");
    // Exactly 3 calls (R1 -> 1 self_compact -> R2), never 4 (no double auto-compact).
    assert_eq!(client.calls.load(Ordering::SeqCst), 3);
    let marker = session.compaction().expect("compaction installed");
    assert_eq!(marker.summary, "SELF_OVER_AUTO_SUMMARY");
    assert_eq!(marker.trigger, Some(CompactTrigger::SelfTriggered));
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn after_compact_summary_error_aborts_self_compact_atomically_leaving_settled_round_intact() {
    let dir = tempfile::TempDir::new().unwrap();
    let (session, _client, _journal) = build_self_compact_session(
        &dir,
        SessionKind::Interactive,
        &[LifecycleEventKind::AfterCompactSummary],
        SelfCompactHookMode::AbortAfterCompact,
        vec![
            ScriptedResponse::tools(vec![
                tool_call("c_ping", "ping"),
                tool_call("c_sc", "self_compact"),
            ]),
            ScriptedResponse::text("DRAFT_THAT_HOOK_WILL_REJECT"),
            ScriptedResponse::text("NEXT_TURN_STILL_WORKS"),
        ],
        vec![],
        None,
    )
    .await;

    let err = session.submit("ping and fail compact").await.unwrap_err();
    let err_str = err.to_string();
    assert!(
        err_str.contains("hook-fail") || err_str.contains("disk full"),
        "expected hook failure surfaced cleanly, got: {err_str}"
    );
    assert!(
        session.compaction().is_none(),
        "aborted self-compact must not install CompactionMarker"
    );
    let snap = session.context_snapshot().unwrap();
    assert!(!snap.pending_epoch);
    assert!(
        session.has_continuation(),
        "settled Round continuation should be preserved after clean hook abort"
    );
    let settled_json = serde_json::to_string(&snap.items).unwrap();
    assert!(
        settled_json.contains("PING_RESULT_42"),
        "settled Round parallel ping result must remain intact after abort: {settled_json}"
    );

    // WASM Store & Session must remain unpoisoned/unfaulted: resume() continues cleanly.
    let next = session.resume().await.unwrap();
    assert_eq!(next.content, "NEXT_TURN_STILL_WORKS");
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn same_turn_second_self_compact_hits_limit_while_next_turn_and_recovery_allow_it() {
    let dir = tempfile::TempDir::new().unwrap();
    let (session, client, _journal) = build_self_compact_session(
        &dir,
        SessionKind::Interactive,
        &[LifecycleEventKind::AfterCompactSummary],
        SelfCompactHookMode::AckOnly,
        vec![
            // Warmup Turn 0
            ScriptedResponse::text("WARMUP_DONE"),
            // Turn 1 R1: first self_compact -> succeeds to Epoch 1
            ScriptedResponse::tools(vec![tool_call("c_t1_1", "self_compact")]),
            ScriptedResponse::text("EPOCH_1_SUMMARY"),
            // Turn 1 R2 (same Turn!): second self_compact -> hits per-Turn Limit
            ScriptedResponse::tools(vec![tool_call("c_t1_2", "self_compact")]),
            ScriptedResponse::text("TURN_1_DONE"),
            // Turn 2 R1 (new Turn): self_compact -> allowed, transitions to Epoch 2
            ScriptedResponse::tools(vec![tool_call("c_t2_1", "self_compact")]),
            ScriptedResponse::text("EPOCH_2_SUMMARY"),
            ScriptedResponse::text("TURN_2_DONE"),
            // Turn 3 R1 (after recover to pre_epoch0): self_compact -> transitions to Epoch 1
            ScriptedResponse::tools(vec![tool_call("c_t3_1", "self_compact")]),
            ScriptedResponse::text("POST_RECOVER_SUMMARY"),
            ScriptedResponse::text("TURN_3_DONE"),
        ],
        vec![],
        None,
    )
    .await;

    assert_eq!(
        session.submit("warmup").await.unwrap().content,
        "WARMUP_DONE"
    );
    let pre_epoch0 = session.checkpoint().await.unwrap();

    let t1 = session.submit("turn 1").await.unwrap();
    assert_eq!(t1.content, "TURN_1_DONE");
    assert_eq!(session.state().epoch_id, 1);

    let t2 = session.submit("turn 2").await.unwrap();
    assert_eq!(t2.content, "TURN_2_DONE");
    assert_eq!(session.state().epoch_id, 2);

    // Recover onto settled pre-compact checkpoint and verify self-compact works cleanly again.
    session.recover(pre_epoch0).await.unwrap();
    assert_eq!(session.state().epoch_id, 0);
    let t3 = session.submit("turn after recover").await.unwrap();
    assert_eq!(t3.content, "TURN_3_DONE");
    assert_eq!(session.state().epoch_id, 1);

    {
        let reqs = client.requests.lock().unwrap();
        // reqs[4] is Turn 1 R3 receiving tool output from the denied 2nd self_compact in Turn 1.
        let t1_r3 = serde_json::to_string(&reqs[4]).unwrap();
        assert!(
            t1_r3.contains("Unattended round budget exhausted"),
            "expected per-Turn self-compact Limit in Turn 1 R3: {t1_r3}"
        );
        assert_eq!(reqs[4].epoch, 1);
        assert_eq!(reqs[7].epoch, 2);
        assert_eq!(reqs[10].epoch, 1);
    }
    session.close().await.unwrap();
}
