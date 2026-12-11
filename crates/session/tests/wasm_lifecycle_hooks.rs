#![cfg(feature = "wasm")]
//! Integration tests for `microcrab:agent/lifecycle@0.11.2` hooks, `AgentLifecycle` admission,
//! cross-Epoch read-only reference refresh, atomic abort, and zero-overhead subscription filtering.
use microcrab_agent_types::LifecycleEventKind;
use microcrab_auditor::VariableView;
use microcrab_host_api::Host;
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Response, Usage};
use microcrab_session::{
    Auditor, Client, DynReference, Reference, ReferenceCapabilities, ReferenceContent, ReferenceEntry,
    ReferenceError, ReferenceProjection, Session,
    context::{Content, ContentItem},
    policy::{Action, PermissionConfig, SessionPermission},
    runtime::{
        Runtime, ToolRegistration,
        journal::MemoryJournal,
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

struct FileBackedReadOnlyRef {
    path: std::path::PathBuf,
    loads: AtomicUsize,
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

struct RecordingClient {
    replies: Mutex<Vec<String>>,
    requests: Mutex<Vec<Content>>,
    calls: AtomicUsize,
}

impl RecordingClient {
    fn new(replies: Vec<&str>) -> Self {
        Self {
            replies: Mutex::new(replies.into_iter().rev().map(str::to_owned).collect()),
            requests: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Client for RecordingClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn Auditor,
        _vars: &dyn VariableView,
        _cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.requests.lock().unwrap().push(content.clone());
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| format!("reply-{idx}"));
        Ok(Response {
            provider_metadata: None,
            content: reply,
            tool_calls: vec![],
            usage: Usage::default(),
        })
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
enum HookMode {
    /// AfterCompactSummary -> atomic_write MEMORY.md + rewrite summary; BeforeEnterEpoch -> mount_host + vars::set
    CompactRewriteAndMount,
    /// AfterCompactSummary -> Err(failure { code: "hook_abort", message: "blocked by hook" })
    AbortOnCompact,
    /// BeforeEnterEpoch -> Err(failure { code: "epoch_abort", message: "epoch blocked" })
    AbortOnBeforeEnterEpoch,
    /// OnSessionRestored / OnTurnEnded / OnModeChanged -> vars::set + Ack; BeforeSessionClose -> write CLOSED_MARKER.txt + Err(failure)
    BoundariesAndCloseFail,
    /// Traps if on-event is ever invoked
    TrapIfCalled,
}

fn lifecycle_component_wat(events: &[LifecycleEventKind], mode: HookMode) -> String {
    let event_names: Vec<&'static str> = events.iter().map(|e| e.as_str()).collect();
    let catalog = json!([{
        "name": "hook-agent",
        "modes": [
            {"name": "build", "role": "both"},
            {"name": "plan", "role": "both"}
        ],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "ping", "description": "test tool", "parameters": {"type": "object"}}],
        "lifecycle_events": event_names
    }])
    .to_string();

    let escaped_catalog = hex_escape(&catalog);
    let mount_script = r#"refs::mount_host([#{ path: "MEMORY.md", format: "markdown", target_kind: "references" }]); vars::set("hook_epoch_entered", "yes"); "ok""#;
    let turn_end_script = r#"vars::set("turn_ended_seen", "yes"); "ok""#;
    let mode_script = r#"vars::set("mode_changed_seen", "yes"); "ok""#;
    let restored_script = r#"vars::set("restored_seen", "yes"); "ok""#;

    let escaped_mount = hex_escape(mount_script);
    let escaped_turn = hex_escape(turn_end_script);
    let escaped_mode = hex_escape(mode_script);
    let escaped_restored = hex_escape(restored_script);
    let mem_path = hex_escape("MEMORY.md");
    let mem_body = hex_escape("# Hook Memory\nWritten in after-compact-summary\n");
    let close_path = hex_escape("CLOSED_MARKER.txt");
    let close_body = hex_escape("closed_via_hook");
    let rewritten = hex_escape("REWRITTEN_SUMMARY");
    let abort_code = hex_escape("hook_abort");
    let abort_msg = hex_escape("blocked by hook");
    let close_code = hex_escape("close_hook_err");
    let close_msg = hex_escape("best effort close");
    let ok_str = hex_escape("ok");

    let on_event_wat = match mode {
        HookMode::TrapIfCalled => "unreachable".to_owned(),
        HookMode::AbortOnCompact => format!(
            r#"
            (call $return
              (i32.const 1)
              (i32.const 10240) (i32.const {abort_code_len})
              (i32.const 10496) (i32.const {abort_msg_len}))"#,
            abort_code_len = "hook_abort".len(),
            abort_msg_len = "blocked by hook".len(),
        ),
        HookMode::AbortOnBeforeEnterEpoch => format!(
            r#"
            (if (i32.eq (local.get $tag) (i32.const 1))
              (then
                (call $return
                  (i32.const 1)
                  (i32.const 10240) (i32.const {abort_code_len})
                  (i32.const 10496) (i32.const {abort_msg_len}))
                (return)))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            abort_code_len = "hook_abort".len(),
            abort_msg_len = "blocked by hook".len(),
        ),
        HookMode::CompactRewriteAndMount => format!(
            r#"
            ;; case 0: after-compact-summary -> atomic_write MEMORY.md + return compact("REWRITTEN_SUMMARY")
            (if (i32.eq (local.get $tag) (i32.const 0))
              (then
                (call $write (i32.const 7168) (i32.const {mem_path_len}) (i32.const 7424) (i32.const {mem_body_len}) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return
                  (i32.const 0)
                  (i32.const 1)
                  (i32.const 1)
                  (i32.const 8192)
                  (i32.const {rewritten_len}))
                (return)))
            ;; case 1: before-enter-epoch -> mount MEMORY.md + vars::set + return ack
            (if (i32.eq (local.get $tag) (i32.const 1))
              (then
                (call $eval (i32.const 3072) (i32.const {mount_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                (return)))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            mem_path_len = "MEMORY.md".len(),
            mem_body_len = "# Hook Memory\nWritten in after-compact-summary\n".len(),
            rewritten_len = "REWRITTEN_SUMMARY".len(),
            mount_len = mount_script.len(),
        ),
        HookMode::BoundariesAndCloseFail => format!(
            r#"
            ;; case 2: on-session-restored
            (if (i32.eq (local.get $tag) (i32.const 2))
              (then
                (call $eval (i32.const 12288) (i32.const {restored_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                (return)))
            ;; case 3: before-session-close -> atomic_write CLOSED_MARKER.txt then return Err
            (if (i32.eq (local.get $tag) (i32.const 3))
              (then
                (call $write (i32.const 13312) (i32.const {close_path_len}) (i32.const 13568) (i32.const {close_body_len}) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return
                  (i32.const 1)
                  (i32.const 11264) (i32.const {close_code_len})
                  (i32.const 11520) (i32.const {close_msg_len}))
                (return)))
            ;; case 4: on-turn-ended
            (if (i32.eq (local.get $tag) (i32.const 4))
              (then
                (call $eval (i32.const 4096) (i32.const {turn_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                (return)))
            ;; case 5: on-mode-changed
            (if (i32.eq (local.get $tag) (i32.const 5))
              (then
                (call $eval (i32.const 5120) (i32.const {mode_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                (return)))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            restored_len = restored_script.len(),
            close_path_len = "CLOSED_MARKER.txt".len(),
            close_body_len = "closed_via_hook".len(),
            close_code_len = "close_hook_err".len(),
            close_msg_len = "best effort close".len(),
            turn_len = turn_end_script.len(),
            mode_len = mode_script.len(),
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
        (data (i32.const 1024) "{escaped_catalog}")
        (data (i32.const 6144) "{ok_str}")
        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const {catalog_len} call $ok)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 6144 i32.const 2 call $ok))

      (core instance $functions
        (export "info" (func $lower_info)))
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
    );

    let mut wrapped = crate::typed_agent_fixture::component_text_with_init(&base, READY_INIT);
    let export = format!(
        r#"
      (type $lc_trigger (enum "user" "auto" "self-triggered"))
      (type $lc_reason (enum "compact" "rollback" "environment-refresh" "protocol-change"))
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
      (type $lc_mode_ev (record (field "from-mode" $lc_opt_str) (field "to-mode" string)))
      (type $lc_event (variant
        (case "after-compact-summary" $lc_compact_ev)
        (case "before-enter-epoch" $lc_epoch_ev)
        (case "on-session-restored" $lc_restored_ev)
        (case "before-session-close" $lc_close_ev)
        (case "on-turn-ended" $lc_turn_ev)
        (case "on-mode-changed" $lc_mode_ev)))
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
        (data (i32.const 4096) "{escaped_turn}")
        (data (i32.const 5120) "{escaped_mode}")
        (data (i32.const 7168) "{mem_path}")
        (data (i32.const 7424) "{mem_body}")
        (data (i32.const 8192) "{rewritten}")
        (data (i32.const 10240) "{abort_code}")
        (data (i32.const 10496) "{abort_msg}")
        (data (i32.const 11264) "{close_code}")
        (data (i32.const 11520) "{close_msg}")
        (data (i32.const 12288) "{escaped_restored}")
        (data (i32.const 13312) "{close_path}")
        (data (i32.const 13568) "{close_body}")
        (func (export "on-event")
          (param $tag i32) (param i64) (param i64) (param i32) (param i32)
          (param i32) (param i32) (param i32) (param i32) (param i32)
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
        (export "turn-ended-event" (type $lc_turn_ev))
        (export "mode-changed-event" (type $lc_mode_ev))
        (export "lifecycle-event" (type $lc_event))
        (export "compact-decision" (type $lc_decision))
        (export "lifecycle-outcome" (type $lc_outcome))
        (export "failure" (type $lc_failure))
        (export "on-event" (func $lc_on_event)))
      (export "microcrab:agent/lifecycle@0.12.0" (instance $lc_inst))
    )"#
    );
    wrapped.pop();
    wrapped.push_str(&export);
    wrapped
}

async fn build_lifecycle_session(
    dir: &tempfile::TempDir,
    events: &[LifecycleEventKind],
    mode: HookMode,
    replies: Vec<&str>,
    refs: Vec<DynReference>,
) -> (Session, Arc<RecordingClient>) {
    let host: Arc<dyn Host> = Arc::new(
        NativeHost::new_filesystem(dir.path(), Default::default()).unwrap(),
    );
    let wat = lifecycle_component_wat(events, mode);
    let bytes = wat::parse_str(&wat).expect("valid lifecycle WAT component");
    let agent = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let runtime = Runtime::new(
        agent.tools().into_iter().map(ToolRegistration::Wasm).collect(),
        Arc::new(AllowTools::new(["ping"])),
    )
    .unwrap();
    let perms = PermissionConfig {
        agent: "hook-agent".into(),
        mode: "build".into(),
        initialization: Action::Allow,
        overrides: AllowTools::new(["ping"]).initial_overrides(),
        ..Default::default()
    };
    let client = Arc::new(RecordingClient::new(replies));
    let session = Session::builder_arc(client.clone(), runtime)
        .journal_arc(Arc::new(MemoryJournal::default()))
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .references(refs)
        .build()
        .unwrap();
    session.select_mode("build").await.unwrap();
    session.start().await.unwrap();
    (session, client)
}

#[test]
fn missing_lifecycle_export_rejects_declared_subscriptions() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> = Arc::new(
        NativeHost::new_filesystem(dir.path(), Default::default()).unwrap(),
    );
    let catalog = json!([{
        "name": "no-export",
        "modes": [{"name": "build", "role": "both"}],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "ping", "description": "test tool", "parameters": {"type": "object"}}],
        "lifecycle_events": ["after-compact-summary"]
    }])
    .to_string();
    let escaped = hex_escape(&catalog);
    let ok = hex_escape("ok");
    let raw = format!(
        r#"(component
      (import "microcrab:host/host-info@0.2.0" (instance $host
        (type $code (enum "absent" "unavailable" "rejected" "cancelled"))
        (export "communication-error-code" (type $code_public (eq $code)))
        (type $error (record (field "code" $code_public) (field "message" string)))
        (export "communication-error" (type $error_public (eq $error)))
        (export "host-info" (func (result (result string (error $error_public)))))))
      (alias export $host "host-info" (func $host_info))
      (core module $storage
        (memory (export "memory") 2)
        (global $heap (mut i32) (i32.const 16384))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $old i32)
          global.get $heap local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and local.tee $old
          local.get 3 i32.add global.set $heap local.get $old))
      (core instance $memory (instantiate $storage))
      (core func $lower_info (canon lower (func $host_info)
        (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core module $code
        (import "memory" "memory" (memory 2))
        (import "host" "info" (func $host_info (param i32)))
        (data (i32.const 1024) "{escaped}")
        (data (i32.const 4096) "{ok}")
        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const {len} call $ok)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 4096 i32.const 2 call $ok))
      (core instance $functions (export "info" (func $lower_info)))
      (core instance $instance (instantiate $code
        (with "memory" (instance $memory)) (with "host" (instance $functions))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc")))))"#,
        len = catalog.len()
    );
    let bytes = crate::typed_agent_fixture::component(&raw);
    let err = match WasmAgent::load(&bytes, WasmLimits::default(), host.clone()) {
        Ok(_) => panic!("expected load failure when lifecycle export missing"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains(microcrab_agent_wit::LIFECYCLE_INTERFACE),
        "unexpected error: {err}"
    );
    let probe = WasmAgent::probe(&bytes, WasmLimits::default(), host);
    assert!(!probe.healthy);
}

#[tokio::test(flavor = "multi_thread")]
async fn compact_hooks_persist_file_rewrite_summary_and_refresh_epoch_refs() {
    let dir = tempfile::TempDir::new().unwrap();
    let ref_path = dir.path().join("REF.md");
    std::fs::write(&ref_path, "# Ref V1\nInitial readonly line\n").unwrap();
    let ro_ref = DynReference::new(FileBackedReadOnlyRef {
        path: ref_path.clone(),
        loads: AtomicUsize::new(0),
    })
    .unwrap();

    let (session, client) = build_lifecycle_session(
        &dir,
        &[
            LifecycleEventKind::AfterCompactSummary,
            LifecycleEventKind::BeforeEnterEpoch,
        ],
        HookMode::CompactRewriteAndMount,
        vec!["turn 1 response", "COMPACT_STAGE1_DRAFT", "turn 2 response"],
        vec![ro_ref],
    )
    .await;

    session.submit("hello epoch 0").await.unwrap();

    // User compact -> Stage 1 generates "COMPACT_STAGE1_DRAFT", after-compact-summary writes
    // MEMORY.md via Host FS and rewrites the summary to "REWRITTEN_SUMMARY".
    let compact_res = session
        .compact_with_model("focus on memory", json!({}))
        .await
        .unwrap();
    assert_eq!(compact_res.content, "REWRITTEN_SUMMARY");
    let written = std::fs::read_to_string(dir.path().join("MEMORY.md")).unwrap();
    assert!(written.contains("Written in after-compact-summary"));

    // Modify read-only Host ref while idle before entering the new Epoch.
    std::fs::write(&ref_path, "# Ref V2\nUpdated readonly content\n").unwrap();

    // Next Turn materializes pending_epoch -> refreshes read-only REF.md -> invokes before-enter-epoch
    // which mounts MEMORY.md via Rhai refs::mount_host -> freezes new Epoch State & references.
    session.submit("continue in epoch 1").await.unwrap();

    {
        let reqs = client.requests.lock().unwrap();
        let post_compact_req = reqs.last().unwrap();
        assert!(post_compact_req.epoch >= 1);
        let has_rewritten_summary = post_compact_req.items.iter().any(|item| {
            matches!(
                item,
                ContentItem::User { parts, .. }
                    if format!("{parts:?}").contains("REWRITTEN_SUMMARY")
            )
        });
        assert!(has_rewritten_summary, "missing rewritten summary in epoch 1 request");
        let state_json = serde_json::to_string(&post_compact_req.items).unwrap();
        assert!(
            state_json.contains("Updated readonly content"),
            "expected refreshed read-only reference in new epoch state: {state_json}"
        );
        assert!(
            state_json.contains("Hook Memory"),
            "expected before-enter-epoch mounted MEMORY.md in new epoch state: {state_json}"
        );
    }
    assert_eq!(
        session.state().variables.get("hook_epoch_entered"),
        Some(&json!("yes"))
    );

    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn after_compact_summary_error_aborts_atomically_without_poisoning_instance() {
    let dir = tempfile::TempDir::new().unwrap();
    let (session, _client) = build_lifecycle_session(
        &dir,
        &[LifecycleEventKind::AfterCompactSummary],
        HookMode::AbortOnCompact,
        vec!["turn 1", "STAGE1_DRAFT", "turn 2 still works"],
        vec![],
    )
    .await;
    session.submit("hello").await.unwrap();
    let pre_snap = session.context_snapshot().unwrap();

    let err = session
        .compact_with_model("compact", json!({}))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("blocked by hook"), "unexpected err: {err}");

    let post_abort_snap = session.context_snapshot().unwrap();
    assert_eq!(post_abort_snap.epoch, pre_snap.epoch);
    assert!(!post_abort_snap.pending_epoch);
    assert_eq!(post_abort_snap.items, pre_snap.items);

    // Instance is NOT poisoned: subsequent turn succeeds cleanly.
    session.submit("after abort").await.unwrap();
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn turn_end_mode_change_restore_and_close_failure_behave_cleanly() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> = Arc::new(
        NativeHost::new_filesystem(dir.path(), Default::default()).unwrap(),
    );
    let wat = lifecycle_component_wat(
        &[
            LifecycleEventKind::OnSessionRestored,
            LifecycleEventKind::OnTurnEnded,
            LifecycleEventKind::OnModeChanged,
            LifecycleEventKind::BeforeSessionClose,
        ],
        HookMode::BoundariesAndCloseFail,
    );
    let bytes = wat::parse_str(&wat).expect("valid lifecycle WAT");
    let agent = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let runtime = Runtime::new(
        agent.tools().into_iter().map(ToolRegistration::Wasm).collect(),
        Arc::new(AllowTools::new(["ping"])),
    )
    .unwrap();
    let perms = PermissionConfig {
        agent: "hook-agent".into(),
        mode: "build".into(),
        initialization: Action::Allow,
        overrides: AllowTools::new(["ping"]).initial_overrides(),
        ..Default::default()
    };
    let journal = Arc::new(MemoryJournal::default());
    let session = Session::builder_arc(
        Arc::new(RecordingClient::new(vec!["done"])),
        runtime,
    )
    .journal_arc(journal.clone())
    .host(host)
    .agent(agent.agents()[0].clone())
    .permissions(perms)
    .build()
    .unwrap();
    session.select_mode("build").await.unwrap();
    session.start().await.unwrap();
    session.submit("trigger turn end").await.unwrap();
    assert_eq!(
        session.state().variables.get("turn_ended_seen"),
        Some(&json!("yes"))
    );

    session.select_mode("plan").await.unwrap();
    assert_eq!(
        session.state().variables.get("mode_changed_seen"),
        Some(&json!("yes"))
    );

    // Recover onto the journal checkpoint -> dispatches on-session-restored in guest.
    let recover = journal.latest().unwrap();
    session.recover(recover).await.unwrap();
    assert_eq!(
        session.state().variables.get("restored_seen"),
        Some(&json!("yes"))
    );

    // before-session-close writes CLOSED_MARKER.txt and then returns Err; close() warns and completes without deadlock.
    session.close().await.unwrap();
    let closed_marker = std::fs::read_to_string(dir.path().join("CLOSED_MARKER.txt")).unwrap();
    assert_eq!(closed_marker, "closed_via_hook");
}

#[tokio::test(flavor = "multi_thread")]
async fn before_enter_epoch_error_aborts_cleanly_without_faulting_session() {
    let dir = tempfile::TempDir::new().unwrap();
    let (session, _client) = build_lifecycle_session(
        &dir,
        &[LifecycleEventKind::BeforeEnterEpoch],
        HookMode::AbortOnBeforeEnterEpoch,
        vec!["turn 1"],
        vec![],
    )
    .await;
    session.submit("hello").await.unwrap();
    session.compact("manual compact", json!({})).await.unwrap();
    assert!(session.context_snapshot().unwrap().pending_epoch);

    let err = session.submit("enter epoch 1").await.unwrap_err();
    assert!(err.to_string().contains("blocked by hook"), "unexpected err: {err}");
    // Pending epoch stays intact and Session is NOT faulted (subsequent retry hits the hook again, not "session faulted").
    assert!(session.context_snapshot().unwrap().pending_epoch);
    let err2 = session.submit("retry enter epoch 1").await.unwrap_err();
    assert!(
        err2.to_string().contains("blocked by hook"),
        "expected clean retry rather than faulted session, got: {err2}"
    );
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn unsubscribed_lifecycle_export_has_zero_invocation_overhead() {
    let dir = tempfile::TempDir::new().unwrap();
    // Exports `lifecycle`, whose on-event traps unconditionally, but subscribes to `[]`.
    let (session, _client) = build_lifecycle_session(
        &dir,
        &[],
        HookMode::TrapIfCalled,
        vec!["ok", "draft", "next"],
        vec![],
    )
    .await;
    session.submit("turn 1").await.unwrap();
    session.compact_with_model("", json!({})).await.unwrap();
    session.select_mode("plan").await.unwrap();
    session.submit("turn 2").await.unwrap();
    session.close().await.unwrap();
}
