#![cfg(feature = "wasm")]
//! Integration tests for `microcrab:agent/lifecycle@0.13.0` hooks, `AgentLifecycle` admission,
//! cross-Epoch read-only reference refresh, atomic abort, and zero-overhead subscription filtering.
use microcrab_agent_types::LifecycleEventKind;
use microcrab_auditor::VariableView;
use microcrab_host_api::Host;
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Response, Usage};
use microcrab_session::{
    Auditor, Client, DynReference, Reference, ReferenceCapabilities, ReferenceContent,
    ReferenceEntry, ReferenceError, ReferenceProjection, Session,
    context::{Content, ContentItem},
    policy::{PermissionConfig, SessionPermission},
    runtime::{
        Runtime, ToolRegistration,
        journal::{Journal, MemoryJournal, Recover},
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
    ping_once: std::sync::atomic::AtomicBool,
    replies: Mutex<Vec<String>>,
    requests: Mutex<Vec<Content>>,
    calls: AtomicUsize,
    next_failure: Mutex<Option<RequestFailure>>,
    blocked: tokio::sync::Notify,
}

#[derive(Clone, Copy, Debug)]
enum RequestFailure {
    Interrupt,
    Transport,
}

impl RecordingClient {
    fn new(replies: Vec<&str>) -> Self {
        Self {
            replies: Mutex::new(replies.into_iter().rev().map(str::to_owned).collect()),
            ping_once: Default::default(),
            requests: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            next_failure: Default::default(),
            blocked: Default::default(),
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
        cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.requests.lock().unwrap().push(content.clone());
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let failure = self.next_failure.lock().unwrap().take();
        match failure {
            Some(RequestFailure::Interrupt) => {
                self.blocked.notify_one();
                cancel.cancelled().await;
                return Err(microcrab_generate_transport::Error::Cancelled);
            }
            Some(RequestFailure::Transport) => {
                return Err(microcrab_generate_transport::Error::Transport);
            }
            None => {}
        }
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| format!("reply-{idx}"));
        Ok(Response {
            provider_metadata: None,
            content: reply,
            tool_calls: if self.ping_once.swap(false, Ordering::SeqCst) {
                vec![microcrab_protocol::ToolCall {
                    provider_metadata: None,
                    id: "one-ping".into(),
                    name: "ping".into(),
                    arguments: json!({}),
                }]
            } else {
                vec![]
            },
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
    StageCreation {
        reject: bool,
    },
    CheckSupersededTurn,
    RejectFirstStart,
    CheckResumedTurn,
    CheckCarrierOrigin(u8),
    CheckSettlement(SettlementCase),
    /// AfterCompactSummary -> atomic_write MEMORY.md + rewrite summary; BeforeEnterEpoch -> mount_host + vars::set
    CompactRewriteAndMount,
    /// Reject every subscribed event with the same Guest error.
    RejectEvent,
    /// BeforeEnterEpoch -> Err(failure { code: "epoch_abort", message: "epoch blocked" })
    AbortOnBeforeEnterEpoch,
    StageOnBeforeEnterEpoch,
    /// OnSessionRestored / OnTurnEnded / OnModeChanged -> vars::set + Ack; BeforeSessionClose -> write CLOSED_MARKER.txt + Err(failure)
    BoundariesAndCloseFail,
    /// Traps if on-event is ever invoked
    TrapIfCalled,
}

#[derive(Clone, Copy, Debug)]
enum SettlementCase {
    Cancelled,
    Failed,
    BudgetEnded,
}

struct Confirmation {
    case: SettlementCase,
    client: Arc<RecordingClient>,
}

#[async_trait::async_trait]
impl microcrab_session::budget::RoundLimitCallback for Confirmation {
    async fn request(
        &self,
        request: microcrab_session::budget::RoundLimitRequest,
        cancel: CancellationToken,
    ) -> Result<microcrab_session::budget::RoundLimitDecision, microcrab_session::Error> {
        assert_eq!(
            request.kind,
            microcrab_session::budget::ConfirmationKind::Rounds
        );
        assert_eq!(request.turn_id, 1);
        match self.case {
            SettlementCase::Cancelled => {
                self.client.blocked.notify_one();
                cancel.cancelled().await;
                Err(microcrab_session::Error::Cancelled)
            }
            SettlementCase::Failed => Err(microcrab_session::Error::StateObservationConflict),
            SettlementCase::BudgetEnded => unreachable!(),
        }
    }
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
    let creation_script = format!(r#"session::switch_mode("plan"); {mount_script}"#);
    let mount_script = if matches!(mode, HookMode::StageCreation { .. }) {
        creation_script.as_str()
    } else {
        mount_script
    };
    let turn_end_script = r#"vars::set("turn_ended_seen", "yes"); "ok""#;
    let mode_script = if matches!(mode, HookMode::StageCreation { .. }) {
        r#"let seen = if vars::has("mode_changed_seen") { "duplicate" } else { "yes" }; vars::set("mode_changed_seen", seen); "ok""#
    } else {
        r#"vars::set("mode_changed_seen", "yes"); "ok""#
    };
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

    let verify = r#"if vars::get("hook_epoch_entered") != "yes" { throw "missing staged write"; } vars::set("prepared", "yes"); "ok""#;
    let escaped_verify = hex_escape(verify);
    let on_event_wat = match mode {
        HookMode::StageCreation { reject } => format!(r#"
            (if (i32.eq (local.get $tag) (i32.const 5)) (then
              (call $eval (i32.const 5120) (i32.const {mode_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
              (if (i32.load8_u (i32.const 256)) (then unreachable))
              (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
              return))
            (if (i32.ne (local.get $tag) (i32.const 1)) (then unreachable))
            (call $eval (i32.const 14336) (i32.const {len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
            (if (i32.load8_u (i32.const 256)) (then unreachable))
            (if (i32.const {reject}) (then
              (call $return (i32.const 1) (i32.const 10240) (i32.const {code}) (i32.const 10496) (i32.const {msg}))
              return))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            mode_len = mode_script.len(), len = verify.len(), reject = u8::from(reject), code = "hook_abort".len(), msg = "blocked by hook".len()),
        HookMode::CheckSupersededTurn => r#"
            (if (i64.ne (local.get 1) (i64.const 0)) (then unreachable))
            (if (i32.eq (local.get $tag) (i32.const 4))
              (then
                ;; Turn 1 was superseded, Turn 2 completed.
                (if (i32.ne (local.get 3) (i64.eq (local.get 2) (i64.const 1))) (then unreachable))))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        "#.to_owned(),
        HookMode::RejectFirstStart => format!(r#"
            (if (i64.eq (local.get 2) (i64.const 1))
              (then
                (if (i32.eq (local.get $tag) (i32.const 7))
                  (then
                    (call $return (i32.const 1)
                      (i32.const 10240) (i32.const {code_len})
                      (i32.const 10496) (i32.const {msg_len}))
                    (return)))
                (if (i32.ne (local.get $tag) (i32.const 4)) (then unreachable))
                (if (i32.ne (local.get 3) (i32.const 2)) (then unreachable))))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        "#, code_len = "hook_abort".len(), msg_len = "blocked by hook".len()),
        HookMode::CheckResumedTurn => r#"
            (if (i64.ne (local.get 1) (i64.const 0)) (then unreachable))
            (if (i64.ne (local.get 2) (i64.const 1)) (then unreachable))
            ;; Both the user origin and completed settlement have discriminant zero.
            (if (i32.ne (local.get 3) (i32.const 0)) (then unreachable))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        "#.to_owned(),
        HookMode::CheckCarrierOrigin(origin) => format!(r#"
            (if (i64.ne (local.get 2) (i64.const 1)) (then unreachable))
            (if (i32.eq (local.get $tag) (i32.const 7)) (then
              (if (i32.ne (local.get 3) (i32.const {origin})) (then unreachable))))
            (if (i32.eq (local.get $tag) (i32.const 4)) (then
              (if (i32.ne (local.get 3) (i32.const 0)) (then unreachable))))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        "#),
        HookMode::CheckSettlement(case) => format!(r#"
            (if (i32.ne (local.get $tag) (i32.const 4)) (then unreachable))
            (if (i64.ne (local.get 2) (i64.const 1)) (then unreachable))
            (if (i32.ne (local.get 3) (i32.const {})) (then unreachable))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
        "#, match case {
            SettlementCase::Cancelled => 1,
            SettlementCase::Failed => 2,
            SettlementCase::BudgetEnded => 3,
        }),
        HookMode::TrapIfCalled => "unreachable".to_owned(),
        HookMode::RejectEvent => format!(
            r#"
            (call $return
              (i32.const 1)
              (i32.const 10240) (i32.const {abort_code_len})
              (i32.const 10496) (i32.const {abort_msg_len}))"#,
            abort_code_len = "hook_abort".len(),
            abort_msg_len = "blocked by hook".len(),
        ),
        HookMode::AbortOnBeforeEnterEpoch | HookMode::StageOnBeforeEnterEpoch => format!(
            r#"
            (if (i64.eq (local.get 2) (i64.const 4))
              (then
                (if (i64.ne (local.get 1) (i64.const 0)) (then unreachable))
                (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                (return)))
            (if (i32.eq (local.get $tag) (i32.const 1))
              (then
                (call $eval (i32.const 3072) (i32.const {mount_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                (if (i32.load8_u (i32.const 256)) (then unreachable))
                (if (i32.const {accept}) (then
                  (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                  (return)))
                (call $return
                  (i32.const 1)
                  (i32.const 10240) (i32.const {abort_code_len})
                  (i32.const 10496) (i32.const {abort_msg_len}))
                (return)))
            (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            mount_len = mount_script.len(),
            accept = u8::from(matches!(mode, HookMode::StageOnBeforeEnterEpoch)),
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
            ;; Only a compact epoch can mount the file created by after-compact-summary.
            (if (i32.and (i32.eq (local.get $tag) (i32.const 1)) (i64.eqz (local.get 2)))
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
        (import "host" "eval" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (data (i32.const 1024) "{escaped_catalog}")
        (data (i32.const 6144) "{ok_str}")
        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func (export "describe") (param i32 i32) (result i32)
          (if (i32.eq (local.get 0) (i32.const 3072)) (then
            (call $eval (local.get 0) (local.get 1) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
            (if (i32.load8_u (i32.const 256)) (then unreachable))))
          i32.const 64 call $host_info
          i32.const 1024 i32.const {catalog_len} call $ok)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 6144 i32.const 2 call $ok))

      (core instance $functions
        (export "eval" (func $lower_eval))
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

    let init = if matches!(mode, HookMode::StageCreation { .. }) {
        format!(
            "i32.const 3072 i32.const {} call $describe drop i32.const 256",
            mount_script.len()
        )
    } else {
        READY_INIT.to_owned()
    };
    let mut wrapped = crate::typed_agent_fixture::resolved_text(&base, &init, &catalog, 0, true);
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
        (data (i32.const 14336) "{escaped_verify}")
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

async fn build_lifecycle_session(
    dir: &tempfile::TempDir,
    events: &[LifecycleEventKind],
    mode: HookMode,
    replies: Vec<&str>,
    refs: Vec<DynReference>,
) -> (Session, Arc<RecordingClient>) {
    build_with_journal(
        dir,
        events,
        mode,
        replies,
        refs,
        Arc::new(MemoryJournal::default()),
    )
    .await
}

async fn build_with_journal(
    dir: &tempfile::TempDir,
    events: &[LifecycleEventKind],
    mode: HookMode,
    replies: Vec<&str>,
    refs: Vec<DynReference>,
    journal: Arc<dyn Journal>,
) -> (Session, Arc<RecordingClient>) {
    let (session, client) = unstarted_with_journal(dir, events, mode, replies, refs, journal);
    session.select_mode("build").await.unwrap();
    session.start().await.unwrap();
    (session, client)
}

fn unstarted_with_journal(
    dir: &tempfile::TempDir,
    events: &[LifecycleEventKind],
    mode: HookMode,
    replies: Vec<&str>,
    refs: Vec<DynReference>,
    journal: Arc<dyn Journal>,
) -> (Session, Arc<RecordingClient>) {
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = lifecycle_component_wat(events, mode);
    let bytes = wat::parse_str(&wat).expect("valid lifecycle WAT component");
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "hook-agent",
        "build",
    )
    .unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(AllowTools::new(["ping"])),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let perms = PermissionConfig {
        agent: "hook-agent".into(),
        mode: "build".into(),
        overrides: AllowTools::new(["ping"]).initial_overrides(),
        ..Default::default()
    };
    let client = Arc::new(RecordingClient::new(replies));
    let builder = Session::builder_arc(client.clone(), runtime);
    let builder = if let HookMode::CheckSettlement(case) = mode {
        client.ping_once.store(true, Ordering::SeqCst);
        let builder = builder.limits(microcrab_session::Limits {
            max_rounds: 1,
            ..Default::default()
        });
        match case {
            SettlementCase::BudgetEnded => builder,
            _ => builder.round_limit_callback(Arc::new(Confirmation {
                case,
                client: client.clone(),
            })),
        }
    } else {
        builder
    };
    let session = builder
        .journal_arc(journal)
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .references(refs)
        .build()
        .unwrap();
    (session, client)
}

#[test]
fn missing_lifecycle_export_rejects_declared_subscriptions() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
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
    let bytes = crate::typed_agent_fixture::resolved_component(
        &raw,
        crate::typed_agent_fixture::READY_INIT_BODY,
        &catalog,
    );
    let err = match WasmAgent::load(&bytes, WasmLimits::default(), host.clone()) {
        Ok(_) => panic!("expected load failure when lifecycle export missing"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains(microcrab_agent_wit::LIFECYCLE_INTERFACE),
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
        assert!(
            has_rewritten_summary,
            "missing rewritten summary in epoch 1 request"
        );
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
        HookMode::RejectEvent,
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
    assert!(
        err.to_string().contains("blocked by hook"),
        "unexpected err: {err}"
    );

    let post_abort_snap = session.context_snapshot().unwrap();
    assert_eq!(post_abort_snap.epoch, pre_snap.epoch);
    assert!(!post_abort_snap.pending_epoch);
    assert_eq!(post_abort_snap.items, pre_snap.items);

    // Instance is NOT poisoned: subsequent turn succeeds cleanly.
    session.submit("after abort").await.unwrap();
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn round_limit_reports_budget_ended_without_normal_completion() {
    assert_terminal_settlement(SettlementCase::BudgetEnded).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupt_during_confirmation_reports_terminal_cancellation() {
    assert_terminal_settlement(SettlementCase::Cancelled).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_confirmation_reports_terminal_failure() {
    assert_terminal_settlement(SettlementCase::Failed).await;
}

async fn assert_terminal_settlement(case: SettlementCase) {
    use microcrab_session::policy::InvocationSubject;
    use microcrab_session::runtime::{TurnStopReason, execution::ExecutionStatus};
    let dir = tempfile::TempDir::new().unwrap();
    let (session, client) = build_lifecycle_session(
        &dir,
        &[
            LifecycleEventKind::BeforeTurnComplete,
            LifecycleEventKind::OnTurnEnded,
        ],
        HookMode::CheckSettlement(case),
        vec![""],
        vec![],
    )
    .await;
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        if matches!(case, SettlementCase::Cancelled) {
            tokio::join!(session.submit("ping once"), async {
                client.blocked.notified().await;
                session.interrupt();
            })
            .0
        } else {
            session.submit("ping once").await
        }
    })
    .await
    .expect("confirmation must settle");
    match case {
        SettlementCase::Cancelled => {
            assert!(matches!(result, Err(microcrab_session::Error::Cancelled)))
        }
        SettlementCase::Failed => assert!(matches!(
            result,
            Err(microcrab_session::Error::StateObservationConflict)
        )),
        SettlementCase::BudgetEnded => {
            assert_eq!(result.unwrap().stop_reason, TurnStopReason::RoundLimit)
        }
    }
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    assert!(!session.has_continuation());
    let events: Vec<_> = session
        .execution_snapshots()
        .into_iter()
        .filter_map(|row| match row.subject {
            InvocationSubject::AgentLifecycle { event, .. } => Some((event, row.status)),
            _ => None,
        })
        .collect();
    assert_eq!(
        events,
        [("on-turn-ended".to_owned(), ExecutionStatus::Succeeded)]
    );
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn non_user_turns_report_their_origin_and_settle_once() {
    use microcrab_session::UserSource;

    // WIT turn-origin discriminants, independent of the Runtime's mapping.
    assert_carrier_turn(1, |_| UserSource::Framework).await;
    assert_carrier_turn(2, |session| UserSource::Agent {
        agent_id: session
            .communication_identity()
            .unwrap()
            .agent_id
            .to_string(),
        exchange: None,
    })
    .await;
    assert_carrier_turn(3, |_| UserSource::External {
        identity: "speaker".into(),
    })
    .await;
}

async fn assert_carrier_turn(
    expected_origin: u8,
    source: fn(&Session) -> microcrab_session::UserSource,
) {
    use microcrab_session::policy::InvocationSubject;
    use microcrab_session::runtime::execution::ExecutionStatus;
    use microcrab_session::state::communication::ExternalSpeaker;

    let dir = tempfile::TempDir::new().unwrap();
    let (session, client) = build_lifecycle_session(
        &dir,
        &[
            LifecycleEventKind::OnTurnStarted,
            LifecycleEventKind::BeforeTurnComplete,
            LifecycleEventKind::OnTurnEnded,
        ],
        HookMode::CheckCarrierOrigin(expected_origin),
        vec!["reply"],
        vec![],
    )
    .await;
    let mut turns = session.subscribe_turns();
    match source(&session) {
        microcrab_session::UserSource::External { identity } => {
            session
                .replace_external_speakers(vec![ExternalSpeaker {
                    identity: identity.clone(),
                }])
                .await
                .unwrap();
            session
                .enqueue_external("delivery-1".into(), identity, "hello".into())
                .await
                .unwrap();
        }
        source => session
            .queue_sourced_submission("hello".into(), "delivery-1".into(), source, true)
            .unwrap(),
    }
    let completed = tokio::time::timeout(std::time::Duration::from_secs(5), turns.recv())
        .await
        .unwrap_or_else(|_| {
            let activity = session.subscribe_activity();
            panic!(
                "origin {expected_origin}: {:?}",
                activity.borrow().latest_inbox_failure
            )
        })
        .unwrap();
    assert_eq!(completed.turn, 1);
    assert_eq!(completed.outcome.content, "reply");
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    let events: Vec<_> = session
        .execution_snapshots()
        .into_iter()
        .filter_map(|row| match row.subject {
            InvocationSubject::AgentLifecycle { event, .. } => {
                assert_eq!(row.status, ExecutionStatus::Succeeded, "{event}");
                Some(event)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        events,
        ["on-turn-started", "before-turn-complete", "on-turn-ended"]
    );
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_turn_start_settles_once_and_allows_a_new_input() {
    use microcrab_session::runtime::execution::ExecutionStatus;
    let dir = tempfile::TempDir::new().unwrap();
    let journal = Arc::new(MemoryJournal::default());
    let (session, client) = build_with_journal(
        &dir,
        &[
            LifecycleEventKind::OnTurnStarted,
            LifecycleEventKind::BeforeTurnComplete,
            LifecycleEventKind::OnTurnEnded,
        ],
        HookMode::RejectFirstStart,
        vec!["second answer"],
        vec![],
        journal.clone(),
    )
    .await;
    let error = session.submit("no model request").await.unwrap_err();
    assert!(error.to_string().contains("blocked by hook"), "{error}");
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    assert!(!session.has_continuation());
    assert!(!session.is_faulted());
    let checkpoint = journal.latest().unwrap();
    assert!(checkpoint.continuation.is_none());
    assert_eq!(checkpoint.state.turn_id, None);
    assert_eq!(checkpoint.state.last_turn_id(), 1);
    assert!(session.resume().await.is_err());
    assert_eq!(
        session.submit("second input").await.unwrap().content,
        "second answer"
    );
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    assert_eq!(client.requests.lock().unwrap()[0].turn_id, Some(2));
    let events: Vec<_> = session
        .execution_snapshots()
        .into_iter()
        .filter_map(|row| match row.subject {
            microcrab_session::policy::InvocationSubject::AgentLifecycle { event, .. } => {
                Some((event, row.status))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        events,
        [
            ("on-turn-started".to_owned(), ExecutionStatus::Failed),
            ("on-turn-ended".to_owned(), ExecutionStatus::Succeeded),
            ("on-turn-started".to_owned(), ExecutionStatus::Succeeded),
            (
                "before-turn-complete".to_owned(),
                ExecutionStatus::Succeeded
            ),
            ("on-turn-ended".to_owned(), ExecutionStatus::Succeeded),
        ]
    );
    session.close().await.unwrap();
}

struct RejectTurnCommit(u64);

#[async_trait::async_trait]
impl Journal for RejectTurnCommit {
    async fn commit(&self, recover: Recover) -> Result<(), microcrab_session::Error> {
        if recover.state.last_turn_id() == self.0 {
            return Err(microcrab_session::Error::tool(
                "injected checkpoint failure",
            ));
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn start_trap_or_unacknowledged_rejection_quarantines_session_without_notification() {
    for trap in [true, false] {
        let dir = tempfile::TempDir::new().unwrap();
        let journal: Arc<dyn Journal> = if trap {
            Arc::new(MemoryJournal::default())
        } else {
            Arc::new(RejectTurnCommit(1))
        };
        let (session, client) = build_with_journal(
            &dir,
            &[
                LifecycleEventKind::OnTurnStarted,
                LifecycleEventKind::OnTurnEnded,
            ],
            if trap {
                HookMode::TrapIfCalled
            } else {
                HookMode::RejectFirstStart
            },
            vec![],
            vec![],
            journal,
        )
        .await;
        let error = session.submit("failed preparation").await.unwrap_err();
        if !trap {
            assert!(
                error.to_string().contains("injected checkpoint failure"),
                "{error}"
            );
        }
        assert!(session.is_faulted(), "{error}");
        assert!(session.submit("must not run").await.is_err());
        assert_eq!(client.calls.load(Ordering::SeqCst), 0);
        let events: Vec<_> = session
            .execution_snapshots()
            .into_iter()
            .filter_map(|row| match row.subject {
                microcrab_session::policy::InvocationSubject::AgentLifecycle { event, .. } => {
                    Some(event)
                }
                _ => None,
            })
            .collect();
        assert_eq!(events, ["on-turn-started"]);
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_replacement_checkpoint_cannot_notify_or_start_the_next_turn() {
    use microcrab_session::policy::InvocationSubject;

    let dir = tempfile::TempDir::new().unwrap();
    let (session, client) = build_with_journal(
        &dir,
        &[
            LifecycleEventKind::OnTurnStarted,
            LifecycleEventKind::OnTurnEnded,
        ],
        HookMode::CheckSupersededTurn,
        vec![],
        vec![],
        Arc::new(RejectTurnCommit(2)),
    )
    .await;
    *client.next_failure.lock().unwrap() = Some(RequestFailure::Transport);
    assert!(matches!(
        session.submit("first").await,
        Err(microcrab_session::Error::Transport)
    ));
    assert!(session.retry_ready());
    let error = session.submit("replacement").await.unwrap_err();
    assert!(
        error.to_string().contains("injected checkpoint failure"),
        "{error}"
    );
    assert!(session.is_faulted());
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    let events: Vec<_> = session
        .execution_snapshots()
        .into_iter()
        .filter_map(|row| match row.subject {
            InvocationSubject::AgentLifecycle { event, .. } => Some(event),
            _ => None,
        })
        .collect();
    assert_eq!(events, ["on-turn-started"]);
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn superseded_retry_ends_once_only_after_new_input_admission() {
    use microcrab_session::policy::InvocationSubject;
    use microcrab_session::runtime::execution::ExecutionStatus;

    for restore in [false, true] {
        let dir = tempfile::TempDir::new().unwrap();
        let journal = Arc::new(MemoryJournal::default());
        let (session, client) = build_with_journal(
            &dir,
            &[
                LifecycleEventKind::OnTurnStarted,
                LifecycleEventKind::BeforeTurnComplete,
                LifecycleEventKind::OnTurnEnded,
            ],
            HookMode::CheckSupersededTurn,
            vec!["replacement answer"],
            vec![],
            journal.clone(),
        )
        .await;
        *client.next_failure.lock().unwrap() = Some(RequestFailure::Transport);
        assert!(matches!(
            session.submit("first").await,
            Err(microcrab_session::Error::Transport)
        ));
        if restore {
            let snapshot = journal.latest().unwrap();
            assert!(snapshot.continuation.is_some());
            session.recover(snapshot).await.unwrap();
        }
        let events = || {
            session
                .execution_snapshots()
                .into_iter()
                .filter_map(|row| match row.subject {
                    InvocationSubject::AgentLifecycle { event, .. } => {
                        assert_eq!(
                            row.status,
                            ExecutionStatus::Succeeded,
                            "{event}, restore={restore}"
                        );
                        Some(event)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let before = events();
        assert!(session.submit("\0").await.is_err());
        assert!(session.retry_ready());
        assert_eq!(events(), before);
        assert_eq!(client.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            session.submit("replacement").await.unwrap().content,
            "replacement answer"
        );
        assert_eq!(
            &events()[before.len()..],
            [
                "on-turn-ended",
                "on-turn-started",
                "before-turn-complete",
                "on-turn-ended",
            ],
            "restore={restore}"
        );
        assert!(!session.has_continuation());
        assert!(session.resume().await.is_err());
        let ids: Vec<_> = client
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.turn_id)
            .collect();
        assert_eq!(ids, [Some(1), Some(2)]);
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn suspended_request_notifies_only_after_the_same_turn_settles() {
    for failure in [RequestFailure::Interrupt, RequestFailure::Transport] {
        assert_suspended_request(failure).await;
    }
}

async fn assert_suspended_request(failure: RequestFailure) {
    use microcrab_session::policy::InvocationSubject;
    use microcrab_session::runtime::execution::ExecutionStatus;

    let dir = tempfile::TempDir::new().unwrap();
    let (session, client) = build_lifecycle_session(
        &dir,
        &[
            LifecycleEventKind::OnTurnStarted,
            LifecycleEventKind::BeforeTurnComplete,
            LifecycleEventKind::OnTurnEnded,
        ],
        HookMode::CheckResumedTurn,
        vec!["next"],
        vec![],
    )
    .await;
    let turn_events = || {
        session
            .execution_snapshots()
            .into_iter()
            .filter_map(|row| match row.subject {
                InvocationSubject::AgentLifecycle { event, .. } => Some((event, row.status)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert!(session.resume().await.is_err());
    assert!(turn_events().is_empty(), "no Turn admitted");
    *client.next_failure.lock().unwrap() = Some(failure);
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        match failure {
            RequestFailure::Interrupt => {
                tokio::join!(session.submit("interrupt"), async {
                    client.blocked.notified().await;
                    session.interrupt();
                })
                .0
            }
            RequestFailure::Transport => session.submit("transport").await,
        }
    })
    .await
    .expect("request must stop");
    assert!(matches!(
        (failure, result),
        (
            RequestFailure::Interrupt,
            Err(microcrab_session::Error::Cancelled)
        ) | (
            RequestFailure::Transport,
            Err(microcrab_session::Error::Transport)
        )
    ));
    assert!(session.retry_ready(), "{failure:?}");
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        turn_events(),
        [("on-turn-started".to_owned(), ExecutionStatus::Succeeded)]
    );
    assert_eq!(session.resume().await.unwrap().content, "next");
    assert_eq!(client.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        turn_events(),
        [
            ("on-turn-started".to_owned(), ExecutionStatus::Succeeded),
            (
                "before-turn-complete".to_owned(),
                ExecutionStatus::Succeeded
            ),
            ("on-turn-ended".to_owned(), ExecutionStatus::Succeeded),
        ]
    );
    assert!(!session.has_continuation());
    {
        let requests = client.requests.lock().unwrap();
        assert!(requests[0].turn_id.is_some());
        assert_eq!(requests[0].turn_id, requests[1].turn_id, "{failure:?}");
        assert_eq!(requests[0].epoch, requests[1].epoch);
    }
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_notifications_do_not_veto_mode_or_completed_turn_or_retry_work() {
    let dir = tempfile::TempDir::new().unwrap();
    let (session, client) = build_lifecycle_session(
        &dir,
        &[
            LifecycleEventKind::OnModeChanged,
            LifecycleEventKind::BeforeTurnComplete,
            LifecycleEventKind::OnTurnEnded,
        ],
        HookMode::RejectEvent,
        vec!["first", "second"],
        vec![],
    )
    .await;
    session.select_mode("plan").await.unwrap();
    assert_eq!(session.selected_mode().as_deref(), Some("plan"));
    assert_eq!(session.submit("one").await.unwrap().content, "first");
    assert_eq!(session.submit("two").await.unwrap().content, "second");
    assert_eq!(client.calls.load(Ordering::SeqCst), 2);
    let mut failed = Vec::new();
    for row in session.execution_snapshots() {
        if let microcrab_session::policy::InvocationSubject::AgentLifecycle { event, .. } =
            row.subject
        {
            assert_eq!(
                row.status,
                microcrab_session::runtime::execution::ExecutionStatus::Failed
            );
            failed.push(event);
        }
    }
    assert_eq!(
        failed,
        [
            "on-mode-changed",
            "before-turn-complete",
            "on-turn-ended",
            "before-turn-complete",
            "on-turn-ended",
        ]
    );
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn registered_creation_runs_without_approval_and_unstarted_sessions_skip_close() {
    for start in [false, true] {
        assert_close_after_creation(start).await;
    }
}

async fn assert_close_after_creation(start: bool) {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = lifecycle_component_wat(
        &[LifecycleEventKind::BeforeSessionClose],
        HookMode::BoundariesAndCloseFail,
    );
    let agent = WasmAgent::load_selected(
        &wat::parse_str(&wat).unwrap(),
        WasmLimits::default(),
        host.clone(),
        "hook-agent",
        "build",
    )
    .unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(AllowTools::new(["ping"])),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let session = Session::builder_arc(Arc::new(RecordingClient::new(vec![])), runtime)
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(PermissionConfig {
            agent: "hook-agent".into(),
            mode: "build".into(),
            ..Default::default()
        })
        .build()
        .unwrap();
    if start {
        session.start().await.unwrap();
    }
    assert_eq!(session.agent_initialization_complete(), start);
    session.close().await.unwrap();
    assert_eq!(dir.path().join("CLOSED_MARKER.txt").exists(), start);
    assert_eq!(
        session.execution_snapshots().iter().any(|row| matches!(
            &row.subject, microcrab_session::policy::InvocationSubject::AgentLifecycle { event, .. }
                if event == "before-session-close"
        )),
        start
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_live_restore_cannot_authorize_turns() {
    let dir = tempfile::TempDir::new().unwrap();
    let (session, client) = build_lifecycle_session(
        &dir,
        &[LifecycleEventKind::OnSessionRestored],
        HookMode::RejectEvent,
        vec!["must not run"],
        vec![],
    )
    .await;
    let saved = session.checkpoint().await.unwrap();
    let failure = session.recover(saved).await.unwrap_err();
    assert_eq!(failure.to_string(), "blocked by hook");
    assert!(session.is_faulted());
    assert!(!session.agent_initialization_complete());
    assert!(session.submit("after rejected restore").await.is_err());
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn fork_only_notifies_restore_after_destination_setup_has_settled() {
    let dir = tempfile::TempDir::new().unwrap();
    let ref_path = dir.path().join("FORK.md");
    std::fs::write(&ref_path, "initial reference").unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = lifecycle_component_wat(
        &[LifecycleEventKind::OnSessionRestored],
        HookMode::BoundariesAndCloseFail,
    );
    let bytes = wat::parse_str(&wat).unwrap();
    let build = |id: &str| {
        let agent = WasmAgent::load_selected(
            &bytes,
            WasmLimits::default(),
            host.clone(),
            "hook-agent",
            "build",
        )
        .unwrap();
        let runtime = Runtime::new(
            agent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(AllowTools::new(["ping"])),
        )
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
        Session::builder_arc(Arc::new(RecordingClient::new(vec![])), runtime)
            .session_id(id)
            .references(vec![
                DynReference::new(FileBackedReadOnlyRef {
                    path: ref_path.clone(),
                    loads: AtomicUsize::new(0),
                })
                .unwrap(),
            ])
            .host(host.clone())
            .journal(MemoryJournal::default())
            .agent(agent.agents()[0].clone())
            .permissions(PermissionConfig {
                agent: "hook-agent".into(),
                mode: "build".into(),
                ..Default::default()
            })
    };
    let source = build("source").build().unwrap();
    source.start().await.unwrap();
    for cold in [false, true] {
        let id = if cold { "cold-fork" } else { "direct-fork" };
        let fork = source.fork(build(id)).await.unwrap();
        let pending = fork.checkpoint().await.unwrap();
        let fork = if cold {
            fork.close().await.unwrap();
            Session::restore(build(id), pending.clone()).await.unwrap()
        } else {
            fork
        };
        std::fs::write(&ref_path, id).unwrap();
        fork.refresh_references().await.unwrap();
        assert_eq!(fork.state_view().unwrap()["readonly_doc"]["text"], id);
        assert!(fork.state().unstarted_agent_fork());
        fork.start().await.unwrap();
        let error = fork.recover(pending).await.unwrap_err();
        assert!(error.to_string().contains("pending fork"), "{error}");
        assert!(!fork.state().unstarted_agent_fork());
        assert_eq!(fork.state().variables.get("restored_seen"), None);
        let settled = fork.checkpoint().await.unwrap();
        fork.close().await.unwrap();
        let reopened = Session::restore(build(id), settled).await.unwrap();
        reopened.start().await.unwrap();
        assert_eq!(
            reopened.state().variables.get("restored_seen"),
            Some(&json!("yes"))
        );
        reopened.close().await.unwrap();
    }
    source.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn turn_end_mode_change_restore_and_close_failure_behave_cleanly() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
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
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "hook-agent",
        "build",
    )
    .unwrap();
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(AllowTools::new(["ping"])),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let perms = PermissionConfig {
        agent: "hook-agent".into(),
        mode: "build".into(),
        overrides: AllowTools::new(["ping"]).initial_overrides(),
        ..Default::default()
    };
    let journal = Arc::new(MemoryJournal::default());
    let session = Session::builder_arc(Arc::new(RecordingClient::new(vec!["done"])), runtime)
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
async fn creation_stages_vars_and_mounts_through_initial_epoch() {
    use microcrab_protocol::{
        VariablePersistence, VariableRole, VariableVisibility, VariablesChange,
    };
    for reject in [false, true] {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("MEMORY.md"), "# staged memory").unwrap();
        let journal = Arc::new(MemoryJournal::default());
        let (session, _) = unstarted_with_journal(
            &dir,
            &[LifecycleEventKind::BeforeEnterEpoch],
            HookMode::StageCreation { reject },
            vec![],
            vec![],
            journal.clone(),
        );
        let start = session.start().await;
        if reject {
            let error = start.unwrap_err();
            assert!(error.to_string().contains("blocked by hook"), "{error}");
        } else {
            start.unwrap();
        }
        for snapshot in [session.state(), journal.latest().unwrap().state] {
            assert_eq!(snapshot.agent_initialization_pending, reject);
            assert_eq!(
                snapshot.selected_mode.as_deref(),
                Some(if reject { "build" } else { "plan" })
            );
            let metadata = snapshot.variables.metadata();
            for key in ["prepared", "hook_epoch_entered"] {
                if reject {
                    assert!(snapshot.variables.get_all(key).is_none(), "{key}");
                    assert!(!metadata.contains_key(key), "{key}");
                } else {
                    assert_eq!(
                        snapshot.variables.get(key),
                        Some(&serde_json::json!("yes")),
                        "{key}"
                    );
                    let attributes = &metadata[key];
                    assert_eq!(attributes.owner, VariableRole::Agent, "{key}");
                    assert_eq!(attributes.editors, [VariableRole::Agent], "{key}");
                    assert_eq!(attributes.visibility, VariableVisibility::Visible, "{key}");
                    assert_eq!(
                        attributes.persistence,
                        VariablePersistence::Persisted,
                        "{key}"
                    );
                }
            }
            let wire = serde_json::to_value(&snapshot).unwrap();
            let mounts = &wire["dynamic_reference_mounts"];
            assert_eq!(
                mounts.as_array().map_or(0, Vec::len),
                usize::from(!reject),
                "{mounts}"
            );
        }
        if !reject {
            let state = session.state_handle();
            let before = session.context_snapshot().unwrap();
            let change = VariablesChange {
                set: serde_json::Map::from_iter([
                    ("client_partial".into(), serde_json::json!(true)),
                    ("prepared".into(), serde_json::json!(false)),
                ]),
                ..Default::default()
            };
            assert!(matches!(
                state.change(change).await,
                Err(microcrab_session::Error::VariableForbidden(_))
            ));
            assert!(state.extract("client_partial").is_none());
            assert_eq!(state.extract("prepared"), Some(serde_json::json!("yes")));
            state
                .inject("client_fact", serde_json::json!({"count": 4}))
                .await
                .unwrap();
            let checkpoint = session.checkpoint().await.unwrap();
            assert_eq!(
                checkpoint.state.variables.metadata()["client_fact"].owner,
                VariableRole::Client
            );
            assert_eq!(
                checkpoint.state.variables.get("client_fact"),
                Some(&serde_json::json!({"count": 4}))
            );
            assert_eq!(checkpoint.context.system, before.system);
            assert_eq!(checkpoint.context.tools, before.tools);
            assert_eq!(checkpoint.context.epoch, before.epoch);
        }
        session.close().await.unwrap();
    }
}

#[derive(Default)]
struct PauseCreationCommit {
    initial_epochs: std::sync::atomic::AtomicUsize,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    journal: MemoryJournal,
    pause_ready: bool,
    paused: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl Journal for PauseCreationCommit {
    async fn commit_boundary(
        &self,
        recover: Recover,
        boundary: microcrab_session::NavigationBoundary,
    ) -> Result<(), microcrab_session::Error> {
        if boundary == microcrab_session::NavigationBoundary::EpochInitial {
            assert!(!recover.state.agent_initialization_pending);
            assert_eq!(recover.state.selected_mode.as_deref(), Some("plan"));
            self.initial_epochs.fetch_add(1, Ordering::SeqCst);
        }
        self.commit(recover).await
    }

    async fn commit(&self, recover: Recover) -> Result<(), microcrab_session::Error> {
        use microcrab_session::runtime::journal::AgentInitStatus;
        if recover.state.agent_init.first().is_some_and(|record| {
            record.attempt == 1
                && matches!(
                    (self.pause_ready, &record.status),
                    (false, AgentInitStatus::Intent) | (true, AgentInitStatus::Ready)
                )
        }) && !self.paused.swap(true, Ordering::SeqCst)
        {
            if self.pause_ready {
                assert_eq!(recover.state.selected_mode.as_deref(), Some("plan"));
                assert!(!recover.state.agent_initialization_pending);
            }
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.journal.commit(recover).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn creation_mode_and_policy_remain_private_until_ready_ack() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("MEMORY.md"), "# staged memory").unwrap();
    let journal = Arc::new(PauseCreationCommit {
        pause_ready: true,
        ..Default::default()
    });
    let (session, _) = unstarted_with_journal(
        &dir,
        &[LifecycleEventKind::BeforeEnterEpoch],
        HookMode::StageCreation { reject: false },
        vec![],
        vec![],
        journal.clone(),
    );
    let policy_mode = || {
        session
            .permission_controller()
            .snapshot()
            .unwrap()
            .config
            .mode
            .clone()
    };
    let observe = async {
        journal.entered.notified().await;
        assert_eq!(session.selected_mode().as_deref(), Some("build"));
        assert_eq!(policy_mode(), "build");
        assert_eq!(journal.initial_epochs.load(Ordering::SeqCst), 1);
        let concurrent = session.select_mode("build").await;
        assert!(
            concurrent.is_err(),
            "mode selection raced a reserved creation: {concurrent:?}"
        );
        assert_eq!(
            journal
                .journal
                .latest()
                .unwrap()
                .state
                .selected_mode
                .as_deref(),
            Some("build")
        );
        assert!(session.state().variables.get("prepared").is_none());
        journal.release.notify_one();
    };
    let (start, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(session.start(), observe)
    })
    .await
    .expect("creation must commit after the Journal releases Ready");
    start.unwrap();
    assert_eq!(session.selected_mode().as_deref(), Some("plan"));
    assert_eq!(policy_mode(), "plan");
    assert_eq!(journal.initial_epochs.load(Ordering::SeqCst), 1);
    assert_eq!(
        journal
            .journal
            .latest()
            .unwrap()
            .state
            .selected_mode
            .as_deref(),
        Some("plan")
    );
    session.select_mode("build").await.unwrap();
    assert_eq!(policy_mode(), "build");
    assert_eq!(
        session.state().variables.get("prepared"),
        Some(&json!("yes"))
    );
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn creation_conflict_preserves_concurrent_write_and_requires_new_attempt() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("MEMORY.md"), "# staged memory").unwrap();
    let journal = Arc::new(PauseCreationCommit::default());
    let (session, _) = unstarted_with_journal(
        &dir,
        &[
            LifecycleEventKind::BeforeEnterEpoch,
            LifecycleEventKind::OnModeChanged,
        ],
        HookMode::StageCreation { reject: false },
        vec![],
        vec![],
        journal.clone(),
    );
    let writer = session.state_handle();
    let concurrent = async {
        journal.entered.notified().await;
        // Queue behind the live checkpoint fence before releasing its Journal ACK.
        let write = writer.inject("concurrent", json!(17));
        tokio::pin!(write);
        tokio::select! {
            biased;
            result = &mut write => panic!("write escaped checkpoint fence: {result:?}"),
            _ = std::future::ready(()) => journal.release.notify_one(),
        }
        write.await.unwrap();
    };
    let (start, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(session.start(), concurrent)
    })
    .await
    .expect("creation and concurrent write must settle");
    assert!(
        matches!(
            start,
            Err(microcrab_session::Error::StateObservationConflict)
        ),
        "{start:?}"
    );
    assert!(session.start().await.is_err());
    let failed = journal.journal.latest().unwrap().state;
    assert_eq!(failed.selected_mode.as_deref(), Some("build"));
    assert_eq!(session.selected_mode().as_deref(), Some("build"));
    assert_eq!(failed.variables.get("concurrent"), Some(&json!(17)));
    assert!(failed.variables.get("prepared").is_none());
    assert!(failed.agent_initialization_pending);
    assert_eq!(journal.initial_epochs.load(Ordering::SeqCst), 0);
    assert!(session.state().variables.get("mode_changed_seen").is_none());
    session.retry_agent_init().await.unwrap();
    assert_eq!(
        session.state().variables.get("mode_changed_seen"),
        Some(&json!("yes"))
    );
    session.start().await.unwrap();
    assert_eq!(
        session.state().variables.get("mode_changed_seen"),
        Some(&json!("yes"))
    );
    let ready = journal.journal.latest().unwrap().state;
    assert_eq!(journal.initial_epochs.load(Ordering::SeqCst), 1);
    assert_eq!(ready.agent_init[0].attempt, 2);
    assert_eq!(ready.selected_mode.as_deref(), Some("plan"));
    assert_eq!(session.selected_mode().as_deref(), Some("plan"));
    assert!(!ready.agent_initialization_pending);
    assert_eq!(ready.variables.get("concurrent"), Some(&json!(17)));
    assert_eq!(ready.variables.get("prepared"), Some(&json!("yes")));
    assert_eq!(
        serde_json::to_value(&ready).unwrap()["dynamic_reference_mounts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    session.close().await.unwrap();
}

struct RejectCreationCommit;

#[async_trait::async_trait]
impl Journal for RejectCreationCommit {
    async fn commit(&self, _recover: Recover) -> Result<(), microcrab_session::Error> {
        Ok(())
    }

    async fn commit_boundary(
        &self,
        recover: Recover,
        boundary: microcrab_session::NavigationBoundary,
    ) -> Result<(), microcrab_session::Error> {
        if boundary == microcrab_session::NavigationBoundary::EpochInitial {
            assert!(!recover.state.agent_initialization_pending);
            assert_eq!(recover.state.selected_mode.as_deref(), Some("plan"));
            return Err(microcrab_session::Error::tool(
                "injected creation commit failure",
            ));
        }
        self.commit(recover).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn creation_commit_failure_never_publishes_ready() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("MEMORY.md"), "# staged memory").unwrap();
    let (session, _) = unstarted_with_journal(
        &dir,
        &[LifecycleEventKind::BeforeEnterEpoch],
        HookMode::StageCreation { reject: false },
        vec![],
        vec![],
        Arc::new(RejectCreationCommit),
    );
    let error = session.start().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected creation commit failure"),
        "{error}"
    );
    assert_eq!(session.selected_mode().as_deref(), Some("build"));
    let retry = session.retry_agent_init().await.unwrap_err();
    assert!(retry.to_string().contains("session faulted"), "{retry}");
    assert_eq!(session.selected_mode().as_deref(), Some("build"));
    let state = session.state();
    assert!(state.agent_initialization_pending);
    assert!(state.variables.get("prepared").is_none());
    assert!(
        serde_json::to_value(&state)
            .unwrap()
            .get("dynamic_reference_mounts")
            .is_none()
    );
    assert!(matches!(
        state.agent_init[0].status,
        microcrab_session::runtime::journal::AgentInitStatus::Intent
    ));
    assert!(!session.agent_initialization_complete());
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_initial_epoch_never_certifies_creation_or_runs_the_model() {
    let dir = tempfile::TempDir::new().unwrap();
    let journal = Arc::new(MemoryJournal::default());
    let (session, client) = unstarted_with_journal(
        &dir,
        &[LifecycleEventKind::BeforeEnterEpoch],
        HookMode::RejectEvent,
        vec![],
        vec![],
        journal.clone(),
    );
    let error = session.start().await.unwrap_err();
    assert!(error.to_string().contains("blocked by hook"), "{error}");
    assert!(!session.agent_initialization_complete());
    assert!(session.start().await.is_err());
    assert!(session.submit("blocked").await.is_err());
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    let checkpoint = journal.latest().unwrap();
    assert!(checkpoint.state.agent_initialization_pending);
    assert!(matches!(
        checkpoint.state.agent_init[0].status,
        microcrab_session::runtime::journal::AgentInitStatus::Failed { .. }
    ));
    assert!(session.checkpoint_navigation().await.is_err());
    assert_eq!(session.execution_snapshots().iter().filter(|row| matches!(
        &row.subject, microcrab_session::policy::InvocationSubject::AgentLifecycle { event, .. }
            if event == "before-enter-epoch"
    )).count(), 1);
    session.close().await.unwrap();
}

#[derive(Default)]
struct PauseCatalogWrite {
    memory: MemoryJournal,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    reject: bool,
}

#[async_trait::async_trait]
impl Journal for PauseCatalogWrite {
    async fn commit(&self, recover: Recover) -> Result<(), microcrab_session::Error> {
        self.memory.commit(recover).await
    }

    async fn commit_boundary(
        &self,
        recover: Recover,
        boundary: microcrab_session::NavigationBoundary,
    ) -> Result<(), microcrab_session::Error> {
        if boundary == microcrab_session::NavigationBoundary::EpochInitial
            && recover
                .context
                .tools
                .iter()
                .any(|t| t.name == "client_echo")
        {
            assert!(!recover.context.pending_epoch);
            assert_eq!(recover.context.epoch, recover.state.epoch_id);
            assert_eq!(
                recover.state.variables.get("hook_epoch_entered"),
                Some(&json!("yes"))
            );
            assert_eq!(
                serde_json::to_value(&recover.state).unwrap()["dynamic_reference_mounts"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            self.entered.notify_one();
            self.release.notified().await;
            if self.reject {
                return Err(microcrab_session::Error::tool("catalog write rejected"));
            }
        }
        self.memory.commit(recover).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn environment_hook_writes_wait_for_catalog_ack() {
    for reject in [true, false] {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("MEMORY.md"), "# staged environment").unwrap();
        let journal = Arc::new(PauseCatalogWrite {
            reject,
            ..Default::default()
        });
        let (session, client) = unstarted_with_journal(
            &dir,
            &[LifecycleEventKind::BeforeEnterEpoch],
            HookMode::StageOnBeforeEnterEpoch,
            vec!["new catalog"],
            vec![],
            journal.clone(),
        );
        session.start().await.unwrap();
        let original = session.context_snapshot().unwrap();
        let revision = session.permission_controller().snapshot().unwrap().revision;
        session
            .replace_external_tools(vec![Arc::new(super::wasm_hostless::ClientTool(
                Arc::default(),
            ))])
            .await
            .unwrap();
        let check_private = || {
            assert_eq!(session.state().epoch_id, original.epoch);
            assert_eq!(
                session.permission_controller().snapshot().unwrap().revision,
                revision
            );
            assert!(
                session
                    .state()
                    .variables
                    .get("hook_epoch_entered")
                    .is_none()
            );
            assert!(
                serde_json::to_value(session.state())
                    .unwrap()
                    .get("dynamic_reference_mounts")
                    .is_none()
            );
            assert_eq!(session.context_snapshot().unwrap().tools, original.tools);
            assert_eq!(
                journal.memory.latest().unwrap().context.tools,
                original.tools
            );
            assert_eq!(client.calls.load(Ordering::SeqCst), 0);
        };
        let observe = async {
            journal.entered.notified().await;
            check_private();
            let mut edit = session.permission_controller().snapshot().unwrap().config;
            edit.review = !edit.review;
            let concurrent = session.replace_permissions(revision, edit);
            assert!(
                matches!(
                    concurrent,
                    Err(microcrab_session::policy::PermissionError::StalePolicy)
                ),
                "a catalog commit must reserve its policy revision"
            );
            check_private();
            journal.release.notify_one();
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(session.submit("refresh"), observe)
        })
        .await
        .expect("catalog commit must settle");
        if reject {
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("catalog write rejected"),
                "{error}"
            );
            check_private();
        } else {
            result.unwrap();
            assert_eq!(session.state().epoch_id, original.epoch + 1);
            assert_eq!(
                journal.memory.latest().unwrap().context.epoch,
                original.epoch + 1
            );
            assert_eq!(
                session.state().variables.get("hook_epoch_entered"),
                Some(&json!("yes"))
            );
            assert!(
                session
                    .context_snapshot()
                    .unwrap()
                    .tools
                    .iter()
                    .any(|t| t.name == "client_echo")
            );
            assert_eq!(client.calls.load(Ordering::SeqCst), 1);
            let published = session.permission_controller().snapshot().unwrap();
            assert_eq!(published.revision, revision + 1);
            let mut edit = published.config;
            edit.review = !edit.review;
            session
                .replace_permissions(published.revision, edit)
                .unwrap();
            session.close().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_environment_refresh_keeps_the_admitted_catalog_and_allows_retry() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("MEMORY.md"), "# rejected memory").unwrap();
    let journal = Arc::new(MemoryJournal::default());
    let (session, client) = unstarted_with_journal(
        &dir,
        &[LifecycleEventKind::BeforeEnterEpoch],
        HookMode::AbortOnBeforeEnterEpoch,
        vec!["old catalog"],
        vec![],
        journal.clone(),
    );
    session.start().await.unwrap();
    let original = session.context_snapshot().unwrap();
    let revision = session.permission_controller().snapshot().unwrap().revision;
    let calls = Arc::new(AtomicUsize::new(0));
    session
        .replace_external_tools(vec![Arc::new(super::wasm_hostless::ClientTool(
            calls.clone(),
        ))])
        .await
        .unwrap();
    for _ in 0..2 {
        let error = session.submit("new environment").await.unwrap_err();
        assert!(error.to_string().contains("blocked by hook"), "{error}");
        for snapshot in [
            session.context_snapshot().unwrap(),
            journal.latest().unwrap().context,
        ] {
            assert_eq!(snapshot.tools, original.tools);
            assert_eq!(snapshot.system, original.system);
            assert_eq!(snapshot.epoch, original.epoch);
            assert!(!snapshot.pending_epoch);
        }
        assert_eq!(
            session.permission_controller().snapshot().unwrap().revision,
            revision
        );
        assert!(
            session
                .state()
                .variables
                .get("hook_epoch_entered")
                .is_none()
        );
        assert_eq!(client.calls.load(Ordering::SeqCst), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    session.replace_external_tools(vec![]).await.unwrap();
    session.submit("old environment").await.unwrap();
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn before_enter_epoch_error_aborts_cleanly_without_faulting_session() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("MEMORY.md"), "# rejected memory").unwrap();
    let (session, _client) = build_lifecycle_session(
        &dir,
        &[LifecycleEventKind::BeforeEnterEpoch],
        HookMode::AbortOnBeforeEnterEpoch,
        vec!["turn 1"],
        vec![],
    )
    .await;
    session.start().await.unwrap();
    let rows = session.execution_snapshots();
    assert_eq!(rows.len(), 2);
    assert!(matches!(
        &rows[0].subject,
        microcrab_session::policy::InvocationSubject::AgentInit { .. }
    ));
    assert!(
        matches!(&rows[1].subject, microcrab_session::policy::InvocationSubject::AgentLifecycle { event, .. }
        if event == "before-enter-epoch")
    );
    assert_eq!(
        rows[1].status,
        microcrab_session::runtime::execution::ExecutionStatus::Succeeded
    );
    session.submit("hello").await.unwrap();
    session.compact("manual compact", json!({})).await.unwrap();
    assert!(session.context_snapshot().unwrap().pending_epoch);

    let err = session.submit("enter epoch 1").await.unwrap_err();
    assert!(
        err.to_string().contains("blocked by hook"),
        "unexpected err: {err}"
    );
    let assert_discarded = || {
        let state = session.state();
        assert!(state.variables.get("hook_epoch_entered").is_none());
        assert!(
            serde_json::to_value(&state)
                .unwrap()
                .get("dynamic_reference_mounts")
                .is_none()
        );
    };
    assert_discarded();
    // Pending epoch stays intact and Session is NOT faulted (subsequent retry hits the hook again, not "session faulted").
    assert!(session.context_snapshot().unwrap().pending_epoch);
    let err2 = session.submit("retry enter epoch 1").await.unwrap_err();
    assert!(
        err2.to_string().contains("blocked by hook"),
        "expected clean retry rather than faulted session, got: {err2}"
    );
    assert_discarded();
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
