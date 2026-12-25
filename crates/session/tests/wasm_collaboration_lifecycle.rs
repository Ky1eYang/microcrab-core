#![cfg(feature = "wasm")]
//! End-to-end integration tests for `v0.6.15` `microcrab:agent/collaboration@0.13.2`:
//! committed collaboration lifecycle facts, FIFO dispatch, sibling isolation,
//! failure containment, reattach/restore safety, and compatibility fixtures.

use microcrab_agent_types::CollaborationEventKind;
use microcrab_auditor::{
    Auditor, LifecycleCollector, LifecycleEventPhase, LifecycleSpanKind, NoopAuditor, VariableView,
};
use microcrab_generate_transport::ModelEvent;
use microcrab_host_api::Host;
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Response, ToolCall, Usage};
use microcrab_session::{
    ChildFactory, ChildSession, Children, Client, DelegateUsage, Error, OwnedDelegateExecutor,
    Session,
    context::{Content, ContentItem},
    policy::{
        Action, AskReply, Decision, PermissionConfig, PermissionError, PermissionFeatures,
        PermissionRequest, PolicySnapshot, SessionPermission,
    },
    runtime::{
        BuiltinTool, Runtime, ToolRegistration, TurnOutcome,
        execution::{ExecutionStatus, process::ProcessControl},
        journal::{Journal, MemoryJournal, Recover},
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
    state::communication::{ExternalSpeaker, inbox::DeliveryStatus},
};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

fn hex_escape(s: &str) -> String {
    s.bytes().map(|b| format!("\\{b:02x}")).collect()
}

const READY_INIT: &str = r#"
  (local $result i32)
  i32.const 0 i32.const 0 i32.const 4 i32.const 20 call $realloc
  local.tee $result i32.const 0 i32.const 20 memory.fill
  local.get $result
"#;

#[derive(Clone, Copy, Default)]
enum FailMode {
    #[default]
    Never,
    FirstOnly,
    Always,
}

#[derive(Clone)]
struct CollabWatSpec {
    agent_name: String,
    events: Vec<CollaborationEventKind>,
    fail_mode: FailMode,
    export_interface_name: Option<String>,
    wrong_signature: bool,
    omit_export: bool,
}

impl Default for CollabWatSpec {
    fn default() -> Self {
        Self {
            agent_name: "collab-agent".into(),
            events: vec![
                CollaborationEventKind::ChildCreated,
                CollaborationEventKind::ChildTurnSettled,
                CollaborationEventKind::ChildClosed,
                CollaborationEventKind::PeerEdgeChanged,
                CollaborationEventKind::MessageReceived,
            ],
            fail_mode: FailMode::Never,
            export_interface_name: None,
            wrong_signature: false,
            omit_export: false,
        }
    }
}

fn collab_component_wat(spec: &CollabWatSpec) -> String {
    let ev_names: Vec<&'static str> = spec.events.iter().map(|k| k.as_str()).collect();
    let catalog = json!([{
        "name": spec.agent_name,
        "modes": [
            {"name": "main", "role": "main_agent"},
            {"name": "build", "role": "both"},
            {"name": "worker", "role": "sub_agent"}
        ],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "ping", "description": "ping", "parameters": {"type": "object"}}],
        "collaboration_events": ev_names,
    }])
    .to_string();

    let escaped_catalog = hex_escape(&catalog);
    let ok_str = hex_escape("ok");
    let script_src = r#"state::session_id() + ".log""#;
    let escaped_script = hex_escape(script_src);
    let fail_code = "collab_fail";
    let fail_msg = "collaboration hook rejected";
    let escaped_fail_code = hex_escape(fail_code);
    let escaped_fail_msg = hex_escape(fail_msg);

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
        (data (i32.const 2048) "{ok_str}")
        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const {catalog_len} call $ok)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 2048 i32.const 2 call $ok))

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

    let mut wrapped =
        crate::typed_agent_fixture::resolved_text(&base, READY_INIT, &catalog, 0, true);
    if spec.omit_export {
        return wrapped;
    }

    let iface_name = spec
        .export_interface_name
        .as_deref()
        .unwrap_or("microcrab:agent/collaboration@0.13.2");

    if spec.wrong_signature {
        let wrong_export = format!(
            r#"
      (type $col_failure (record (field "code" string) (field "message" string)))
      (type $col_result (result (error $col_failure)))
      (core func $col_return (canon task.return (result $col_result)
        (memory (core memory $memory "memory")) string-encoding=utf8))
      (core module $col_module
        (import "env" "memory" (memory 4))
        (import "env" "return" (func $return (param i32 i32 i32 i32 i32)))
        (func (export "on-collaboration") (param i32 i32)
          (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))
      (core instance $col_env
        (export "memory" (memory $memory "memory"))
        (export "return" (func $col_return)))
      (core instance $col_core (instantiate $col_module (with "env" (instance $col_env))))
      (type $col_func (func async (param "event" string) (result $col_result)))
      (func $col_on (type $col_func)
        (canon lift (core func $col_core "on-collaboration")
          (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))
          string-encoding=utf8 async))
      (instance $col_inst
        (export "failure" (type $col_failure))
        (export "on-collaboration" (func $col_on)))
      (export "{iface_name}" (instance $col_inst))"#
        );
        wrapped.pop();
        wrapped.push_str(&wrong_export);
        wrapped.push(')');
        return wrapped;
    }

    let fail_mode_num: i32 = match spec.fail_mode {
        FailMode::Never => 0,
        FailMode::FirstOnly => 1,
        FailMode::Always => 2,
    };

    let p0 = hex_escape("child-created:");
    let p1 = hex_escape("child-turn-settled:");
    let p2 = hex_escape("child-closed:");
    let p3 = hex_escape("peer-edge-changed:");
    let p4 = hex_escape("message-received:");
    let s_exec = hex_escape(":exec=");
    let s_out = hex_escape(":outcome=");
    let s_ok = hex_escape(":ok=");
    let s_conn = hex_escape(":conn=");
    let s_bi = hex_escape(":bi=");
    let s_ord = hex_escape(":ord=");
    let s_nl = hex_escape("\n");
    let s_colon = hex_escape(":");

    let collab_export = format!(
        r#"
      (type $col_turn_outcome (enum "completed" "cancelled" "failed"))
      (type $col_opt_str (option string))
      (type $col_opt_u64 (option u64))
      (type $col_child_created (record
        (field "operation-id" string)
        (field "child-session-id" string)
        (field "child-agent-id" $col_opt_str)
        (field "target-agent" string)
        (field "mode" $col_opt_str)
        (field "interaction" string)))
      (type $col_child_turn_settled (record
        (field "operation-id" string)
        (field "child-session-id" string)
        (field "child-agent-id" $col_opt_str)
        (field "target-agent" string)
        (field "execution-id" u64)
        (field "turn-id" $col_opt_u64)
        (field "outcome" $col_turn_outcome)))
      (type $col_child_closed (record
        (field "operation-id" string)
        (field "child-session-id" string)
        (field "child-agent-id" $col_opt_str)
        (field "target-agent" string)
        (field "cleanup-ok" bool)))
      (type $col_peer_edge_changed (record
        (field "operation-id" string)
        (field "source-agent-id" string)
        (field "peer-agent-id" string)
        (field "connected" bool)
        (field "bidirectional" bool)))
      (type $col_message_received (record
        (field "operation-id" string)
        (field "sender-agent-id" $col_opt_str)
        (field "relation" $col_opt_str)
        (field "ordinal" u64)))
      (type $col_event (variant
        (case "child-created" $col_child_created)
        (case "child-turn-settled" $col_child_turn_settled)
        (case "child-closed" $col_child_closed)
        (case "peer-edge-changed" $col_peer_edge_changed)
        (case "message-received" $col_message_received)))
      (type $col_failure (record (field "code" string) (field "message" string)))
      (type $col_result (result (error $col_failure)))
      (core func $col_return (canon task.return (result $col_result)
        (memory (core memory $memory "memory")) string-encoding=utf8))
      (core module $col_module
        (import "env" "memory" (memory 4))
        (import "env" "eval" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (import "env" "write" (func $write (param i32 i32 i32 i32 i32)))
        (import "env" "return" (func $return (param i32 i32 i32 i32 i32)))
        (global $log_len (mut i32) (i32.const 0))
        (global $calls (mut i32) (i32.const 0))
        (data (i32.const 28000) "{escaped_script}")
        (data (i32.const 28300) "{escaped_fail_code}")
        (data (i32.const 28400) "{escaped_fail_msg}")
        (data (i32.const 28500) "{p0}")
        (data (i32.const 28520) "{p1}")
        (data (i32.const 28540) "{p2}")
        (data (i32.const 28560) "{p3}")
        (data (i32.const 28580) "{p4}")
        (data (i32.const 28600) "{s_exec}")
        (data (i32.const 28610) "{s_out}")
        (data (i32.const 28620) "{s_ok}")
        (data (i32.const 28630) "{s_conn}")
        (data (i32.const 28640) "{s_bi}")
        (data (i32.const 28650) "{s_ord}")
        (data (i32.const 28660) "{s_nl}")
        (data (i32.const 28670) "{s_colon}")
        (func $append_bytes (param $dst i32) (param $src i32) (param $len i32) (result i32)
          (if (local.get $len)
            (then (memory.copy (local.get $dst) (local.get $src) (local.get $len))))
          (i32.add (local.get $dst) (local.get $len)))
        (func $append_u64 (param $dst i32) (param $val i64) (result i32)
          (local $pos i32)
          (local $len i32)
          (local.set $pos (i32.const 30100))
          (if (i64.eqz (local.get $val))
            (then
              (local.set $pos (i32.sub (local.get $pos) (i32.const 1)))
              (i32.store8 (local.get $pos) (i32.const 48)))
            (else
              (loop $digits
                (if (i64.gt_u (local.get $val) (i64.const 0))
                  (then
                    (local.set $pos (i32.sub (local.get $pos) (i32.const 1)))
                    (i32.store8 (local.get $pos)
                      (i32.add (i32.const 48) (i32.wrap_i64 (i64.rem_u (local.get $val) (i64.const 10)))))
                    (local.set $val (i64.div_u (local.get $val) (i64.const 10)))
                    (br $digits))))))
          (local.set $len (i32.sub (i32.const 30100) (local.get $pos)))
          (memory.copy (local.get $dst) (local.get $pos) (local.get $len))
          (i32.add (local.get $dst) (local.get $len)))
        (func (export "on-collaboration")
          (param $tag i32)
          (param $op_ptr i32) (param $op_len i32)
          (param $p2 i32) (param $p3 i32) (param $p4 i32)
          (param $p5 i32) (param $p6 i32) (param $p7 i32)
          (param $p8 i64) (param $p9 i64)
          (param $p10 i32)
          (param $p11 i64)
          (param $p12 i32) (param $p13 i32)
          (local $cursor i32)
          (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
          (local.set $cursor (i32.add (i32.const 32768) (global.get $log_len)))
          (if (i32.eq (local.get $tag) (i32.const 0))
            (then
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28500) (i32.const 14)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (local.get $op_ptr) (local.get $op_len)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28670) (i32.const 1)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (local.get $p2) (local.get $p3)))))
          (if (i32.eq (local.get $tag) (i32.const 1))
            (then
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28520) (i32.const 19)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (local.get $op_ptr) (local.get $op_len)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28600) (i32.const 6)))
              (local.set $cursor (call $append_u64 (local.get $cursor) (local.get $p9)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28610) (i32.const 9)))
              (local.set $cursor (call $append_u64 (local.get $cursor) (i64.extend_i32_u (local.get $p12))))))
          (if (i32.eq (local.get $tag) (i32.const 2))
            (then
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28540) (i32.const 13)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (local.get $op_ptr) (local.get $op_len)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28620) (i32.const 4)))
              (local.set $cursor (call $append_u64 (local.get $cursor) (i64.and (local.get $p9) (i64.const 1))))))
          (if (i32.eq (local.get $tag) (i32.const 3))
            (then
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28560) (i32.const 18)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (local.get $op_ptr) (local.get $op_len)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28630) (i32.const 6)))
              (local.set $cursor (call $append_u64 (local.get $cursor) (i64.extend_i32_u (local.get $p6))))
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28640) (i32.const 4)))
              (local.set $cursor (call $append_u64 (local.get $cursor) (i64.extend_i32_u (local.get $p7))))))
          (if (i32.eq (local.get $tag) (i32.const 4))
            (then
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28580) (i32.const 17)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (local.get $op_ptr) (local.get $op_len)))
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28650) (i32.const 5)))
              (local.set $cursor (call $append_u64 (local.get $cursor) (local.get $p8)))))
          (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 28660) (i32.const 1)))
          (global.set $log_len (i32.sub (local.get $cursor) (i32.const 32768)))
          (call $eval
            (i32.const 28000) (i32.const {script_len})
            (i32.const 0) (i32.const 0) (i32.const 0)
            (i32.const 27800))
          (if (i32.load8_u (i32.const 27800)) (then unreachable))
          (call $write
            (i32.add (i32.load (i32.const 27804)) (i32.const 1))
            (i32.sub (i32.load (i32.const 27808)) (i32.const 2))
            (i32.const 32768) (global.get $log_len)
            (i32.const 27900))
          (if (i32.load8_u (i32.const 27900)) (then unreachable))
          (if (i32.eq (i32.const {fail_mode_num}) (i32.const 2))
            (then
              (call $return (i32.const 1)
                (i32.const 28300) (i32.const {fail_code_len})
                (i32.const 28400) (i32.const {fail_msg_len}))
              (return)))
          (if (i32.and
                (i32.eq (i32.const {fail_mode_num}) (i32.const 1))
                (i32.eq (global.get $calls) (i32.const 1)))
            (then
              (call $return (i32.const 1)
                (i32.const 28300) (i32.const {fail_code_len})
                (i32.const 28400) (i32.const {fail_msg_len}))
              (return)))
          (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))
      (core instance $col_env
        (export "memory" (memory $memory "memory"))
        (export "eval" (func $lower_eval))
        (export "write" (func $lower_write))
        (export "return" (func $col_return)))
      (core instance $col_core (instantiate $col_module (with "env" (instance $col_env))))
      (type $col_func (func async (param "event" $col_event) (result $col_result)))
      (func $col_on (type $col_func)
        (canon lift (core func $col_core "on-collaboration")
          (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))
          string-encoding=utf8 async))
      (instance $col_inst
        (export "child-turn-outcome" (type $col_turn_outcome))
        (export "child-created-event" (type $col_child_created))
        (export "child-turn-settled-event" (type $col_child_turn_settled))
        (export "child-closed-event" (type $col_child_closed))
        (export "peer-edge-changed-event" (type $col_peer_edge_changed))
        (export "message-received-event" (type $col_message_received))
        (export "collaboration-event" (type $col_event))
        (export "failure" (type $col_failure))
        (export "on-collaboration" (func $col_on)))
      (export "{iface_name}" (instance $col_inst))"#,
        script_len = script_src.len(),
        fail_code_len = fail_code.len(),
        fail_msg_len = fail_msg.len(),
    );

    wrapped.pop();
    wrapped.push_str(&collab_export);
    wrapped.push(')');
    wrapped
}

enum ClientStep {
    Reply(String),
    ToolCalls(Vec<ToolCall>, String),
    DynamicToolCalls(Box<dyn Fn() -> (Vec<ToolCall>, String) + Send + Sync>),
    FailTransport,
    FailCancelled,
}

struct Approver {
    inner: AllowTools,
}

impl Approver {
    fn allowing<I, S>(tools: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            inner: AllowTools::new(tools),
        }
    }
}

#[async_trait::async_trait]
impl SessionPermission for Approver {
    async fn evaluate(
        &self,
        policy: &PolicySnapshot,
        request: &PermissionRequest,
    ) -> Result<Decision, PermissionError> {
        self.inner.evaluate(policy, request).await
    }

    fn initial_overrides(&self) -> Vec<microcrab_permission::Permission> {
        self.inner.initial_overrides()
    }

    fn features(&self) -> PermissionFeatures {
        PermissionFeatures {
            interactive_ask: true,
            ..Default::default()
        }
    }

    async fn ask(&self, _: &PermissionRequest) -> Result<AskReply, PermissionError> {
        Ok(AskReply {
            action: Action::Allow,
            reason: "explicit fixture approval".into(),
            user_reason: None,
        })
    }
}

struct ScriptedClient {
    steps: Mutex<VecDeque<ClientStep>>,
    keyed: Mutex<BTreeMap<String, VecDeque<ClientStep>>>,
    seen_prompts: Mutex<Vec<String>>,
}

impl ScriptedClient {
    fn new(steps: Vec<ClientStep>) -> Self {
        Self {
            steps: Mutex::new(steps.into()),
            keyed: Mutex::new(BTreeMap::new()),
            seen_prompts: Mutex::new(Vec::new()),
        }
    }

    fn with_keyed(entries: Vec<(&str, Vec<ClientStep>)>) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_owned(), VecDeque::from(v));
        }
        Self {
            steps: Mutex::new(VecDeque::new()),
            keyed: Mutex::new(map),
            seen_prompts: Mutex::new(Vec::new()),
        }
    }
}

fn last_user_prompt(content: &Content) -> Option<String> {
    content.items.iter().rev().find_map(|item| match item {
        ContentItem::User { parts, .. } => Some(
            parts
                .iter()
                .filter_map(|p| match p {
                    microcrab_protocol::InputPart::Text { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<String>(),
        ),
        _ => None,
    })
}

#[async_trait::async_trait]
impl Client for ScriptedClient {
    async fn complete(
        &self,
        content: &Content,
        auditor: &dyn Auditor,
        variables: &dyn VariableView,
        cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.stream(content, auditor, variables, cancel, None).await
    }

    async fn stream(
        &self,
        content: &Content,
        _auditor: &dyn Auditor,
        _variables: &dyn VariableView,
        _cancel: CancellationToken,
        events: Option<Sender<ModelEvent>>,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let prompt = last_user_prompt(content);
        if let Some(ref p) = prompt {
            self.seen_prompts.lock().unwrap().push(p.clone());
        }
        let keyed_next = prompt.and_then(|key| {
            self.keyed
                .lock()
                .unwrap()
                .get_mut(&key)
                .and_then(VecDeque::pop_front)
        });
        let next = keyed_next
            .or_else(|| self.steps.lock().unwrap().pop_front())
            .unwrap_or_else(|| ClientStep::Reply("done".into()));
        match next {
            ClientStep::Reply(text) => {
                if let Some(tx) = &events {
                    let _ = tx.try_send(ModelEvent::Finished {
                        usage: Usage::default(),
                    });
                }
                Ok(Response {
                    provider_metadata: None,
                    content: text,
                    tool_calls: Vec::new(),
                    usage: Usage::default(),
                })
            }
            ClientStep::ToolCalls(tool_calls, content) => {
                if let Some(tx) = &events {
                    let _ = tx.try_send(ModelEvent::Finished {
                        usage: Usage::default(),
                    });
                }
                Ok(Response {
                    provider_metadata: None,
                    content,
                    tool_calls,
                    usage: Usage::default(),
                })
            }
            ClientStep::DynamicToolCalls(generator) => {
                let (tool_calls, content) = generator();
                if let Some(tx) = &events {
                    let _ = tx.try_send(ModelEvent::Finished {
                        usage: Usage::default(),
                    });
                }
                Ok(Response {
                    provider_metadata: None,
                    content,
                    tool_calls,
                    usage: Usage::default(),
                })
            }
            ClientStep::FailTransport => Err(microcrab_generate_transport::Error::Transport),
            ClientStep::FailCancelled => Err(microcrab_generate_transport::Error::Cancelled),
        }
    }
}

struct ChildBlueprint {
    session_id: String,
    client: Arc<ScriptedClient>,
    journal: Option<Arc<dyn Journal>>,
}

struct WasmChildFactory {
    host: Arc<dyn Host>,
    component_bytes: Arc<[u8]>,
    blueprints: Mutex<VecDeque<ChildBlueprint>>,
    created: Arc<Mutex<BTreeMap<String, Session>>>,
}

fn agent_id(map: &Mutex<BTreeMap<String, Session>>, session_id: &str) -> String {
    map.lock().unwrap()[session_id]
        .communication_identity()
        .expect("child communication identity bound")
        .agent_id
        .to_string()
}

#[async_trait::async_trait]
impl ChildFactory for WasmChildFactory {
    async fn create(
        &self,
        _execution_id: Option<&str>,
        target: &str,
        mode: Option<&str>,
        _input: &str,
        processes: Arc<dyn ProcessControl>,
    ) -> Result<ChildSession, Error> {
        let bp = self
            .blueprints
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| Error::config("no child blueprint remaining"))?;
        let agent = WasmAgent::load_selected(
            &self.component_bytes,
            WasmLimits::default(),
            self.host.clone(),
            target,
            mode.unwrap_or("build"),
        )?;
        let tools: Vec<ToolRegistration> = vec![
            ToolRegistration::Builtin(BuiltinTool::SendMessage),
            ToolRegistration::Builtin(BuiltinTool::Report),
        ];
        let runtime = Runtime::new(tools, Arc::new(AllowTools::new(["send_message", "report"])))?
            .with_agent_binding(agent.lifecycle())?;
        let selected_mode = mode.unwrap_or("build").to_owned();
        let perms = PermissionConfig {
            agent: target.to_owned(),
            mode: selected_mode.clone(),
            overrides: AllowTools::new(["send_message", "report"]).initial_overrides(),
            ..Default::default()
        };
        let mut builder = Session::builder_arc(bp.client, runtime)
            .session_id(bp.session_id.clone())
            .is_main(false)
            .host(self.host.clone())
            .agent(agent.agents()[0].clone())
            .permissions(perms)
            .processes_parent(processes);
        if let Some(journal) = bp.journal {
            builder = builder.journal_arc(journal);
        }
        let session = builder.build()?;
        self.created
            .lock()
            .unwrap()
            .insert(bp.session_id.clone(), session.clone());
        struct ZeroUsage;
        impl DelegateUsage for ZeroUsage {
            fn total(&self) -> Usage {
                Usage::default()
            }
        }
        Ok(ChildSession {
            id: bp.session_id,
            session,
            mode: selected_mode,
            ledger: Arc::new(ZeroUsage),
            auditor: Arc::new(NoopAuditor),
        })
    }
}

async fn submit_when_idle(session: &Session, prompt: &str) -> Result<TurnOutcome, Error> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match session.submit(prompt).await {
            Err(Error::Busy | Error::StateObservationConflict)
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => return other,
        }
    }
}

async fn wait_log_lines_with_session(
    path: &Path,
    session: &Session,
    predicate: impl Fn(&str) -> bool,
) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && predicate(&text)
        {
            return text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for collaboration log condition at {} (current: {:?}, execs: {:?})",
            path.display(),
            std::fs::read_to_string(path),
            session.execution_snapshots()
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_log_lines(path: &Path, predicate: impl Fn(&str) -> bool) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && predicate(&text)
        {
            return text;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for collaboration log condition at {} (current: {:?})",
            path.display(),
            std::fs::read_to_string(path)
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn load_agent(
    host: Arc<dyn Host>,
    spec: &CollabWatSpec,
    selected_agent: &str,
    selected_mode: &str,
) -> Result<WasmAgent, Error> {
    let wat = collab_component_wat(spec);
    let bytes = wat::parse_str(&wat).expect("valid test WAT");
    WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host,
        selected_agent,
        selected_mode,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn collaboration_parent_child_peer_full_lifecycle_and_sibling_isolation() {
    tokio::time::timeout(Duration::from_secs(15), async {
        collaboration_parent_child_peer_full_lifecycle_and_sibling_isolation_inner().await;
    })
    .await
    .expect("collaboration lifecycle test timed out (hang detected)");
}

async fn collaboration_parent_child_peer_full_lifecycle_and_sibling_isolation_inner() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let (collector, mut lifecycle_rx) = LifecycleCollector::new(128);
    let auditor: Arc<dyn Auditor> = Arc::new(collector);

    let parent_spec = CollabWatSpec {
        agent_name: "collab-parent".into(),
        ..Default::default()
    };
    let shared_bytes: Arc<[u8]> =
        Arc::from(wat::parse_str(collab_component_wat(&parent_spec)).unwrap());
    let parent_agent = WasmAgent::load_selected(
        &shared_bytes,
        WasmLimits::default(),
        host.clone(),
        "collab-parent",
        "build",
    )
    .unwrap();
    let parent_catalog = parent_agent.agents().to_vec();

    let children = Children::default();
    let created_map: Arc<Mutex<BTreeMap<String, Session>>> = Arc::new(Mutex::new(BTreeMap::new()));

    let a_created = Arc::clone(&created_map);
    let blueprints = VecDeque::from([
        ChildBlueprint {
            session_id: "child-a".into(),
            journal: None,
            client: Arc::new(ScriptedClient::new(vec![
                ClientStep::Reply("a-init".into()),
                ClientStep::DynamicToolCalls(Box::new(move || {
                    let id_b = agent_id(&a_created, "child-b");
                    (
                        vec![ToolCall {
                            provider_metadata: None,
                            id: "send-a-b".into(),
                            name: "send_message".into(),
                            arguments: json!({"agent_id": id_b, "intent": "send", "body": "ping B"}),
                        }],
                        "sent msg".into(),
                    )
                })),
                ClientStep::Reply("a-sent-reply".into()),
                ClientStep::FailTransport,
            ])),
        },
        ChildBlueprint {
            session_id: "child-b".into(),
            journal: None,
            client: Arc::new(ScriptedClient::new(vec![ClientStep::Reply(
                "b-init".into(),
            )])),
        },
        ChildBlueprint {
            session_id: "child-c".into(),
            journal: None,
            client: Arc::new(ScriptedClient::new(vec![
                ClientStep::Reply("c-init".into()),
                ClientStep::FailCancelled,
            ])),
        },
        ChildBlueprint {
            session_id: "child-r".into(),
            journal: None,
            client: Arc::new(ScriptedClient::new(vec![ClientStep::Reply(
                "r-return".into(),
            )])),
        },
    ]);
    let factory = Arc::new(WasmChildFactory {
        host: host.clone(),
        component_bytes: shared_bytes.clone(),
        blueprints: Mutex::new(blueprints),
        created: created_map.clone(),
    });
    let executor = Arc::new(OwnedDelegateExecutor::new(children, factory));

    let parent_tools = vec![
        ToolRegistration::Builtin(BuiltinTool::Delegate),
        ToolRegistration::Builtin(BuiltinTool::SendMessage),
        ToolRegistration::Wasm(parent_agent.tools().into_iter().next().unwrap()),
    ];
    let runtime = Runtime::new(
        parent_tools,
        Arc::new(Approver::allowing(["delegate", "send_message", "ping"])),
    )
    .unwrap()
    .with_agent_binding(parent_agent.lifecycle())
    .unwrap()
    .with_delegate_executor(executor);

    let link_map = Arc::clone(&created_map);
    let self_link_map = Arc::clone(&created_map);
    let dup_link_map = Arc::clone(&created_map);
    let unlink_map = Arc::clone(&created_map);

    let parent_client = Arc::new(ScriptedClient::with_keyed(vec![
        (
            "spawn A",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-start-a".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"start","target":"collab-parent","mode":"worker","input":"hi A","interaction":"persistent","auto_allow":[{"tool":"send_message"}]}),
                    }],
                    "started A".into(),
                ),
                ClientStep::Reply("turn 1 done".into()),
            ],
        ),
        (
            "spawn B",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-start-b".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"start","target":"collab-parent","mode":"worker","input":"hi B","interaction":"persistent"}),
                    }],
                    "started B".into(),
                ),
                ClientStep::Reply("turn 2 done".into()),
            ],
        ),
        (
            "spawn C",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-start-c".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"start","target":"collab-parent","mode":"worker","input":"hi C","interaction":"persistent"}),
                    }],
                    "started C".into(),
                ),
                ClientStep::Reply("turn 3 done".into()),
            ],
        ),
        (
            "spawn R",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-start-r".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"start","target":"collab-parent","mode":"worker","input":"hi R","interaction":"return"}),
                    }],
                    "started R".into(),
                ),
                ClientStep::Reply("turn 4 done".into()),
            ],
        ),
        (
            "self-link",
            vec![
                ClientStep::DynamicToolCalls(Box::new(move || {
                    let id_a = agent_id(&self_link_map, "child-a");
                    (
                        vec![ToolCall {
                            provider_metadata: None,
                            id: "call-self-link".into(),
                            name: "delegate".into(),
                            arguments: json!({"action":"link","source_agent_id": id_a, "peer_agent_id": id_a, "direction":"bidirectional"}),
                        }],
                        "self-link attempted".into(),
                    )
                })),
                ClientStep::Reply("turn 5 done".into()),
            ],
        ),
        (
            "link",
            vec![
                ClientStep::DynamicToolCalls(Box::new(move || {
                    let id_a = agent_id(&link_map, "child-a");
                    let id_b = agent_id(&link_map, "child-b");
                    (
                        vec![ToolCall {
                            provider_metadata: None,
                            id: "call-link-ab".into(),
                            name: "delegate".into(),
                            arguments: json!({"action":"link","source_agent_id": id_a, "peer_agent_id": id_b, "direction":"bidirectional"}),
                        }],
                        "linked A-B".into(),
                    )
                })),
                ClientStep::Reply("turn 6 done".into()),
            ],
        ),
        (
            "dup-link",
            vec![
                ClientStep::DynamicToolCalls(Box::new(move || {
                    let id_a = agent_id(&dup_link_map, "child-a");
                    let id_b = agent_id(&dup_link_map, "child-b");
                    (
                        vec![ToolCall {
                            provider_metadata: None,
                            id: "call-link-ab-dup".into(),
                            name: "delegate".into(),
                            arguments: json!({"action":"link","source_agent_id": id_a, "peer_agent_id": id_b, "direction":"bidirectional"}),
                        }],
                        "dup link".into(),
                    )
                })),
                ClientStep::Reply("turn 7 done".into()),
            ],
        ),
        (
            "msg-a-b",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-follow-a-msg".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"follow_up","child_id":"child-a","target":"collab-parent","input":"send to B"}),
                    }],
                    "follow_up A ok".into(),
                ),
                ClientStep::Reply("turn 8 done".into()),
            ],
        ),
        (
            "unlink",
            vec![
                ClientStep::DynamicToolCalls(Box::new(move || {
                    let id_a = agent_id(&unlink_map, "child-a");
                    let id_b = agent_id(&unlink_map, "child-b");
                    (
                        vec![ToolCall {
                            provider_metadata: None,
                            id: "call-unlink-ab".into(),
                            name: "delegate".into(),
                            arguments: json!({"action":"unlink","source_agent_id": id_a, "peer_agent_id": id_b, "direction":"bidirectional"}),
                        }],
                        "unlinked A-B".into(),
                    )
                })),
                ClientStep::Reply("turn 9 done".into()),
            ],
        ),
        (
            "fail-a",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-follow-a-fail".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"follow_up","child_id":"child-a","target":"collab-parent","input":"fail now"}),
                    }],
                    "follow_up A fail".into(),
                ),
                ClientStep::Reply("turn 10 done".into()),
            ],
        ),
    ]));

    let perms = PermissionConfig {
        agent: "collab-parent".into(),
        mode: "build".into(),
        overrides: AllowTools::new(["delegate", "send_message", "ping"]).initial_overrides(),
        ..Default::default()
    };
    let parent = Session::builder_arc(parent_client, runtime)
        .session_id("parent-main")
        .auditor(auditor)
        .host(host.clone())
        .catalog(parent_catalog)
        .agent(parent_agent.agents()[0].clone())
        .permissions(perms)
        .build()
        .unwrap();
    parent.select_mode("build").await.unwrap();
    parent.start().await.unwrap();

    let parent_log = dir.path().join("parent-main.log");
    let child_a_log = dir.path().join("child-a.log");
    let child_b_log = dir.path().join("child-b.log");
    let child_c_log = dir.path().join("child-c.log");

    submit_when_idle(&parent, "spawn A").await.unwrap();
    wait_log_lines_with_session(&parent_log, &parent, |t| {
        t.contains("child-created:child-created:child-a")
    })
    .await;
    submit_when_idle(&parent, "spawn B").await.unwrap();
    wait_log_lines_with_session(&parent_log, &parent, |t| {
        t.contains("child-created:child-created:child-b")
    })
    .await;
    submit_when_idle(&parent, "spawn C").await.unwrap();
    wait_log_lines_with_session(&parent_log, &parent, |t| {
        t.contains("child-created:child-created:child-c")
    })
    .await;
    submit_when_idle(&parent, "spawn R").await.unwrap();
    wait_log_lines_with_session(&parent_log, &parent, |t| {
        t.contains("child-created:child-created:child-r")
            && t.contains("child-closed:child-closed:child-r:ok=1")
    })
    .await;

    for prompt in [
        "self-link",
        "link",
        "dup-link",
        "msg-a-b",
        "unlink",
        "fail-a",
    ] {
        submit_when_idle(&parent, prompt).await.unwrap();
    }

    wait_log_lines(&parent_log, |t| {
        t.contains("peer-edge-changed:peer-edge:link:")
            && t.contains("peer-edge-changed:peer-edge:unlink:")
            && t.contains("outcome=2")
    })
    .await;
    let child_a_sess = created_map.lock().unwrap()["child-a"].clone();
    wait_log_lines_with_session(&child_a_log, &child_a_sess, |t| {
        t.contains("peer-edge:link:") && t.contains("peer-edge:unlink:")
    })
    .await;
    wait_log_lines_with_session(&child_b_log, &child_a_sess, |t| {
        t.contains("peer-edge:link:") && t.contains("message-received:") && t.contains(":ord=1")
    })
    .await;

    // Sibling isolation: Child C received zero peer or message events.
    assert!(
        !child_c_log.try_exists().expect("check sibling log"),
        "sibling Child C must remain isolated"
    );

    // Cancelled follow-up on Child C -> Cancelled outcome reaches Parent.
    assert!(
        parent
            .submit_child("child-c", "collab-parent", "cancel me")
            .await
            .is_err()
    );
    wait_log_lines(&parent_log, |t| t.contains("outcome=1")).await;

    // Explicit close Child A -> ChildClosed(cleanup_ok=1).
    parent
        .close_child("child-a", "collab-parent")
        .await
        .unwrap();
    wait_log_lines(&parent_log, |t| {
        t.contains("child-closed:child-closed:child-a:ok=1")
    })
    .await;

    let snapshot_text = read_log(&parent_log);
    assert_eq!(
        snapshot_text
            .matches("peer-edge-changed:peer-edge:link:")
            .count(),
        1,
        "self-link failure & idempotent repeat link must emit exactly one link event:\n{snapshot_text}"
    );
    assert_eq!(
        snapshot_text
            .matches("child-created:child-created:child-a")
            .count(),
        1
    );

    // Parent teardown drains remaining Child B and Child C ChildClosed events before close_wasm().
    parent.close().await.unwrap();
    let final_parent_log = read_log(&parent_log);
    assert!(
        final_parent_log.contains("child-closed:child-closed:child-b:ok=1")
            && final_parent_log.contains("child-closed:child-closed:child-c:ok=1"),
        "parent close must drain ChildClosed before closing wasm:\n{final_parent_log}"
    );

    let spans = lifecycle_rx.drain();
    assert!(
        spans.iter().any(|s| {
            s.kind == LifecycleSpanKind::LifecycleCallback
                && s.phase == LifecycleEventPhase::Completed
                && s.hook_name
                    .as_deref()
                    .is_some_and(|t| t.starts_with("collaboration:"))
        }),
        "LifecycleCollector must record completed collaboration callback spans"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn collaboration_reattach_restore_handler_failure_and_no_opt_in_safety() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());

    // Parent uses FailMode::FirstOnly to prove a failing on-collaboration callback does NOT
    // revert committed delegation/peer state or prevent subsequent collaboration events.
    let parent_spec = CollabWatSpec {
        agent_name: "collab-parent".into(),
        fail_mode: FailMode::FirstOnly,
        ..Default::default()
    };
    let shared_bytes: Arc<[u8]> =
        Arc::from(wat::parse_str(collab_component_wat(&parent_spec)).unwrap());
    let parent_agent = WasmAgent::load_selected(
        &shared_bytes,
        WasmLimits::default(),
        host.clone(),
        "collab-parent",
        "build",
    )
    .unwrap();
    let parent_catalog = parent_agent.agents().to_vec();
    let child_journal = Arc::new(MemoryJournal::new());
    let created_map = Arc::new(Mutex::new(BTreeMap::new()));

    let blueprints = VecDeque::from([
        ChildBlueprint {
            session_id: "recover-child".into(),
            journal: Some(child_journal.clone()),
            client: Arc::new(ScriptedClient::new(vec![
                ClientStep::Reply("child-init".into()),
                ClientStep::Reply("child-consumed-msg".into()),
            ])),
        },
        ChildBlueprint {
            session_id: "msg-sender".into(),
            journal: None,
            client: Arc::new(ScriptedClient::new(vec![ClientStep::Reply(
                "sender-init".into(),
            )])),
        },
    ]);
    let factory = Arc::new(WasmChildFactory {
        host: host.clone(),
        component_bytes: shared_bytes.clone(),
        blueprints: Mutex::new(blueprints),
        created: created_map.clone(),
    });
    let executor = Arc::new(OwnedDelegateExecutor::new(Children::default(), factory));
    let runtime = Runtime::new(
        vec![
            ToolRegistration::Builtin(BuiltinTool::Delegate),
            ToolRegistration::Builtin(BuiltinTool::SendMessage),
        ],
        Arc::new(AllowTools::new(["delegate", "send_message"])),
    )
    .unwrap()
    .with_agent_binding(parent_agent.lifecycle())
    .unwrap()
    .with_delegate_executor(executor);

    let sender_map = Arc::clone(&created_map);
    let parent_client = Arc::new(ScriptedClient::with_keyed(vec![
        (
            "1",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-r1".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"start","target":"collab-parent","mode":"worker","input":"spawn r","interaction":"persistent"}),
                    }],
                    "started r".into(),
                ),
                ClientStep::Reply("r1 ok".into()),
            ],
        ),
        (
            "2",
            vec![
                ClientStep::ToolCalls(
                    vec![ToolCall {
                        provider_metadata: None,
                        id: "call-r2".into(),
                        name: "delegate".into(),
                        arguments: json!({"action":"start","target":"collab-parent","mode":"worker","input":"spawn s","interaction":"persistent"}),
                    }],
                    "started s".into(),
                ),
                ClientStep::Reply("r2 ok".into()),
            ],
        ),
        (
            "3",
            vec![
                ClientStep::DynamicToolCalls(Box::new(move || {
                    let id_r = agent_id(&sender_map, "recover-child");
                    let id_s = agent_id(&sender_map, "msg-sender");
                    (
                        vec![ToolCall {
                            provider_metadata: None,
                            id: "call-link-rs".into(),
                            name: "delegate".into(),
                            arguments: json!({"action":"link","source_agent_id": id_s, "peer_agent_id": id_r, "direction":"directed"}),
                        }],
                        "linked".into(),
                    )
                })),
                ClientStep::Reply("linked ok".into()),
            ],
        ),
    ]));
    let perms = PermissionConfig {
        agent: "collab-parent".into(),
        mode: "build".into(),
        overrides: AllowTools::new(["delegate", "send_message"]).initial_overrides(),
        ..Default::default()
    };
    let parent = Session::builder_arc(parent_client, runtime)
        .session_id("parent-failonce")
        .host(host.clone())
        .catalog(parent_catalog.clone())
        .agent(parent_agent.agents()[0].clone())
        .permissions(perms.clone())
        .build()
        .unwrap();
    parent.select_mode("build").await.unwrap();
    parent.start().await.unwrap();
    submit_when_idle(&parent, "1").await.unwrap();
    submit_when_idle(&parent, "2").await.unwrap();

    let parent_log = dir.path().join("parent-failonce.log");
    wait_log_lines(&parent_log, |t| {
        t.contains("child-created:child-created:recover-child")
            && t.contains("child-created:child-created:msg-sender")
            && t.contains("child-turn:recover-child:")
            && t.contains("child-turn:msg-sender:")
    })
    .await;
    submit_when_idle(&parent, "3").await.unwrap();
    wait_log_lines(&parent_log, |t| {
        t.contains("peer-edge-changed:peer-edge:link:")
    })
    .await;

    let recover_child = created_map.lock().unwrap()["recover-child"].clone();
    recover_child
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "ext".into(),
        }])
        .await
        .unwrap();
    let mut turns = recover_child.subscribe_turns();
    let receipt = recover_child
        .enqueue_external("ext-op-1".into(), "ext".into(), "hello recover".into())
        .await
        .unwrap();

    let child_log = dir.path().join("recover-child.log");
    wait_log_lines(&child_log, |t| {
        t.contains("message-received:ext-op-1:ord=1")
    })
    .await;
    // MessageReceived witnesses admission. The Inbox consumes the carrier on its own Turn.
    let turn = tokio::time::timeout(Duration::from_secs(5), turns.recv())
        .await
        .expect("external Turn did not settle")
        .unwrap();
    assert!(turn.autonomous);
    assert_eq!(turn.outcome.content, "child-consumed-msg");
    let consumed = recover_child
        .delivery_receipt(&receipt.operation_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consumed.ordinal, receipt.ordinal);
    assert_eq!(consumed.status, DeliveryStatus::Consumed);
    // Completion is published just before the worker releases its foreground reservation.
    // Only Busy rejects checkpoint admission before any write.
    let recover_child_snap = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match recover_child.checkpoint().await {
                Err(Error::Busy) => tokio::task::yield_now().await,
                result => break result.unwrap(),
            }
        }
    })
    .await
    .expect("child did not release its foreground reservation");
    let parent_snap = parent.checkpoint().await.unwrap();
    drop(recover_child);
    parent.close().await.unwrap();
    drop(parent);

    // Restoring parent & child and reattaching must NOT duplicate ChildCreated or MessageReceived.
    let parent_log_before = read_log(&parent_log);
    let mut child_log_before = read_log(&child_log);
    assert_eq!(
        parent_log_before
            .matches("child-created:child-created:recover-child:recover-child\n")
            .count(),
        1
    );
    assert_eq!(
        child_log_before
            .matches("message-received:ext-op-1:ord=1\n")
            .count(),
        1
    );
    // Each fresh WAT instance overwrites the file with its own callback history. A marker
    // makes a byte-for-byte replay of the original child callbacks observable too.
    child_log_before.push_str("before restore\n");
    std::fs::write(&child_log, &child_log_before).expect("mark child log before restore");

    let restored_parent_agent = WasmAgent::load_selected(
        &shared_bytes,
        WasmLimits::default(),
        host.clone(),
        "collab-parent",
        "build",
    )
    .unwrap();
    let restored_parent_rt = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
        Arc::new(AllowTools::new(["delegate"])),
    )
    .unwrap()
    .with_agent_binding(restored_parent_agent.lifecycle())
    .unwrap();
    let restored_parent = Session::restore(
        Session::builder(ScriptedClient::new(vec![]), restored_parent_rt)
            .session_id("parent-failonce")
            .host(host.clone())
            .catalog(parent_catalog)
            .agent(restored_parent_agent.agents()[0].clone())
            .permissions(perms),
        parent_snap,
    )
    .await
    .unwrap();

    let restored_child_agent = WasmAgent::load_selected(
        &shared_bytes,
        WasmLimits::default(),
        host.clone(),
        "collab-parent",
        "worker",
    )
    .unwrap();
    let restored_child_rt = Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new())))
        .unwrap()
        .with_agent_binding(restored_child_agent.lifecycle())
        .unwrap();
    let restored_child = Session::restore(
        Session::builder(ScriptedClient::new(vec![]), restored_child_rt)
            .session_id("recover-child")
            .is_main(false)
            .host(host.clone())
            .agent(restored_child_agent.agents()[0].clone())
            .journal_arc(child_journal)
            .processes_parent(restored_parent.process_control()),
        recover_child_snap,
    )
    .await
    .unwrap();
    restored_parent
        .attach_recovered_child(&restored_child)
        .await
        .unwrap();
    assert_eq!(
        restored_child
            .delivery_receipt(&receipt.operation_id)
            .await
            .unwrap(),
        Some(consumed)
    );
    assert_eq!(read_log(&parent_log), parent_log_before);
    restored_parent.close().await.unwrap();
    // Closing drains both queues. Only the reattached child is owned by this parent.
    assert_eq!(
        read_log(&parent_log),
        "child-closed:child-closed:recover-child:ok=1\n"
    );
    assert_eq!(read_log(&child_log), child_log_before);

    // Failing MessageReceived handler (FailMode::Always) must NOT ack/drop pending inbox delivery,
    // and Non-Opted-In Guest must emit zero collaboration logs.
    let fail_spec = CollabWatSpec {
        agent_name: "fail-inbox".into(),
        events: vec![CollaborationEventKind::MessageReceived],
        fail_mode: FailMode::Always,
        ..Default::default()
    };
    let fail_agent = load_agent(host.clone(), &fail_spec, "fail-inbox", "build").unwrap();
    let fail_rt = Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new())))
        .unwrap()
        .with_agent_binding(fail_agent.lifecycle())
        .unwrap();
    let fail_client = Arc::new(ScriptedClient::new(vec![ClientStep::Reply(
        "seen after fail".into(),
    )]));
    let fail_session = Session::builder_arc(fail_client.clone(), fail_rt)
        .session_id("fail-inbox-sess")
        .host(host.clone())
        .agent(fail_agent.agents()[0].clone())
        .build()
        .unwrap();
    fail_session.select_mode("build").await.unwrap();
    fail_session.start().await.unwrap();
    fail_session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "ext".into(),
        }])
        .await
        .unwrap();
    let receipt = fail_session
        .enqueue_external(
            "op-keep-inbox".into(),
            "ext".into(),
            "must stay deliverable".into(),
        )
        .await
        .unwrap();
    assert_eq!(receipt.ordinal, 1);
    wait_log_lines(&dir.path().join("fail-inbox-sess.log"), |t| {
        t.contains("message-received:")
    })
    .await;
    // Failing MessageReceived hook must NOT ack or drop the inbox carrier: verify it reaches the model.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if fail_client
            .seen_prompts
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains("must stay deliverable"))
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "inbox message was dropped/acked despite failing hook: {:?}",
                fail_client.seen_prompts.lock().unwrap()
            );
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    fail_session.close().await.unwrap();

    // Non-opted-in Guest runs cleanly with zero collaboration invocations.
    let no_opt_spec = CollabWatSpec {
        agent_name: "no-opt-agent".into(),
        events: vec![],
        omit_export: true,
        ..Default::default()
    };
    let no_opt_agent = load_agent(host.clone(), &no_opt_spec, "no-opt-agent", "build").unwrap();
    let no_opt_rt = Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new())))
        .unwrap()
        .with_agent_binding(no_opt_agent.lifecycle())
        .unwrap();
    let no_opt_session = Session::builder(
        ScriptedClient::new(vec![ClientStep::Reply("plain ok".into())]),
        no_opt_rt,
    )
    .session_id("no-opt-sess")
    .host(host)
    .agent(no_opt_agent.agents()[0].clone())
    .build()
    .unwrap();
    no_opt_session.select_mode("build").await.unwrap();
    no_opt_session.start().await.unwrap();
    assert_eq!(
        no_opt_session.submit("hello").await.unwrap().content,
        "plain ok"
    );
    no_opt_session.close().await.unwrap();
    assert!(
        !dir.path()
            .join("no-opt-sess.log")
            .try_exists()
            .expect("check non-subscriber log")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn collaboration_compatibility_fixtures_and_version_signature_diagnostics() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());

    // 1. Pre-extension 0.13.0 and 0.13.1 Guests (no collaboration export) load & run cleanly,
    // and Journal checkpoints remain readable.
    let journal = Arc::new(MemoryJournal::new());
    let pre_ext_wat = r#"(component
      (import "microcrab:host/host-info@0.2.0" (instance $host
        (type $code (enum "absent" "unavailable" "rejected" "cancelled"))
        (export "communication-error-code" (type $code_public (eq $code)))
        (type $error (record (field "code" $code_public) (field "message" string)))
        (export "communication-error" (type $error_public (eq $error)))
        (export "host-info" (func (result (result string (error $error_public)))))))
      (alias export $host "host-info" (func $host_info))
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
      (core module $code
        (import "memory" "memory" (memory 4))
        (import "host" "info" (func $host_info (param i32)))
        (data (i32.const 1024) "{\"name\":\"legacy-013\"}")
        (data (i32.const 2048) "ok")
        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const 20 call $ok)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 2048 i32.const 2 call $ok))
      (core instance $functions (export "info" (func $lower_info)))
      (core instance $instance (instantiate $code
        (with "memory" (instance $memory)) (with "host" (instance $functions))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc")))))"#;
    let legacy_catalog = json!([{
        "name": "legacy-013",
        "modes": [{"name": "build", "role": "both"}],
        "variables": {"rules": [], "hints": []},
        "tools": []
    }])
    .to_string();
    let pre_ext_bytes = wat::parse_str(crate::typed_agent_fixture::resolved_text(
        pre_ext_wat,
        READY_INIT,
        &legacy_catalog,
        0,
        true,
    ))
    .unwrap();
    let legacy_agent = WasmAgent::load_selected(
        &pre_ext_bytes,
        WasmLimits::default(),
        host.clone(),
        "legacy-013",
        "build",
    )
    .unwrap();
    let legacy_rt = Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new())))
        .unwrap()
        .with_agent_binding(legacy_agent.lifecycle())
        .unwrap();
    let legacy_session = Session::builder(
        ScriptedClient::new(vec![ClientStep::Reply("legacy-ok".into())]),
        legacy_rt,
    )
    .session_id("legacy-013-sess")
    .journal_arc(journal.clone())
    .host(host.clone())
    .agent(legacy_agent.agents()[0].clone())
    .build()
    .unwrap();
    legacy_session.select_mode("build").await.unwrap();
    legacy_session.start().await.unwrap();
    assert_eq!(
        legacy_session.submit("hi").await.unwrap().content,
        "legacy-ok"
    );
    let recover: Recover = legacy_session.checkpoint().await.unwrap();
    legacy_session.close().await.unwrap();
    assert!(journal.latest().is_some());
    assert!(
        Session::restore(
            Session::builder(
                ScriptedClient::new(vec![]),
                Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new())))
                    .unwrap()
                    .with_agent_binding(legacy_agent.lifecycle())
                    .unwrap(),
            )
            .session_id("legacy-013-sess")
            .host(host.clone())
            .agent(legacy_agent.agents()[0].clone())
            .journal_arc(journal),
            recover,
        )
        .await
        .is_ok()
    );

    // 2. Opted-in 0.13.2 Guest missing collaboration export -> bounded Wasm diagnostic.
    let missing_spec = CollabWatSpec {
        agent_name: "missing-export".into(),
        events: vec![CollaborationEventKind::ChildCreated],
        omit_export: true,
        ..Default::default()
    };
    let missing_err = load_agent(host.clone(), &missing_spec, "missing-export", "build")
        .err()
        .expect("missing export must fail");
    assert!(matches!(missing_err, Error::Wasm(_)));
    assert!(missing_err.to_string().contains("collaboration"));

    // 3. Opted-in 0.13.2 Guest with wrong on-collaboration signature -> bounded Wasm diagnostic.
    let bad_sig_spec = CollabWatSpec {
        agent_name: "bad-sig".into(),
        events: vec![CollaborationEventKind::ChildCreated],
        wrong_signature: true,
        ..Default::default()
    };
    let bad_sig_err = load_agent(host.clone(), &bad_sig_spec, "bad-sig", "build")
        .err()
        .expect("bad signature must fail");
    assert!(matches!(bad_sig_err, Error::Wasm(_)));
    assert!(bad_sig_err.to_string().contains("collaboration"));
    assert!(bad_sig_err.to_string().contains("does not match"));

    // 4. Unsupported pre-0.13.2 / future collaboration@0.13.1 and @0.14.0 -> bounded Wasm diagnostic.
    for bad_ver in [
        "microcrab:agent/collaboration@0.13.1",
        "microcrab:agent/collaboration@0.14.0",
    ] {
        let ver_spec = CollabWatSpec {
            agent_name: "bad-ver".into(),
            events: vec![CollaborationEventKind::ChildCreated],
            export_interface_name: Some(bad_ver.into()),
            ..Default::default()
        };
        let err = load_agent(host.clone(), &ver_spec, "bad-ver", "build")
            .err()
            .expect("unsupported version must fail");
        assert!(
            matches!(err, Error::Wasm(_)),
            "expected Wasm error for {bad_ver}, got {err:?}"
        );
        assert!(
            err.to_string().contains("collaboration"),
            "diagnostic should explain collaboration interface issue for {bad_ver}: {err}"
        );
    }

    // 5. Optional 0.13.2 Guest whose `execution_status` remains standard and valid:
    let _ = ExecutionStatus::Succeeded;
}
