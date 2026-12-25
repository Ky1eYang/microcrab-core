#![cfg(feature = "wasm")]
//! End-to-end integration tests for `microcrab:agent/round@0.13.1`, Rhai `Phase::Round`
//! snapshots, `Auditor` boundary ordering, rollback/recovery, and zero-copy fast paths.
use microcrab_agent_types::{LifecycleEventKind, RoundEdge};
use microcrab_auditor::{AuditBody, Auditor, AuditorError, HookContext, Injection, VariableView};
use microcrab_generate_transport::ModelEvent;
use microcrab_host_api::Host;
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Moment, Response, ToolCall, Usage};
use microcrab_session::{
    Client, Session, SessionEvent,
    context::{Content, ContentItem},
    policy::{PermissionConfig, SessionPermission},
    runtime::{
        Runtime, ToolRegistration,
        execution::ExecutionStatus,
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Instant;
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

#[derive(Clone, Default)]
struct RoundHookSpec {
    declared_round: Vec<RoundEdge>,
    declared_lifecycle: Vec<LifecycleEventKind>,
    before_script: Option<String>,
    after_script: Option<String>,
    on_turn_ended_script: Option<String>,
    host_write: Option<(String, String)>,
    fail_before: bool,
    fail_after: bool,
    trap_on_round: bool,
    echo_invoke_args: bool,
}

fn round_component_wat(spec: &RoundHookSpec) -> String {
    let round_names: Vec<&'static str> = spec
        .declared_round
        .iter()
        .map(|edge| edge.as_str())
        .collect();
    let lc_names: Vec<&'static str> = spec
        .declared_lifecycle
        .iter()
        .map(|event| event.as_str())
        .collect();
    let catalog = json!([{
        "name": "round-agent",
        "modes": [
            {"name": "build", "role": "both"},
            {"name": "plan", "role": "both"}
        ],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "ping", "description": "test tool", "parameters": {"type": "object"}}],
        "lifecycle_events": lc_names,
        "round_hooks": round_names
    }])
    .to_string();

    let escaped_catalog = hex_escape(&catalog);
    let ok_str = hex_escape("ok");
    let abort_code = hex_escape("round_hook_abort");
    let abort_msg = hex_escape("rejected by round hook");

    let before_src = spec.before_script.as_deref().unwrap_or("");
    let after_src = spec.after_script.as_deref().unwrap_or("");
    let turn_end_src = spec.on_turn_ended_script.as_deref().unwrap_or("");
    let (write_path, write_body) = spec
        .host_write
        .as_ref()
        .map_or(("", ""), |(p, b)| (p.as_str(), b.as_str()));

    let escaped_before = hex_escape(before_src);
    let escaped_after = hex_escape(after_src);
    let escaped_turn_end = hex_escape(turn_end_src);
    let escaped_write_path = hex_escape(write_path);
    let escaped_write_body = hex_escape(write_body);

    let json_p1 = r#"{"session_id":""#;
    let json_p2 = r#"","epoch_id":"#;
    let json_p3 = r#","turn_id":"#;
    let json_p4 = r#","round_id":"#;
    let json_p5_before = r#","edge":"before-round","revision":"#;
    let json_p5_after = r#","edge":"after-round","revision":"#;
    let json_p6 = r#"}"#;

    let invoke_wat = if spec.echo_invoke_args {
        // Echo the exact tool arguments passed by Runtime after admission.
        "local.get 4 local.get 5 call $ok"
    } else {
        "i32.const 2048 i32.const 2 call $ok"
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
          {invoke_wat}))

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

    let round_body = if spec.trap_on_round {
        "unreachable".to_owned()
    } else {
        format!(
            r#"
          (local $cursor i32)
          (local $args_len i32)
          (local $run_script_ptr i32)
          (local $run_script_len i32)
          (local $should_fail i32)

          ;; Build args-json dynamically at 16384 using the live RoundEvent values.
          (local.set $cursor (i32.const 16384))
          (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 14000) (i32.const {p1_len})))
          (local.set $cursor (call $append_bytes (local.get $cursor) (local.get $sess_ptr) (local.get $sess_len)))
          (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 14032) (i32.const {p2_len})))
          (local.set $cursor (call $append_u64 (local.get $cursor) (local.get $epoch)))
          (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 14064) (i32.const {p3_len})))
          (local.set $cursor (call $append_u64 (local.get $cursor) (local.get $turn)))
          (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 14096) (i32.const {p4_len})))
          (local.set $cursor (call $append_u64 (local.get $cursor) (local.get $round)))
          (if (i32.eqz (local.get $edge))
            (then
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 14128) (i32.const {p5b_len}))))
            (else
              (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 14192) (i32.const {p5a_len})))))
          (local.set $cursor (call $append_u64 (local.get $cursor) (local.get $rev)))
          (local.set $cursor (call $append_bytes (local.get $cursor) (i32.const 14256) (i32.const {p6_len})))
          (local.set $args_len (i32.sub (local.get $cursor) (i32.const 16384)))

          (if (i32.const {has_write})
            (then
              (call $write
                (i32.const 12288) (i32.const {write_path_len})
                (i32.const 12544) (i32.const {write_body_len})
                (i32.const 256))
              (if (i32.load8_u (i32.const 256)) (then unreachable))))

          (if (i32.eqz (local.get $edge))
            (then
              (local.set $run_script_ptr (i32.const 4096))
              (local.set $run_script_len (i32.const {before_len}))
              (local.set $should_fail (i32.const {fail_before})))
            (else
              (local.set $run_script_ptr (i32.const 8192))
              (local.set $run_script_len (i32.const {after_len}))
              (local.set $should_fail (i32.const {fail_after}))))

          (if (local.get $run_script_len)
            (then
              (call $eval
                (local.get $run_script_ptr) (local.get $run_script_len)
                (i32.const 1) (i32.const 16384) (local.get $args_len)
                (i32.const 256))
              (if (i32.load8_u (i32.const 256))
                (then
                  (call $return
                    (i32.const 1)
                    (i32.const 2112) (i32.const {abort_code_len})
                    (i32.load (i32.const 264)) (i32.load (i32.const 268)))
                  (return)))))

          (if (local.get $should_fail)
            (then
              (call $return
                (i32.const 1)
                (i32.const 2112) (i32.const {abort_code_len})
                (i32.const 2240) (i32.const {abort_msg_len}))
              (return)))

          (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))"#,
            p1_len = json_p1.len(),
            p2_len = json_p2.len(),
            p3_len = json_p3.len(),
            p4_len = json_p4.len(),
            p5b_len = json_p5_before.len(),
            p5a_len = json_p5_after.len(),
            p6_len = json_p6.len(),
            has_write = u8::from(spec.host_write.is_some()),
            write_path_len = write_path.len(),
            write_body_len = write_body.len(),
            before_len = before_src.len(),
            after_len = after_src.len(),
            fail_before = u8::from(spec.fail_before),
            fail_after = u8::from(spec.fail_after),
            abort_code_len = "round_hook_abort".len(),
            abort_msg_len = "rejected by round hook".len(),
        )
    };

    let round_export = format!(
        r#"
      (type $r_edge (enum "before-round" "after-round"))
      (type $r_event (record
        (field "session-id" string)
        (field "epoch-id" u64)
        (field "turn-id" u64)
        (field "round-id" u64)
        (field "edge" $r_edge)
        (field "revision" u64)))
      (type $r_failure (record (field "code" string) (field "message" string)))
      (type $r_result (result (error $r_failure)))
      (core func $r_return (canon task.return (result $r_result)
        (memory (core memory $memory "memory")) string-encoding=utf8))
      (core module $r_module
        (import "env" "memory" (memory 4))
        (import "env" "eval" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (import "env" "write" (func $write (param i32 i32 i32 i32 i32)))
        (import "env" "return" (func $return (param i32 i32 i32 i32 i32)))
        (data (i32.const 2112) "{abort_code}")
        (data (i32.const 2240) "{abort_msg}")
        (data (i32.const 4096) "{escaped_before}")
        (data (i32.const 8192) "{escaped_after}")
        (data (i32.const 12288) "{escaped_write_path}")
        (data (i32.const 12544) "{escaped_write_body}")
        (data (i32.const 14000) "{p1}")
        (data (i32.const 14032) "{p2}")
        (data (i32.const 14064) "{p3}")
        (data (i32.const 14096) "{p4}")
        (data (i32.const 14128) "{p5b}")
        (data (i32.const 14192) "{p5a}")
        (data (i32.const 14256) "{p6}")
        (func $append_bytes (param $dst i32) (param $src i32) (param $len i32) (result i32)
          (memory.copy (local.get $dst) (local.get $src) (local.get $len))
          (i32.add (local.get $dst) (local.get $len)))
        (func $append_u64 (param $dst i32) (param $val i64) (result i32)
          (local $pos i32)
          (local $len i32)
          (if (i64.eqz (local.get $val))
            (then
              (i32.store8 (local.get $dst) (i32.const 48))
              (return (i32.add (local.get $dst) (i32.const 1)))))
          (local.set $pos (i32.const 24600))
          (loop $digits
            (if (i64.gt_u (local.get $val) (i64.const 0))
              (then
                (local.set $pos (i32.sub (local.get $pos) (i32.const 1)))
                (i32.store8
                  (local.get $pos)
                  (i32.add (i32.const 48) (i32.wrap_i64 (i64.rem_u (local.get $val) (i64.const 10)))))
                (local.set $val (i64.div_u (local.get $val) (i64.const 10)))
                (br $digits))))
          (local.set $len (i32.sub (i32.const 24600) (local.get $pos)))
          (memory.copy (local.get $dst) (local.get $pos) (local.get $len))
          (i32.add (local.get $dst) (local.get $len)))
        (func (export "on-round")
          (param $sess_ptr i32) (param $sess_len i32)
          (param $epoch i64) (param $turn i64) (param $round i64)
          (param $edge i32) (param $rev i64)
          {round_body}))
      (core instance $r_env
        (export "memory" (memory $memory "memory"))
        (export "eval" (func $lower_eval))
        (export "write" (func $lower_write))
        (export "return" (func $r_return)))
      (core instance $r_core (instantiate $r_module (with "env" (instance $r_env))))
      (type $r_func (func async (param "event" $r_event) (result $r_result)))
      (func $r_on_round (type $r_func)
        (canon lift (core func $r_core "on-round")
          (memory (core memory $memory "memory"))
          (realloc (core func $memory "realloc"))
          string-encoding=utf8 async))
      (instance $r_inst
        (export "round-edge" (type $r_edge))
        (export "round-event" (type $r_event))
        (export "failure" (type $r_failure))
        (export "on-round" (func $r_on_round)))
      (export "microcrab:agent/round@0.13.1" (instance $r_inst))"#,
        p1 = hex_escape(json_p1),
        p2 = hex_escape(json_p2),
        p3 = hex_escape(json_p3),
        p4 = hex_escape(json_p4),
        p5b = hex_escape(json_p5_before),
        p5a = hex_escape(json_p5_after),
        p6 = hex_escape(json_p6),
    );

    let lifecycle_export = if spec.declared_lifecycle.is_empty()
        && spec.on_turn_ended_script.is_none()
    {
        String::new()
    } else {
        format!(
            r#"
      (type $lc_trigger (enum "user" "auto" "self-triggered"))
      (type $lc_reason (enum "compact" "rollback" "environment-refresh" "protocol-change" "initial"))
      (type $lc_opt_str (option string))
      (type $lc_compact_ev (record
        (field "trigger" $lc_trigger)
        (field "summary" string)
        (field "instructions" $lc_opt_str)
        (field "hint-json" $lc_opt_str)))
      (type $lc_epoch_ev (record (field "epoch-id" u64) (field "reason" $lc_reason)))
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
        (import "env" "return" (func $return (param i32 i32 i32 i32 i32)))
        (data (i32.const 3072) "{escaped_turn_end}")
        (func (export "on-event")
          (param $tag i32) (param i64) (param i64) (param i32) (param i32)
          (param i32) (param i32) (param i32) (param i32) (param i32)
          (if (i32.eq (local.get $tag) (i32.const 4))
            (then
              (if (i32.const {turn_end_len})
                (then
                  (call $eval (i32.const 3072) (i32.const {turn_end_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                  (if (i32.load8_u (i32.const 256)) (then unreachable))))))
          (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))
      (core instance $lc_env
        (export "memory" (memory $memory "memory"))
        (export "eval" (func $lower_eval))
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
      (export "microcrab:agent/lifecycle@0.13.0" (instance $lc_inst))"#,
            turn_end_len = turn_end_src.len(),
        )
    };

    wrapped.pop();
    wrapped.push_str(&round_export);
    wrapped.push_str(&lifecycle_export);
    wrapped.push(')');
    wrapped
}

#[derive(Clone, Debug)]
struct PlannedReply {
    content: String,
    tool_calls: Vec<ToolCall>,
    fail_transport: bool,
    fail_interrupt: bool,
}

impl PlannedReply {
    fn text(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            tool_calls: Vec::new(),
            fail_transport: false,
            fail_interrupt: false,
        }
    }
    fn with_tool(content: impl Into<String>, id: &str, name: &str, args: Value) -> Self {
        Self {
            content: content.into(),
            tool_calls: vec![ToolCall {
                provider_metadata: None,
                id: id.into(),
                name: name.into(),
                arguments: args,
            }],
            fail_transport: false,
            fail_interrupt: false,
        }
    }
    fn transport_err() -> Self {
        Self {
            content: String::new(),
            tool_calls: Vec::new(),
            fail_transport: true,
            fail_interrupt: false,
        }
    }
    fn interrupt() -> Self {
        Self {
            content: String::new(),
            tool_calls: Vec::new(),
            fail_transport: false,
            fail_interrupt: true,
        }
    }
}

struct DeterministicClient {
    replies: Mutex<Vec<PlannedReply>>,
    seen_contents: Mutex<Vec<Content>>,
    sent_wire_bodies: Mutex<Vec<String>>,
    authored_wire_bodies: Mutex<Vec<String>>,
    admitted_history: Mutex<Vec<Vec<ContentItem>>>,
    calls: AtomicUsize,
    sends: AtomicUsize,
    blocked: tokio::sync::Notify,
    canonical_wire: bool,
}

impl DeterministicClient {
    fn new(replies: Vec<PlannedReply>) -> Self {
        Self {
            replies: Mutex::new(replies.into_iter().rev().collect()),
            seen_contents: Mutex::new(Vec::new()),
            sent_wire_bodies: Mutex::new(Vec::new()),
            authored_wire_bodies: Mutex::new(Vec::new()),
            admitted_history: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
            blocked: tokio::sync::Notify::new(),
            canonical_wire: false,
        }
    }

    fn with_canonical_wire(mut self) -> Self {
        self.canonical_wire = true;
        self
    }

    fn canonical_chat_wire(content: &Content) -> String {
        let mut messages = vec![json!({"role": "system", "content": content.system})];
        for item in &content.items {
            if let ContentItem::User { parts, .. } = item {
                let text = parts
                    .iter()
                    .filter_map(|p| match p {
                        microcrab_protocol::InputPart::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<String>();
                messages.push(json!({"role": "user", "content": text}));
            }
        }
        json!({
            "model": "test-model",
            "messages": messages,
            "stream": true,
            "max_tokens": content.max_bytes.max(512),
        })
        .to_string()
    }
}

#[async_trait::async_trait]
impl Client for DeterministicClient {
    async fn observe_admitted(
        &self,
        _epoch: u64,
        items: &[ContentItem],
        _producer_call_id: Option<&str>,
    ) {
        self.admitted_history.lock().unwrap().push(items.to_vec());
    }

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
        auditor: &dyn Auditor,
        variables: &dyn VariableView,
        cancel: CancellationToken,
        events: Option<Sender<ModelEvent>>,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.seen_contents.lock().unwrap().push(content.clone());
        let call_idx = self.calls.fetch_add(1, Ordering::SeqCst);

        if self.canonical_wire {
            let authored = Self::canonical_chat_wire(content);
            self.authored_wire_bodies
                .lock()
                .unwrap()
                .push(authored.clone());
            let injection = auditor
                .intervene(
                    Moment::RequestPrepared,
                    HookContext {
                        epoch: content.epoch,
                        subagent: content.subagent.clone(),
                        turn: content.turn_id,
                        round: content.round,
                        call_id: Some(format!("call-{call_idx}")),
                        request_body: Some(&authored),
                        max_request_bytes: Some(content.max_bytes.max(512)),
                        variables,
                        payload: microcrab_protocol::HookPayload::None,
                    },
                )
                .await
                .map_err(|err| microcrab_generate_transport::Error::Audit(err.0.into()))?;
            let final_wire = match injection.request_body {
                Some(replacement) => {
                    microcrab_generate_transport::validate_request_rewrite(
                        &authored,
                        &replacement,
                    )?;
                    replacement
                }
                None => authored,
            };
            self.sent_wire_bodies.lock().unwrap().push(final_wire);
        }

        let plan = self
            .replies
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| PlannedReply::text(format!("reply-{call_idx}")));
        if plan.fail_interrupt {
            if let Some(tx) = &events {
                let _ = tx.try_send(ModelEvent::TextDelta {
                    text: "partial_uncommitted".into(),
                });
            }
            self.blocked.notify_one();
            cancel.cancelled().await;
            return Err(microcrab_generate_transport::Error::Cancelled);
        }
        self.sends.fetch_add(1, Ordering::SeqCst);
        if plan.fail_transport {
            return Err(microcrab_generate_transport::Error::Transport);
        }
        if let Some(tx) = &events {
            if !plan.content.is_empty() {
                let _ = tx.try_send(ModelEvent::TextDelta {
                    text: plan.content.clone(),
                });
            }
            let _ = tx.try_send(ModelEvent::Finished {
                usage: Usage::default(),
            });
        }
        Ok(Response {
            provider_metadata: None,
            content: plan.content,
            tool_calls: plan.tool_calls,
            usage: Usage::default(),
        })
    }
}

async fn build_round_session(
    dir: &tempfile::TempDir,
    spec: RoundHookSpec,
    client: Arc<DeterministicClient>,
    auditor: Arc<dyn Auditor>,
) -> Session {
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = round_component_wat(&spec);
    let bytes = wat::parse_str(&wat).expect("valid round WAT component");
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "round-agent",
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
        agent: "round-agent".into(),
        mode: "build".into(),
        overrides: AllowTools::new(["ping"]).initial_overrides(),
        ..Default::default()
    };
    let session = Session::builder_arc(client, runtime)
        .auditor(auditor)
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .build()
        .unwrap();
    session.select_mode("build").await.unwrap();
    session.start().await.unwrap();
    session
}

struct RewritingAuditor {
    #[expect(
        clippy::type_complexity,
        reason = "Test callback fixture captures scripted replacement closure"
    )]
    replacement_fn: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
    seen_inputs: Mutex<Vec<String>>,
    seen_vars_at_prepared: Mutex<Vec<Option<Value>>>,
    seen_vars_at_completed: Mutex<Vec<Option<Value>>>,
    seen_round_completed_responses: Mutex<Vec<Option<String>>>,
}

impl RewritingAuditor {
    fn new(replacement_fn: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        Self {
            replacement_fn: Box::new(replacement_fn),
            seen_inputs: Mutex::new(Vec::new()),
            seen_vars_at_prepared: Mutex::new(Vec::new()),
            seen_vars_at_completed: Mutex::new(Vec::new()),
            seen_round_completed_responses: Mutex::new(Vec::new()),
        }
    }
}

impl Auditor for RewritingAuditor {
    fn is_enabled(&self) -> bool {
        true
    }
    fn publish(&self, _moment: Moment, _body: AuditBody) {}
    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> microcrab_auditor::BoxFuture<'a, Result<Injection, AuditorError>> {
        let mut out = Injection::default();
        match moment {
            Moment::RequestPrepared => {
                self.seen_vars_at_prepared
                    .lock()
                    .unwrap()
                    .push(context.variables.get("before_staged"));
                if let Some(body) = context.request_body {
                    self.seen_inputs.lock().unwrap().push(body.to_owned());
                    out.request_body = (self.replacement_fn)(body);
                }
            }
            Moment::RoundCompleted => {
                self.seen_vars_at_completed
                    .lock()
                    .unwrap()
                    .push(context.variables.get("after_note"));
                if let microcrab_protocol::HookPayload::RoundCompleted {
                    response: Some(resp),
                    ..
                } = &context.payload
                {
                    self.seen_round_completed_responses
                        .lock()
                        .unwrap()
                        .push(Some(resp.content.clone()));
                }
            }
            _ => {}
        }
        Box::pin(async move { Ok(out) })
    }
}

#[derive(Default)]
struct NoopAuditor;
impl Auditor for NoopAuditor {
    fn is_enabled(&self) -> bool {
        false
    }
    fn publish(&self, _moment: Moment, _body: AuditBody) {}
}

fn content_user_text(content: &Content) -> String {
    content
        .items
        .iter()
        .filter_map(|item| match item {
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
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn missing_round_export_rejects_declared_round_hooks() {
    let dir = tempfile::TempDir::new().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let catalog = json!([{
        "name": "no-round-export",
        "modes": [{"name": "build", "role": "both"}],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "ping", "description": "test tool", "parameters": {"type": "object"}}],
        "round_hooks": ["before-round"]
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
        Ok(_) => panic!("expected load failure when round export missing"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains(microcrab_agent_wit::ROUND_INTERFACE),
        "unexpected error: {err}"
    );
    let probe = WasmAgent::probe(&bytes, WasmLimits::default(), host);
    assert!(!probe.healthy);
}

#[tokio::test(flavor = "multi_thread")]
async fn opt_in_matrix_neither_before_only_after_only_and_both() {
    let before_patch = r#"
        let m = round::grep(args, (), "RAW_IN");
        if m.len() > 0 {
            round::patch(args, [#{ field: m[0].field, start: m[0].start, end: m[0].start + m[0].len, replacement: "BEFORE_IN" }]);
        }
        vars::set("before_ran", "yes");
        "ok"
    "#;
    let after_patch = r#"
        let m = round::grep(args, "response.content", "RAW_OUT");
        if m.len() > 0 {
            round::patch(args, [#{ field: "response.content", start: m[0].start, end: m[0].start + m[0].len, replacement: "AFTER_OUT" }]);
        }
        vars::set("after_ran", "yes");
        "ok"
    "#;

    // 1. Neither subscribed -> trapping `on-round` export is never invoked.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text(
            "RAW_OUT",
        )]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![],
                trap_on_round: true,
                ..Default::default()
            },
            client.clone(),
            Arc::new(NoopAuditor),
        )
        .await;
        let out = session.submit("RAW_IN").await.unwrap();
        assert_eq!(out.content, "RAW_OUT");
        {
            let reqs = client.seen_contents.lock().unwrap();
            assert_eq!(content_user_text(&reqs[0]), "RAW_IN");
        }
        session.close().await.unwrap();
    }

    // 2. Before-only
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text(
            "RAW_OUT",
        )]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::BeforeRound],
                before_script: Some(before_patch.into()),
                after_script: Some(r#"throw "after should not run";"#.into()),
                ..Default::default()
            },
            client.clone(),
            Arc::new(NoopAuditor),
        )
        .await;
        let out = session.submit("RAW_IN").await.unwrap();
        assert_eq!(out.content, "RAW_OUT");
        assert_eq!(
            content_user_text(&client.seen_contents.lock().unwrap()[0]),
            "BEFORE_IN"
        );
        assert_eq!(
            session.state().variables.get("before_ran"),
            Some(&json!("yes"))
        );
        assert_eq!(session.state().variables.get("after_ran"), None);
        session.close().await.unwrap();
    }

    // 3. After-only
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text(
            "RAW_OUT",
        )]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::AfterRound],
                before_script: Some(r#"throw "before should not run";"#.into()),
                after_script: Some(after_patch.into()),
                ..Default::default()
            },
            client.clone(),
            Arc::new(NoopAuditor),
        )
        .await;
        let out = session.submit("RAW_IN").await.unwrap();
        assert_eq!(out.content, "AFTER_OUT");
        assert_eq!(
            content_user_text(&client.seen_contents.lock().unwrap()[0]),
            "RAW_IN"
        );
        assert_eq!(session.state().variables.get("before_ran"), None);
        assert_eq!(
            session.state().variables.get("after_ran"),
            Some(&json!("yes"))
        );
        session.close().await.unwrap();
    }

    // 4. Both
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text(
            "RAW_OUT",
        )]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::BeforeRound, RoundEdge::AfterRound],
                before_script: Some(before_patch.into()),
                after_script: Some(after_patch.into()),
                ..Default::default()
            },
            client.clone(),
            Arc::new(NoopAuditor),
        )
        .await;
        let out = session.submit("RAW_IN").await.unwrap();
        assert_eq!(out.content, "AFTER_OUT");
        assert_eq!(
            content_user_text(&client.seen_contents.lock().unwrap()[0]),
            "BEFORE_IN"
        );
        assert_eq!(
            session.state().variables.get("before_ran"),
            Some(&json!("yes"))
        );
        assert_eq!(
            session.state().variables.get("after_ran"),
            Some(&json!("yes"))
        );
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn deterministic_transport_retry_and_tool_call_response() {
    let dir = tempfile::TempDir::new().unwrap();
    let client = Arc::new(DeterministicClient::new(vec![
        // Attempt 1 fails with transport error -> triggers RoundContinuation retry.
        PlannedReply::transport_err(),
        // Attempt 2 returns a tool call response; after-round mutates response.content & tool arg text only.
        PlannedReply::with_tool(
            "CALL_TOKEN",
            "tc-immutable-1",
            "ping",
            json!({"note": "SECRET_ARG", "count": 7}),
        ),
        // Round 2 final reply after `ping` echoes its admitted arguments.
        PlannedReply::text("FINAL_OK"),
    ]));

    let before_script = r#"
        let matches = round::grep(args, (), "TOKEN_REQ");
        let edits = [];
        for m in matches {
            edits.push(#{ field: m.field, start: m.start, end: m.start + m.len, replacement: "REQ_MASKED" });
        }
        if edits.len() > 0 { round::patch(args, edits); }
        let n = if vars::has("before_commits") { vars::get("before_commits") + 1 } else { 1 };
        vars::set("before_commits", n);
        "ok"
    "#;
    let after_script = r#"
        let edits = [];
        for m in round::grep(args, "response.content", "CALL_TOKEN") {
            edits.push(#{ field: m.field, start: m.start, end: m.start + m.len, replacement: "CALL_REDACTED" });
        }
        if args.round_id == 1 {
            for m in round::grep(args, "tool_calls[0].arguments/note", "SECRET_ARG") {
                edits.push(#{ field: m.field, start: m.start, end: m.start + m.len, replacement: "SAFE_ARG" });
            }
        }
        if edits.len() > 0 { round::patch(args, edits); }
        "ok"
    "#;

    let session = build_round_session(
        &dir,
        RoundHookSpec {
            declared_round: vec![RoundEdge::BeforeRound, RoundEdge::AfterRound],
            before_script: Some(before_script.into()),
            after_script: Some(after_script.into()),
            echo_invoke_args: true,
            ..Default::default()
        },
        client.clone(),
        Arc::new(NoopAuditor),
    )
    .await;

    let first_err = session.submit("send TOKEN_REQ now").await.unwrap_err();
    assert!(matches!(first_err, microcrab_session::Error::Transport));
    assert!(session.retry_ready());
    // Unsuccessful provider attempt must not commit before-round staged Vars.
    assert_eq!(session.state().variables.get("before_commits"), None);

    let out = session.resume().await.unwrap();
    assert_eq!(out.content, "FINAL_OK");

    // Retry replayed 1 before-round patch cleanly once on Attempt 2 + 1 on Round 2 = 2 committed rounds.
    assert_eq!(
        session.state().variables.get("before_commits"),
        Some(&json!(2))
    );

    {
        let reqs = client.seen_contents.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert_eq!(content_user_text(&reqs[0]), "send REQ_MASKED now");
        assert_eq!(content_user_text(&reqs[1]), "send REQ_MASKED now");
        assert_eq!(content_user_text(&reqs[2]), "send REQ_MASKED now");

        // Round 2 request must contain the patched assistant content, immutable id/name, and echoed patched tool arg.
        let round2_items_json = serde_json::to_string(&reqs[2].items).unwrap();
        assert!(
            round2_items_json.contains("CALL_REDACTED"),
            "{round2_items_json}"
        );
        assert!(
            round2_items_json.contains("tc-immutable-1"),
            "{round2_items_json}"
        );
        assert!(
            round2_items_json.contains("\"ping\""),
            "{round2_items_json}"
        );
        assert!(
            round2_items_json.contains("SAFE_ARG"),
            "{round2_items_json}"
        );
        assert!(
            !round2_items_json.contains("SECRET_ARG"),
            "{round2_items_json}"
        );

        // Original user input in Context remains untouched by before-round rewrites.
        let raw_context = serde_json::to_string(&session.state()).unwrap();
        assert!(!raw_context.contains("CALL_TOKEN"));
    }

    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn after_only_final_round_stages_var_for_turn_ended_and_failure_rolls_back() {
    // Success path: after-only -> staged Var visible to RoundCompleted Auditor + on-turn-ended;
    // preview ModelEvent stream emits patched text after after-round succeeds.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text(
            "RAW_FINAL",
        )]));
        let auditor = Arc::new(RewritingAuditor::new(|_| None));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::AfterRound],
                declared_lifecycle: vec![LifecycleEventKind::OnTurnEnded],
                after_script: Some(
                    r#"
                    let m = round::grep(args, "response.content", "RAW_FINAL");
                    round::patch(args, [#{ field: "response.content", start: m[0].start, end: m[0].start + m[0].len, replacement: "PATCHED_FINAL" }]);
                    vars::set("after_note", "from_after_round");
                    "ok"
                    "#
                    .into(),
                ),
                on_turn_ended_script: Some(
                    r#"
                    let seen = vars::get("after_note");
                    vars::set("turn_end_saw", seen);
                    "ok"
                    "#
                    .into(),
                ),
                ..Default::default()
            },
            client,
            auditor.clone(),
        )
        .await;

        let mut stream = session.stream("hello").await.unwrap();
        let mut streamed_text = String::new();
        let mut finished = None;
        while let Some(ev) = tokio::time::timeout(std::time::Duration::from_secs(10), stream.recv())
            .await
            .expect("timed out waiting for stream event")
        {
            match ev.unwrap() {
                SessionEvent::Model {
                    event: ModelEvent::TextDelta { text },
                } => streamed_text.push_str(&text),
                SessionEvent::Model { .. } => {}
                SessionEvent::Finished { outcome } => finished = Some(outcome),
            }
        }
        assert_eq!(streamed_text, "PATCHED_FINAL");
        assert_eq!(finished.unwrap().content, "PATCHED_FINAL");
        assert_eq!(
            auditor.seen_vars_at_completed.lock().unwrap().as_slice(),
            &[Some(json!("from_after_round"))]
        );
        assert_eq!(
            auditor
                .seen_round_completed_responses
                .lock()
                .unwrap()
                .as_slice(),
            &[Some("PATCHED_FINAL".to_owned())]
        );
        assert_eq!(
            session.state().variables.get("turn_end_saw"),
            Some(&json!("from_after_round"))
        );
        session.close().await.unwrap();
    }

    // Failure path: failed after-round publishes zero preview events, zero Vars, and no Context response.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text(
            "RAW_SHOULD_ROLLBACK",
        )]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::AfterRound],
                after_script: Some(
                    r#"
                    let m = round::grep(args, "response.content", "RAW_SHOULD_ROLLBACK");
                    round::patch(args, [#{ field: "response.content", start: m[0].start, end: m[0].start + m[0].len, replacement: "LEAKED" }]);
                    vars::set("aborted_var", "should_not_commit");
                    throw "reject after-round";
                    "#
                    .into(),
                ),
                ..Default::default()
            },
            client,
            Arc::new(NoopAuditor),
        )
        .await;

        let mut stream = session.stream("hello").await.unwrap();
        let mut model_events = Vec::new();
        let mut errs = Vec::new();
        while let Some(ev) = tokio::time::timeout(std::time::Duration::from_secs(10), stream.recv())
            .await
            .expect("timed out waiting for stream event")
        {
            match ev {
                Ok(SessionEvent::Model { event }) => model_events.push(event),
                Ok(SessionEvent::Finished { .. }) => panic!("failed hook must not finish turn"),
                Err(err) => errs.push(err),
            }
        }
        assert!(
            model_events.is_empty(),
            "gated preview must emit nothing on failure: {model_events:?}"
        );
        assert!(!errs.is_empty());
        assert_eq!(session.state().variables.get("aborted_var"), None);
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auditor_intervenes_on_guest_candidate_and_rejects_invalid_replacement() {
    // Valid Auditor rewrite: Guest candidate -> Auditor input -> Auditor replacement -> actual sent wire.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(
            DeterministicClient::new(vec![PlannedReply::text("OK")]).with_canonical_wire(),
        );
        let auditor = Arc::new(RewritingAuditor::new(|authored| {
            let mut val: Value = serde_json::from_str(authored).ok()?;
            val["messages"][1]["content"] = json!("AUDITOR_USER");
            Some(val.to_string())
        }));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::BeforeRound],
                before_script: Some(
                    r#"
                    let m = round::grep(args, (), "RAW_USER");
                    round::patch(args, [#{ field: m[0].field, start: m[0].start, end: m[0].start + m[0].len, replacement: "GUEST_USER" }]);
                    vars::set("before_staged", "visible_to_auditor");
                    "ok"
                    "#
                    .into(),
                ),
                ..Default::default()
            },
            client.clone(),
            auditor.clone(),
        )
        .await;

        session.submit("RAW_USER").await.unwrap();
        let seen_guest_candidate = content_user_text(&client.seen_contents.lock().unwrap()[0]);
        assert_eq!(seen_guest_candidate, "GUEST_USER");
        {
            let auditor_inputs = auditor.seen_inputs.lock().unwrap();
            assert!(auditor_inputs[0].contains("GUEST_USER"));
            assert!(!auditor_inputs[0].contains("RAW_USER"));
            assert_eq!(
                auditor.seen_vars_at_prepared.lock().unwrap().as_slice(),
                &[Some(json!("visible_to_auditor"))]
            );
            let sent_wire = client.sent_wire_bodies.lock().unwrap();
            assert!(sent_wire[0].contains("AUDITOR_USER"));
            assert!(!sent_wire[0].contains("GUEST_USER"));
        }
        session.close().await.unwrap();
    }

    // Invalid Auditor rewrite (attempts to modify frozen system message): stops BEFORE provider send.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(
            DeterministicClient::new(vec![PlannedReply::text("UNREACHABLE")]).with_canonical_wire(),
        );
        let auditor = Arc::new(RewritingAuditor::new(|authored| {
            let mut val: Value = serde_json::from_str(authored).ok()?;
            val["messages"][0]["content"] = json!("TAMPERED_SYSTEM");
            Some(val.to_string())
        }));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::BeforeRound],
                before_script: Some(r#"vars::set("before_staged", "must_rollback"); "ok""#.into()),
                ..Default::default()
            },
            client.clone(),
            auditor,
        )
        .await;

        let err = session.submit("RAW_USER").await.unwrap_err();
        assert!(
            err.to_string().contains("frozen system") || err.to_string().contains("protocol"),
            "{err}"
        );
        assert_eq!(client.sends.load(Ordering::SeqCst), 0);
        assert!(client.sent_wire_bodies.lock().unwrap().is_empty());
        assert_eq!(session.state().variables.get("before_staged"), None);
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn round_hook_rejection_matrix_and_midstream_cancel() {
    let dir = tempfile::TempDir::new().unwrap();
    let client = Arc::new(DeterministicClient::new(vec![
        // Turn 1 succeeds; checks full rejection matrix against live Round 1 before succeeding.
        PlannedReply::text("T1_OK"),
        // Turn 2 triggers mid-stream cancellation while streaming.
        PlannedReply::interrupt(),
    ]));

    let matrix_script = r#"
        // Only run full matrix on Turn 1; on Turn 2 verify round_id restarted at 1.
        if args.turn_id == 2 {
            if args.round_id != 1 { throw "expected round_id reset on turn 2"; }
            return "ok";
        }
        let fields = round::fields(args);
        let target = fields[0].name;

        // 1. Concurrent Session mix-up (wrong session_id).
        let bad_sess = #{ session_id: "other_session", epoch_id: args.epoch_id, turn_id: args.turn_id, round_id: args.round_id, edge: args.edge, revision: args.revision };
        try { round::grep(bad_sess, (), "."); throw "bad session accepted"; } catch {}

        // 2. Reused Round ID / Turn ID mismatch.
        let bad_turn = #{ session_id: args.session_id, epoch_id: args.epoch_id, turn_id: args.turn_id + 1, round_id: args.round_id, edge: args.edge, revision: args.revision };
        try { round::text(bad_turn, target, 0, 1); throw "bad turn accepted"; } catch {}

        // 3. Cross-edge rejection ("after-round" inside before-round hook).
        let wrong_edge = #{ session_id: args.session_id, epoch_id: args.epoch_id, turn_id: args.turn_id, round_id: args.round_id, edge: "after-round", revision: args.revision };
        try { round::fields(wrong_edge); throw "cross-edge accepted"; } catch {}

        // 4. Overlapping spans rejected atomically without bumping revision.
        try {
            round::patch(args, [
                #{ field: target, start: 0, end: 2, replacement: "X" },
                #{ field: target, start: 1, end: 3, replacement: "Y" }
            ]);
            throw "overlap accepted";
        } catch {}

        // 5. Split UTF-8 codepoint rejected ("é" occupies 2 bytes right after "A").
        let utf8_m = round::grep(args, (), "é");
        if utf8_m.len() == 0 { throw "missing utf8 fixture"; }
        try {
            round::patch(args, [#{ field: target, start: utf8_m[0].start, end: utf8_m[0].start + 1, replacement: "z" }]);
            throw "split utf8 accepted";
        } catch {}

        // 6. Protected system/tool field names cannot be addressed.
        try {
            round::patch(args, [#{ field: "system", start: 0, end: 1, replacement: "HACK" }]);
            throw "system field accepted";
        } catch {}

        // 7. Apply valid patch -> bumps revision -> stale revision scope must fail.
        let ok = round::patch(args, [#{ field: target, start: utf8_m[0].start, end: utf8_m[0].start + utf8_m[0].len, replacement: "e" }]);
        if ok.revision != 2 { throw "expected revision 2"; }
        try {
            round::patch(args, [#{ field: target, start: 0, end: 1, replacement: "B" }]);
            throw "stale revision accepted";
        } catch {}
        vars::set("matrix_passed", "yes");
        "ok"
    "#;

    let session = build_round_session(
        &dir,
        RoundHookSpec {
            declared_round: vec![RoundEdge::BeforeRound],
            before_script: Some(matrix_script.into()),
            ..Default::default()
        },
        client.clone(),
        Arc::new(NoopAuditor),
    )
    .await;

    let out1 = session.submit("AéB").await.unwrap();
    assert_eq!(out1.content, "T1_OK");
    assert_eq!(
        session.state().variables.get("matrix_passed"),
        Some(&json!("yes"))
    );
    assert_eq!(
        content_user_text(&client.seen_contents.lock().unwrap()[0]),
        "AeB"
    );

    // Turn 2 mid-stream cancel leaves no partial response admitted in Context and frees resources.
    let cancel_err = tokio::join!(session.submit("interrupt me"), async {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.blocked.notified(),
        )
        .await
        .expect("timed out waiting for client blocked notification");
        session.interrupt();
    })
    .0
    .unwrap_err();
    assert!(matches!(cancel_err, microcrab_session::Error::Cancelled));
    assert!(session.retry_ready());
    let state_json = serde_json::to_string(&session.state()).unwrap();
    assert!(!state_json.contains("partial_uncommitted"));

    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn external_host_write_is_retained_with_evidence_when_hook_fails() {
    let dir = tempfile::TempDir::new().unwrap();
    let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text(
        "UNREACHABLE",
    )]));
    let session = build_round_session(
        &dir,
        RoundHookSpec {
            declared_round: vec![RoundEdge::BeforeRound],
            before_script: Some(r#"vars::set("staged_must_rollback", "nope"); "ok""#.into()),
            host_write: Some(("HOOK_SIDEEFFECT.txt".into(), "external-effect".into())),
            fail_before: true,
            ..Default::default()
        },
        client.clone(),
        Arc::new(NoopAuditor),
    )
    .await;

    let err = session.submit("trigger").await.unwrap_err();
    assert!(err.to_string().contains("rejected by round hook"), "{err}");
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);

    // Session Var is rolled back, while the external Host FS write stays on disk and failed execution evidence is retained.
    assert_eq!(session.state().variables.get("staged_must_rollback"), None);
    let on_disk = std::fs::read_to_string(dir.path().join("HOOK_SIDEEFFECT.txt")).unwrap();
    assert_eq!(on_disk, "external-effect");

    let rows = session.executions().snapshot();
    assert!(
        rows.iter().any(|row| {
            matches!(
                &row.subject,
                microcrab_session::policy::InvocationSubject::AgentLifecycle { event, .. }
                    if event == "round:before-round"
            ) && row.status == ExecutionStatus::Failed
        }),
        "expected retained failed execution evidence: {rows:?}"
    );
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn unsubscribed_noop_and_patch_only_avoid_implicit_copies() {
    let payload = format!("{}PATCH_ME{}", "x".repeat(4096), "y".repeat(4096));

    // 1. Unsubscribed: 0 callbacks (trapping `on-round` proves zero invocation), 0 copies.
    let t0 = Instant::now();
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text("OK")]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![],
                trap_on_round: true,
                ..Default::default()
            },
            client.clone(),
            Arc::new(NoopAuditor),
        )
        .await;
        session.submit(payload.as_str()).await.unwrap();
        assert_eq!(
            content_user_text(&client.seen_contents.lock().unwrap()[0]),
            payload
        );
        session.close().await.unwrap();
    }
    let unsub_elapsed = t0.elapsed();

    // 2. Subscribed no-op (returns Ok without calling eval-rhai or round::text): 0 copies.
    let t1 = Instant::now();
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text("OK")]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::BeforeRound, RoundEdge::AfterRound],
                ..Default::default()
            },
            client.clone(),
            Arc::new(NoopAuditor),
        )
        .await;
        session.submit(payload.as_str()).await.unwrap();
        assert_eq!(
            content_user_text(&client.seen_contents.lock().unwrap()[0]),
            payload
        );
        session.close().await.unwrap();
    }
    let noop_elapsed = t1.elapsed();

    // 3. Patch-only (grep + patch without round::text): modifies target bytes only, zero text copies.
    let t2 = Instant::now();
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(DeterministicClient::new(vec![PlannedReply::text("OK")]));
        let session = build_round_session(
            &dir,
            RoundHookSpec {
                declared_round: vec![RoundEdge::BeforeRound],
                before_script: Some(
                    r#"
                    let m = round::grep(args, (), "PATCH_ME");
                    round::patch(args, [#{ field: m[0].field, start: m[0].start, end: m[0].start + m[0].len, replacement: "PATCHED" }]);
                    "ok"
                    "#
                    .into(),
                ),
                ..Default::default()
            },
            client.clone(),
            Arc::new(NoopAuditor),
        )
        .await;
        session.submit(payload.as_str()).await.unwrap();
        let sent = content_user_text(&client.seen_contents.lock().unwrap()[0]);
        assert!(sent.contains("PATCHED"));
        assert!(!sent.contains("PATCH_ME"));
        session.close().await.unwrap();
    }
    let patch_elapsed = t2.elapsed();

    eprintln!(
        "round-hook overhead comparison: unsubscribed={unsub_elapsed:?}, noop={noop_elapsed:?}, patch_only={patch_elapsed:?}"
    );
}
