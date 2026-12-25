#![cfg(feature = "wasm")]
//! Integration tests for `v0.6.13` Agent Wake, phase-scoped `session::request_wake`,
//! consecutive Turn budgets, Inbox priority/preemption, external/framework coexistence,
//! fork ownership reset, and double-restore recovery invariants.

use microcrab_agent_types::LifecycleEventKind;
use microcrab_auditor::VariableView;
use microcrab_host_api::Host;
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Response, ToolCall, ToolDefinition, Usage};
use microcrab_session::{
    AgentWakeReceipt, Auditor, Client, Error, Limits, Session, UserSource,
    context::{Content, ContentItem},
    policy::{PermissionConfig, SessionPermission},
    runtime::{
        Runtime, ToolRegistration,
        execution::{ExecutionController, ToolFailure, ToolFailureKind, ToolOutput},
        journal::{
            AdmissionCheckpoint, AgentMutationRecord, Journal, MemoryJournal, NavigationBoundary,
            Recover,
        },
        tool::{AllowTools, Tool, ToolContext},
        wasm::{WasmAgent, WasmLimits},
    },
    state::communication::ExternalSpeaker,
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy)]
enum WakeBehavior {
    Always { max_turn: Option<u64> },
    CoalesceOnTurn1,
    ConflictOnTurn1,
    IllegalInOnTurnEnded,
    CustomBtc(&'static str),
    CustomBtcNoVars(&'static str),
}

#[derive(Clone, Copy, Debug)]
enum ClientFault {
    InterruptOnCall(usize),
    TransportOnCall(usize),
}

struct WakeTestClient {
    replies: Mutex<Vec<String>>,
    requests: Mutex<Vec<Content>>,
    calls: AtomicUsize,
    ping_once: AtomicBool,
    held_once: AtomicBool,
    fault: Mutex<Option<ClientFault>>,
    blocked: tokio::sync::Notify,
    release: tokio::sync::Notify,
    pause_on_call: AtomicUsize,
}

impl WakeTestClient {
    fn new(replies: Vec<&str>) -> Self {
        Self {
            replies: Mutex::new(replies.into_iter().rev().map(str::to_owned).collect()),
            requests: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            ping_once: AtomicBool::new(false),
            held_once: AtomicBool::new(false),
            fault: Mutex::new(None),
            blocked: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            pause_on_call: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Client for WakeTestClient {
    async fn complete(
        &self,
        content: &Content,
        _auditor: &dyn Auditor,
        _vars: &dyn VariableView,
        cancel: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.requests.lock().unwrap().push(content.clone());
        let call_num = self.calls.fetch_add(1, Ordering::SeqCst) + 1;

        if self.pause_on_call.load(Ordering::SeqCst) == call_num {
            self.blocked.notify_one();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(microcrab_generate_transport::Error::Cancelled),
                _ = self.release.notified() => {}
            }
        }

        let fault = *self.fault.lock().unwrap();
        match fault {
            Some(ClientFault::InterruptOnCall(target)) if target == call_num => {
                *self.fault.lock().unwrap() = None;
                self.blocked.notify_one();
                cancel.cancelled().await;
                return Err(microcrab_generate_transport::Error::Cancelled);
            }
            Some(ClientFault::TransportOnCall(target)) if target == call_num => {
                *self.fault.lock().unwrap() = None;
                return Err(microcrab_generate_transport::Error::Transport);
            }
            _ => {}
        }

        let tool_calls = if self.held_once.swap(false, Ordering::SeqCst) {
            vec![ToolCall {
                provider_metadata: None,
                id: "call-held".into(),
                name: "held".into(),
                arguments: json!({}),
            }]
        } else if self.ping_once.swap(false, Ordering::SeqCst) {
            vec![ToolCall {
                provider_metadata: None,
                id: "call-ping".into(),
                name: "ping".into(),
                arguments: json!({}),
            }]
        } else {
            vec![]
        };

        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| format!("reply-{call_num}"));

        Ok(Response {
            provider_metadata: None,
            content: reply,
            tool_calls,
            usage: Usage::default(),
        })
    }
}

#[derive(Default)]
struct RecordingJournal {
    inner: MemoryJournal,
    rows: Mutex<Vec<Recover>>,
}

impl RecordingJournal {
    fn entries(&self) -> Vec<Recover> {
        self.rows.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl Journal for RecordingJournal {
    async fn commit(&self, recover: Recover) -> Result<(), Error> {
        self.rows.lock().unwrap().push(recover.clone());
        self.inner.commit(recover).await
    }

    async fn commit_admission(
        &self,
        recover: Recover,
        _admission: AdmissionCheckpoint,
    ) -> Result<(), Error> {
        self.commit(recover).await
    }

    async fn commit_boundary(
        &self,
        recover: Recover,
        _boundary: NavigationBoundary,
    ) -> Result<(), Error> {
        self.commit(recover).await
    }

    async fn commit_with_mutations(
        &self,
        recover: Recover,
        boundary: Option<NavigationBoundary>,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<(), Error> {
        if !mutations.is_empty() {
            return Err(Error::config("mutations unsupported in wake test journal"));
        }
        match boundary {
            Some(b) => self.commit_boundary(recover, b).await,
            None => self.commit(recover).await,
        }
    }

    async fn recovered(&self, recover: Recover) -> Result<(), Error> {
        self.inner.recovered(recover).await
    }
}

struct ProducerController {
    token: CancellationToken,
    worker: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for ProducerController {
    fn drop(&mut self) {
        self.token.cancel();
        if let Some(worker) = self.worker.get_mut().unwrap().take() {
            worker.abort();
        }
    }
}

#[async_trait::async_trait]
impl ExecutionController for ProducerController {
    async fn cancel(&self, _: CancellationToken) -> Result<(), Error> {
        self.token.cancel();
        let worker = self.worker.lock().unwrap().take();
        if let Some(worker) = worker {
            worker
                .await
                .map_err(|e| Error::Tool(e.to_string().into()))?;
        }
        Ok(())
    }

    async fn release(&self, cancellation: CancellationToken) -> Result<(), Error> {
        self.cancel(cancellation).await
    }
}

struct DeferredWakeTool {
    release: Mutex<Option<oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl Tool for DeferredWakeTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            attachment_types: Vec::new(),
            name: "held".into(),
            description: "Deferred background execution fixture".into(),
            parameters: json!({"type": "object", "additionalProperties": false}),
        }
    }

    async fn execute(&self, _: Value, context: ToolContext) -> Result<ToolOutput, Error> {
        let release = self.release.lock().unwrap().take().unwrap();
        let controller = Arc::new(ProducerController {
            token: CancellationToken::new(),
            worker: Mutex::new(None),
        });
        let (writer, output) = context.open_output(Default::default(), controller.clone())?;
        let token = controller.token.clone();
        let worker = tokio::spawn(async move {
            let outcome = tokio::select! {
                biased;
                _ = token.cancelled() => Err(ToolFailure {
                    kind: ToolFailureKind::Cancelled,
                    code: "cancelled".into(),
                    message: "cancelled".into(),
                    retryable: false,
                }),
                res = release => match res {
                    Ok(()) => {
                        let _ = writer.append(None, "deferred finished");
                        Ok(())
                    }
                    Err(_) => Err(ToolFailure::failed("closed", "closed")),
                },
            };
            let _ = writer.finish(outcome);
        });
        *controller.worker.lock().unwrap() = Some(worker);
        Ok(ToolOutput::Buffered(output))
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

fn wake_component_wat(behavior: WakeBehavior) -> String {
    let event_names = [
        LifecycleEventKind::OnTurnStarted.as_str(),
        LifecycleEventKind::BeforeTurnComplete.as_str(),
        LifecycleEventKind::OnTurnEnded.as_str(),
    ];
    let catalog = json!([{
        "name": "wake-agent",
        "modes": [{"name": "build", "role": "both"}],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "ping", "description": "test tool", "parameters": {"type": "object"}}],
        "lifecycle_events": event_names
    }])
    .to_string();

    let no_var_hooks = matches!(behavior, WakeBehavior::CustomBtcNoVars(_));
    let s_orig_u = if no_var_hooks {
        r#""ok""#
    } else {
        r#"let x = if vars::has("origins") { vars::get("origins") } else { "" }; vars::set("origins", x + "u,"); "ok""#
    };
    let s_orig_f = if no_var_hooks {
        r#""ok""#
    } else {
        r#"let x = if vars::has("origins") { vars::get("origins") } else { "" }; vars::set("origins", x + "f,"); "ok""#
    };
    let s_orig_a = if no_var_hooks {
        r#""ok""#
    } else {
        r#"let x = if vars::has("origins") { vars::get("origins") } else { "" }; vars::set("origins", x + "a,"); "ok""#
    };
    let s_orig_e = if no_var_hooks {
        r#""ok""#
    } else {
        r#"let x = if vars::has("origins") { vars::get("origins") } else { "" }; vars::set("origins", x + "e,"); "ok""#
    };

    let btc_script = match behavior {
        WakeBehavior::Always { .. } => {
            r#"let o = if vars::has("origins") { vars::get("origins") } else { "" }; if !o.ends_with("e,") { session::request_wake(#{ prompt: "agent follow-up", reason: "more work" }); } "ok""#
        }
        WakeBehavior::CoalesceOnTurn1 => {
            r#"let a = session::request_wake(#{ prompt: "agent follow-up", reason: "same" }); let b = session::request_wake(#{ prompt: "agent follow-up", reason: "same" }); vars::set("coalesced_pair", if !a.coalesced && b.coalesced { "ok" } else { "bad" }); "ok""#
        }
        WakeBehavior::ConflictOnTurn1 => {
            r#"session::request_wake(#{ prompt: "first", reason: "r1" }); session::request_wake(#{ prompt: "second", reason: "r2" }); "ok""#
        }
        WakeBehavior::IllegalInOnTurnEnded => r#""ok""#,
        WakeBehavior::CustomBtc(script) | WakeBehavior::CustomBtcNoVars(script) => script,
    };

    let ended_script = match behavior {
        WakeBehavior::IllegalInOnTurnEnded => {
            r#"session::request_wake("illegal outside before-turn-complete"); "ok""#
        }
        WakeBehavior::CustomBtcNoVars(_) => r#""ok""#,
        _ => r#"vars::set("last_ended_ok", "yes"); "ok""#,
    };

    let max_turn = match behavior {
        WakeBehavior::Always { max_turn: Some(t) } => t,
        _ => u64::MAX,
    };

    let d_cat = hex_escape(&catalog);
    let d_ok = hex_escape("ok");
    let d_ou = hex_escape(s_orig_u);
    let d_of = hex_escape(s_orig_f);
    let d_oa = hex_escape(s_orig_a);
    let d_oe = hex_escape(s_orig_e);
    let d_btc = hex_escape(btc_script);
    let d_end = hex_escape(ended_script);
    let d_err_c = hex_escape("hook_failed");
    let d_err_m = hex_escape("eval failed in hook");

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

      (core module $code
        (import "memory" "memory" (memory 4))
        (import "host" "info" (func $host_info (param i32)))
        (data (i32.const 1024) "{d_cat}")
        (data (i32.const 2048) "{d_ok}")
        (func $ok (param $ptr i32) (param $len i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 local.get $ptr i32.store
          i32.const 8 local.get $len i32.store
          i32.const 0)
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 64 call $host_info
          i32.const 1024 i32.const {cat_len} call $ok)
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
          (realloc (core func $memory "realloc")))))"#,
        cat_len = catalog.len(),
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
        (data (i32.const 3072) "{d_ou}")
        (data (i32.const 4096) "{d_of}")
        (data (i32.const 5120) "{d_oa}")
        (data (i32.const 6144) "{d_oe}")
        (data (i32.const 7168) "{d_btc}")
        (data (i32.const 8192) "{d_end}")
        (data (i32.const 9216) "{d_err_c}")
        (data (i32.const 9472) "{d_err_m}")
        (func (export "on-event")
          (param $tag i32) (param $p1 i64) (param $p2 i64) (param $p3 i32) (param $p4 i32)
          (param $p5 i32) (param $p6 i32) (param $p7 i32) (param $p8 i32) (param $p9 i32)
          ;; case 7: on-turn-started ($p3 = origin: 0=user,1=framework,2=agent,3=external)
          (if (i32.eq (local.get $tag) (i32.const 7))
            (then
              (if (i32.eq (local.get $p3) (i32.const 0))
                (then (call $eval (i32.const 3072) (i32.const {ou_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))))
              (if (i32.eq (local.get $p3) (i32.const 1))
                (then (call $eval (i32.const 4096) (i32.const {of_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))))
              (if (i32.eq (local.get $p3) (i32.const 2))
                (then (call $eval (i32.const 5120) (i32.const {oa_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))))
              (if (i32.eq (local.get $p3) (i32.const 3))
                (then (call $eval (i32.const 6144) (i32.const {oe_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))))
              (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
              (return)))
          ;; case 6: before-turn-complete ($p2 = turn-id)
          (if (i32.eq (local.get $tag) (i32.const 6))
            (then
              (if (i64.le_u (local.get $p2) (i64.const {max_turn}))
                (then
                  (call $eval (i32.const 7168) (i32.const {btc_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                  (if (i32.load8_u (i32.const 256))
                    (then
                      (call $return (i32.const 1) (i32.const 9216) (i32.const {errc_len}) (i32.const 9472) (i32.const {errm_len}))
                      (return)))))
              (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
              (return)))
          ;; case 4: on-turn-ended
          (if (i32.eq (local.get $tag) (i32.const 4))
            (then
              (call $eval (i32.const 8192) (i32.const {end_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
              (if (i32.load8_u (i32.const 256))
                (then
                  (call $return (i32.const 1) (i32.const 9216) (i32.const {errc_len}) (i32.const 9472) (i32.const {errm_len}))
                  (return)))
              (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
              (return)))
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
      (export "microcrab:agent/lifecycle@0.13.0" (instance $lc_inst))
    )"#,
        ou_len = s_orig_u.len(),
        of_len = s_orig_f.len(),
        oa_len = s_orig_a.len(),
        oe_len = s_orig_e.len(),
        btc_len = btc_script.len(),
        end_len = ended_script.len(),
        errc_len = "hook_failed".len(),
        errm_len = "eval failed in hook".len(),
    );
    wrapped.pop();
    wrapped.push_str(&export);
    wrapped
}

/// Build the independent Guest used by the Server-served Trajectory acceptance.
#[test]
#[ignore = "set MICROCRAB_DECISION_FIXTURE to a new disposable component path"]
fn export_decision_audit_guest() {
    let path = std::env::var_os("MICROCRAB_DECISION_FIXTURE").expect("explicit fixture path");
    let script = r#"
        let request = #{
            input: #{ sample: "violet" },
            questions: #{
                palette: #{
                    type: "choice", prompt: "Choose a palette",
                    options: [#{ label: "cool" }, #{ label: "warm" }]
                },
                visible: #{ type: "predicate", prompt: "Is the sample visible?" }
            }
        };
        session::decision(request);
        session::decision(request);
        "ok"
    "#;
    let bytes = wat::parse_str(wake_component_wat(WakeBehavior::CustomBtcNoVars(script))).unwrap();
    use std::io::Write;
    std::fs::File::create_new(path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
}

fn wake_builder(
    dir: &tempfile::TempDir,
    behavior: WakeBehavior,
    limits: Limits,
    client: Arc<WakeTestClient>,
    journal: Arc<dyn Journal>,
    extra_tools: Vec<ToolRegistration>,
    allow_names: &[&str],
) -> microcrab_session::SessionBuilder {
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = wake_component_wat(behavior);
    let bytes = wat::parse_str(&wat).expect("valid wake WAT component");
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "wake-agent",
        "build",
    )
    .unwrap();
    let mut regs: Vec<ToolRegistration> = agent
        .tools()
        .into_iter()
        .map(ToolRegistration::Wasm)
        .collect();
    regs.extend(extra_tools);
    let allow = AllowTools::new(allow_names.iter().copied());
    let perms = PermissionConfig {
        agent: "wake-agent".into(),
        mode: "build".into(),
        overrides: allow.initial_overrides(),
        ..Default::default()
    };
    let runtime = Runtime::new(regs, Arc::new(allow))
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
    Session::builder_arc(client, runtime)
        .journal_arc(journal)
        .host(host)
        .limits(limits)
        .agent(agent.agents()[0].clone())
        .permissions(perms)
}

async fn start_wake_session(
    dir: &tempfile::TempDir,
    behavior: WakeBehavior,
    limits: Limits,
    replies: Vec<&str>,
    journal: Arc<dyn Journal>,
) -> (Session, Arc<WakeTestClient>) {
    let client = Arc::new(WakeTestClient::new(replies));
    let session = wake_builder(
        dir,
        behavior,
        limits,
        client.clone(),
        journal,
        vec![],
        &["ping"],
    )
    .build()
    .unwrap();
    session.select_mode("build").await.unwrap();
    session.start().await.unwrap();
    (session, client)
}

async fn expect_direct_turn(
    turns: &mut tokio::sync::broadcast::Receiver<microcrab_session::CompletedTurn>,
    turn: u64,
) {
    let completed = tokio::time::timeout(std::time::Duration::from_secs(5), turns.recv())
        .await
        .expect("missing direct turn")
        .unwrap();
    assert!(!completed.autonomous);
    assert_eq!(completed.turn, turn);
}

async fn wait_for_completed_turns(
    turns: &mut tokio::sync::broadcast::Receiver<microcrab_session::CompletedTurn>,
    expected_count: usize,
) -> Vec<u64> {
    let mut seen = Vec::with_capacity(expected_count);
    for _ in 0..expected_count {
        let completed = tokio::time::timeout(std::time::Duration::from_secs(5), turns.recv())
            .await
            .expect("timed out waiting for Agent Wake turn")
            .unwrap();
        assert!(completed.autonomous);
        seen.push(completed.turn);
    }
    seen
}

async fn assert_no_more_turns(
    turns: &mut tokio::sync::broadcast::Receiver<microcrab_session::CompletedTurn>,
) {
    let extra = tokio::time::timeout(std::time::Duration::from_millis(120), turns.recv()).await;
    assert!(
        extra.is_err(),
        "unexpected extra Agent Wake turn: {extra:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_budget_sweep_and_live_limit_and_non_completed_settlement() {
    // 1. Default limit (3): 1 User Turn -> 3 Agent Turns (turn_ids 2, 3, 4) and stops.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: None },
            Limits::default(),
            vec!["r1", "r2", "r3", "r4"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        assert_eq!(session.submit("start").await.unwrap().content, "r1");
        expect_direct_turn(&mut turns, 1).await;
        let agent_turns = wait_for_completed_turns(&mut turns, 3).await;
        assert_eq!(agent_turns, vec![2, 3, 4]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(client.calls.load(Ordering::SeqCst), 4);
        assert_eq!(
            session
                .state()
                .variables
                .get("origins")
                .and_then(|v| v.as_str()),
            Some("u,a,a,a,")
        );
        let state = session.state();
        assert_eq!(state.consecutive_agent_wakes, 3);
        assert_eq!(
            state.last_agent_wake,
            Some(AgentWakeReceipt {
                epoch_id: 0,
                turn_id: 3,
                operation_id: "agent-wake:0:3".into(),
            })
        );
        {
            let requests = client.requests.lock().unwrap();
            let turn_ids: Vec<_> = requests.iter().map(|r| r.turn_id).collect();
            assert_eq!(turn_ids, vec![Some(1), Some(2), Some(3), Some(4)]);
        }
        session.close().await.unwrap();
    }

    // 2. Limit 0 disables Agent Wake; Limit 1 stops after 1 Agent Turn.
    for budget in [0usize, 1usize] {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: None },
            Limits {
                max_consecutive_agent_wakes: budget,
                ..Limits::default()
            },
            vec!["r1", "r2"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        session.submit("start").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        let agent_turns = wait_for_completed_turns(&mut turns, budget).await;
        assert_eq!(agent_turns.len(), budget);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(client.calls.load(Ordering::SeqCst), 1 + budget);
        assert_eq!(session.state().consecutive_agent_wakes, budget);
        session.close().await.unwrap();
    }

    // 3. Reducing live limit from 5 to 1 restricts the active Session without rebuild,
    // and in-flight apply_limits cleanly rejects as Busy without disturbing active wakes.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: None },
            Limits {
                max_consecutive_agent_wakes: 5,
                ..Limits::default()
            },
            vec!["r1", "r2"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        session
            .apply_limits(Limits {
                max_consecutive_agent_wakes: 1,
                ..Limits::default()
            })
            .await
            .unwrap();
        let mut turns = session.subscribe_turns();
        client.pause_on_call.store(2, Ordering::SeqCst);
        session.submit("start").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), client.blocked.notified())
            .await
            .expect("provider did not reach the requested call");
        let busy = session
            .apply_limits(Limits {
                max_consecutive_agent_wakes: 0,
                ..Limits::default()
            })
            .await;
        assert!(matches!(busy, Err(Error::Busy)), "{busy:?}");
        client.release.notify_one();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(client.calls.load(Ordering::SeqCst), 2);
        assert_eq!(session.state().consecutive_agent_wakes, 1);
        session.close().await.unwrap();
    }

    // 4. Non-ModelCompleted settlement (max_rounds exhaustion) discards Agent Wake.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: None },
            Limits {
                max_rounds: 1,
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
            vec!["r1"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        client.ping_once.store(true, Ordering::SeqCst);
        let outcome = session.submit("trigger tool").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        assert_eq!(
            outcome.stop_reason,
            microcrab_session::runtime::TurnStopReason::RoundLimit
        );
        assert_no_more_turns(&mut turns).await;
        assert_eq!(session.state().consecutive_agent_wakes, 0);
        assert!(session.state().last_agent_wake.is_none());
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_duplicates_priority_retry_external_and_fork() {
    // 1. Coalescing identical request_wake calls in before-turn-complete -> 1 successor.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::CoalesceOnTurn1,
            Limits {
                max_consecutive_agent_wakes: 1,
                ..Limits::default()
            },
            vec!["r1", "r2"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        session.submit("coalesce").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(
            session
                .state()
                .variables
                .get("coalesced_pair")
                .and_then(|v| v.as_str()),
            Some("ok")
        );
        assert_eq!(client.calls.load(Ordering::SeqCst), 2);
        session.close().await.unwrap();
    }

    // 2. Conflicting duplicate rejects hook (preserves Turn outcome, discards wake),
    // and request_wake outside before-turn-complete is rejected.
    for behavior in [
        WakeBehavior::ConflictOnTurn1,
        WakeBehavior::IllegalInOnTurnEnded,
    ] {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            behavior,
            Limits::default(),
            vec!["settled-ok"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        let outcome = session.submit("test hook rejection").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        assert_eq!(outcome.content, "settled-ok");
        assert_no_more_turns(&mut turns).await;
        assert_eq!(client.calls.load(Ordering::SeqCst), 1);
        assert_eq!(session.state().consecutive_agent_wakes, 0);
        assert!(session.state().last_agent_wake.is_none());
        session.close().await.unwrap();
    }

    // 3. Queued user input beats Agent Wake, clears unclaimed wake, resets consecutive counter,
    // and provider transport retry + resume() neither spends nor restores a slot.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: Some(2) },
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
            vec!["r1", "r2", "r3-user", "r4-agent"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        // Queue human input while Turn 1 (with before-turn-complete requesting wake) is in flight.
        client.pause_on_call.store(1, Ordering::SeqCst);
        let submit_fut = session.submit("turn 1");
        tokio::join!(submit_fut, async {
            tokio::time::timeout(std::time::Duration::from_secs(5), client.blocked.notified())
                .await
                .expect("provider did not reach the requested call");
            session.queue("queued human").unwrap();
            client.release.notify_one();
        })
        .0
        .unwrap();
        expect_direct_turn(&mut turns, 1).await;
        // Turn 2 must be queued human (user origin, not agent!), waking Turn 3 (max_turn=2 -> only Turn 2 wakes Turn 3).
        let completed = wait_for_completed_turns(&mut turns, 2).await;
        assert_eq!(completed, vec![2, 3]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(
            session
                .state()
                .variables
                .get("origins")
                .and_then(|v| v.as_str()),
            Some("u,u,a,")
        );
        assert_eq!(session.state().consecutive_agent_wakes, 1);
        session.close().await.unwrap();
    }

    // 4. Provider Transport failure on Agent Wake turn + resume(): neither spends nor restores slot.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: None },
            Limits {
                max_consecutive_agent_wakes: 2,
                ..Limits::default()
            },
            vec!["r1", "r2-resumed", "r3"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        *client.fault.lock().unwrap() = Some(ClientFault::TransportOnCall(2));
        session.submit("start").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        // Inbox Turn 2 fails on transport fault; wait until retry_ready() is visible.
        let retry_activity = session.subscribe_activity();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !session.retry_ready() || retry_activity.borrow().active {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Turn 2 should leave retry_ready after Transport fault");
        assert_eq!(session.state().consecutive_agent_wakes, 1);
        assert_eq!(
            session
                .state()
                .last_agent_wake
                .as_ref()
                .map(|r| r.operation_id.as_str()),
            Some("agent-wake:0:1")
        );
        let resumed = session.resume().await.unwrap();
        expect_direct_turn(&mut turns, 2).await;
        assert_eq!(resumed.content, "r2-resumed");
        assert_eq!(session.state().consecutive_agent_wakes, 1);
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![3]);
        assert_no_more_turns(&mut turns).await;
        assert_eq!(session.state().consecutive_agent_wakes, 2);
        assert_eq!(client.calls.load(Ordering::SeqCst), 4);
        session.close().await.unwrap();
    }

    // 5. External speaker (TurnOrigin::External), background StateDelivery::Wake (TurnOrigin::Framework),
    // and fork ownership reset (consecutive_agent_wakes -> 0, last_agent_wake -> None).
    {
        let dir = tempfile::TempDir::new().unwrap();
        let journal = Arc::new(MemoryJournal::default());
        let (tx, rx) = oneshot::channel();
        let tool = Arc::new(DeferredWakeTool {
            release: Mutex::new(Some(rx)),
        });
        let client = Arc::new(WakeTestClient::new(vec![
            "r1", "r2-agent", "r3-ext", "r4-fw",
        ]));
        let session = wake_builder(
            &dir,
            WakeBehavior::Always { max_turn: Some(1) },
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
            client.clone(),
            journal,
            vec![ToolRegistration::External(tool)],
            &["ping", "held"],
        )
        .build()
        .unwrap();
        session.select_mode("build").await.unwrap();
        session.start().await.unwrap();

        let mut turns = session.subscribe_turns();
        client.held_once.store(true, Ordering::SeqCst);
        session.submit("turn 1 starts deferred").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        // Turn 2 is Agent Wake from Turn 1 -> consecutive_agent_wakes becomes 1.
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        assert_eq!(session.state().consecutive_agent_wakes, 1);

        // External speaker submission -> neither spends nor resets consecutive_agent_wakes.
        session
            .replace_external_speakers(vec![ExternalSpeaker {
                identity: "speaker-1".into(),
            }])
            .await
            .unwrap();
        session
            .enqueue_external("ext-op-1".into(), "speaker-1".into(), "hello ext".into())
            .await
            .unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![3]);
        assert_eq!(session.state().consecutive_agent_wakes, 1);

        // Background execution terminal completion while idle -> StateDelivery::Wake (framework origin).
        tx.send(()).unwrap();
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![4]);
        assert_eq!(session.state().consecutive_agent_wakes, 1);
        assert_eq!(
            session
                .state()
                .variables
                .get("origins")
                .and_then(|v| v.as_str()),
            Some("u,a,e,f,")
        );

        // Fork resets ownership counters and clears wake receipt.
        let fork_dir = tempfile::TempDir::new().unwrap();
        let fork_journal = Arc::new(MemoryJournal::default());
        let fork_client = Arc::new(WakeTestClient::new(vec!["fork-r1"]));
        let (_ftx, frx) = oneshot::channel();
        let fork_tool = Arc::new(DeferredWakeTool {
            release: Mutex::new(Some(frx)),
        });
        let forked = session
            .fork(wake_builder(
                &fork_dir,
                WakeBehavior::Always { max_turn: Some(1) },
                Limits::default(),
                fork_client,
                fork_journal,
                vec![ToolRegistration::External(fork_tool)],
                &["ping", "held"],
            ))
            .await
            .unwrap();
        assert_eq!(forked.state().consecutive_agent_wakes, 0);
        assert!(forked.state().last_agent_wake.is_none());

        forked.close().await.unwrap();
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_interruption_before_dispatch_and_after_admission_double_restore() {
    // Part A: Before Turn 2 Wake dispatch -> snapshot taken after Turn 1 settlement has 0 Agent successors,
    // and restoring twice preserves consecutive_agent_wakes == 0 and last_agent_wake == None.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let journal = Arc::new(RecordingJournal::default());
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: Some(1) },
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
            vec!["r1", "r2"],
            journal.clone(),
        )
        .await;
        client.pause_on_call.store(2, Ordering::SeqCst);
        session.submit("turn 1").await.unwrap();
        // Wait until Turn 2 starts blocking in provider (Turn 1 checkpoint is the prior entry before Turn 2's persist).
        tokio::time::timeout(std::time::Duration::from_secs(5), client.blocked.notified())
            .await
            .expect("provider did not reach the requested call");
        session.interrupt();
        let pre_dispatch_checkpoint = journal
            .entries()
            .into_iter()
            .find(|r| {
                r.state.last_turn_id() == 1
                    && r.state.turn_id.is_none()
                    && r.state.last_agent_wake.is_none()
            })
            .expect("settled Turn 1 checkpoint before Turn 2 admission must exist");
        session.close().await.unwrap();

        let mut snap = pre_dispatch_checkpoint;
        for pass in 1..=2 {
            let restore_journal = Arc::new(MemoryJournal::default());
            let r_client = Arc::new(WakeTestClient::new(vec![]));
            let restored = Session::restore(
                wake_builder(
                    &dir,
                    WakeBehavior::Always { max_turn: Some(1) },
                    Limits {
                        max_consecutive_agent_wakes: 3,
                        ..Limits::default()
                    },
                    r_client,
                    restore_journal,
                    vec![],
                    &["ping"],
                ),
                snap,
            )
            .await
            .unwrap();
            restored.start().await.unwrap();
            assert_eq!(restored.state().consecutive_agent_wakes, 0, "pass {pass}");
            assert!(restored.state().last_agent_wake.is_none(), "pass {pass}");
            let wake_msgs = restored
                .messages()
                .iter()
                .filter(|item| matches!(item, ContentItem::User { parts, source, .. } if matches!(source, Some(UserSource::Agent { .. })) && serde_json::to_string(parts).unwrap().contains("agent follow-up")))
                .count();
            assert_eq!(wake_msgs, 0, "pass {pass}");
            snap = restored.checkpoint().await.unwrap();
            restored.close().await.unwrap();
        }
    }

    // Part B: Interrupt AFTER Turn 2 Wake admission (durable persist(&context, None) committed before provider effect)
    // -> restore twice -> at most 1 admitted successor, retained consumption (1) & receipt across both restores,
    // then resume() completes Turn 2 cleanly without duplicate admission.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let journal = Arc::new(MemoryJournal::default());
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::Always { max_turn: Some(1) },
            Limits {
                max_consecutive_agent_wakes: 3,
                ..Limits::default()
            },
            vec!["r1", "r2-resumed"],
            journal.clone(),
        )
        .await;
        *client.fault.lock().unwrap() = Some(ClientFault::InterruptOnCall(2));
        session.submit("turn 1").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), client.blocked.notified())
            .await
            .expect("provider did not reach the requested call");
        session.interrupt();
        // Wait for interrupted Turn 2 worker to finish persisting and clear foreground.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !session.retry_ready() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Turn 2 interrupt must leave retry_ready");

        let post_admit = journal
            .latest()
            .expect("Turn 2 admission must be persisted");
        assert_eq!(post_admit.state.consecutive_agent_wakes, 1);
        assert_eq!(
            post_admit.state.last_agent_wake,
            Some(AgentWakeReceipt {
                epoch_id: 0,
                turn_id: 1,
                operation_id: "agent-wake:0:1".into(),
            })
        );
        session.close().await.unwrap();

        let mut snap = post_admit;
        for pass in 1..=2 {
            let restore_journal = Arc::new(MemoryJournal::default());
            let r_client = Arc::new(WakeTestClient::new(vec!["r2-resumed"]));
            let restored = Session::restore(
                wake_builder(
                    &dir,
                    WakeBehavior::Always { max_turn: Some(1) },
                    Limits {
                        max_consecutive_agent_wakes: 3,
                        ..Limits::default()
                    },
                    r_client.clone(),
                    restore_journal,
                    vec![],
                    &["ping"],
                ),
                snap.clone(),
            )
            .await
            .unwrap();
            restored.start().await.unwrap();
            let wake_msgs = restored
                .messages()
                .iter()
                .filter(|item| matches!(item, ContentItem::User { parts, source, .. } if matches!(source, Some(UserSource::Agent { .. })) && serde_json::to_string(parts).unwrap().contains("agent follow-up")))
                .count();
            assert_eq!(
                wake_msgs, 1,
                "must retain at most 1 admitted successor on restore #{pass}"
            );
            assert_eq!(
                restored.state().consecutive_agent_wakes,
                1,
                "restore #{pass}"
            );
            assert_eq!(
                restored.state().last_agent_wake,
                Some(AgentWakeReceipt {
                    epoch_id: 0,
                    turn_id: 1,
                    operation_id: "agent-wake:0:1".into(),
                }),
                "restore #{pass}"
            );
            if pass == 1 {
                snap = restored.checkpoint().await.unwrap();
            } else {
                let mut turns = restored.subscribe_turns();
                let res = restored.resume().await.unwrap();
                expect_direct_turn(&mut turns, 2).await;
                assert_eq!(res.content, "r2-resumed");
                assert_no_more_turns(&mut turns).await;
                assert_eq!(restored.state().consecutive_agent_wakes, 1);
                let final_wake_msgs = restored
                    .messages()
                    .iter()
                    .filter(|item| matches!(item, ContentItem::User { parts, source, .. } if matches!(source, Some(UserSource::Agent { .. })) && serde_json::to_string(parts).unwrap().contains("agent follow-up")))
                    .count();
                assert_eq!(final_wake_msgs, 1);
            }
            restored.close().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_interrupt_and_recovery_clear_unclaimed_wake_and_keep_quiescence() {
    let dir = tempfile::TempDir::new().unwrap();
    let journal = Arc::new(MemoryJournal::default());
    let (session, client) = start_wake_session(
        &dir,
        WakeBehavior::Always { max_turn: Some(1) },
        Limits {
            max_consecutive_agent_wakes: 3,
            ..Limits::default()
        },
        vec!["r1", "r-ext"],
        journal.clone(),
    )
    .await;

    let initial = session.checkpoint().await.unwrap();
    let activity = session.subscribe_activity();
    let mut turns = session.subscribe_turns();

    // Pause Turn 2 inside provider, cancel, then verify recovery rolls back cleanly
    // without leaving a stale Agent Wake in Inbox when External input arrives.
    client.pause_on_call.store(2, Ordering::SeqCst);
    session.submit("turn 1").await.unwrap();
    expect_direct_turn(&mut turns, 1).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), client.blocked.notified())
        .await
        .expect("Turn 2 should reach provider");

    session.interrupt();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while activity.borrow().active {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session must quiesce after interrupt");
    assert!(!activity.borrow().inbox_ready);

    // Pre-cancelled stream_with_cancellation aborts before mutating inbox state.
    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let cancelled_res = session
        .stream_with_cancellation("should cancel immediately", pre_cancelled)
        .await;
    match cancelled_res {
        Ok(mut stream) => {
            assert!(matches!(stream.recv().await, Some(Err(Error::Cancelled))));
        }
        Err(err) => assert!(matches!(err, Error::Cancelled), "{err:?}"),
    }
    assert!(!activity.borrow().inbox_ready);

    // Roll back to pre-Turn-1 checkpoint and run an External queued submission.
    session.recover(initial).await.unwrap();
    assert!(!activity.borrow().inbox_ready);
    assert_eq!(session.state().consecutive_agent_wakes, 0);
    assert!(session.state().last_agent_wake.is_none());

    session
        .replace_external_speakers(vec![ExternalSpeaker {
            identity: "ext-speaker".into(),
        }])
        .await
        .unwrap();
    session
        .queue_sourced_submission(
            "hello".into(),
            "ext-after-recover".into(),
            UserSource::External {
                identity: "ext-speaker".into(),
            },
            true,
        )
        .unwrap();
    assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![1]);
    assert_no_more_turns(&mut turns).await;
    assert!(!activity.borrow().inbox_ready);
    assert_eq!(session.state().consecutive_agent_wakes, 0);
    session.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_turn_facts_counts_executed_tools_only_and_isolates_restored_turn_boundary() {
    const RECORD_FACTS_NO_WAKE: &str = r#"
let f = state::turn_facts();
vars::set("last_facts_turn", f.turn_id.to_string());
vars::set("last_facts_tools", f.tool_calls_executed.to_string());
vars::set("last_facts_text", f.last_assistant_text);
"ok"
"#;

    // 1. Proposed tool denied by policy counts as 0 executed.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(WakeTestClient::new(vec!["denied-final", "denied-round1"]));
        client.ping_once.store(true, Ordering::SeqCst);
        let session = wake_builder(
            &dir,
            WakeBehavior::CustomBtc(RECORD_FACTS_NO_WAKE),
            Limits::default(),
            client.clone(),
            Arc::new(MemoryJournal::default()),
            vec![],
            &[],
        )
        .build()
        .unwrap();
        session.select_mode("build").await.unwrap();
        session.start().await.unwrap();
        session.submit("try denied tool").await.unwrap();
        let vars = session.state().variables;
        assert_eq!(
            vars.get("last_facts_tools").and_then(|v| v.as_str()),
            Some("0")
        );
        assert_eq!(
            session.last_wake_evaluation().unwrap().tool_calls_executed,
            0
        );
        session.close().await.unwrap();
    }

    // 2. Admitted & executed tool counts as 1 executed, then Turn 2 resumes across Recover without counting Turn 1!
    {
        let dir = tempfile::TempDir::new().unwrap();
        let journal = Arc::new(RecordingJournal::default());
        let client = Arc::new(WakeTestClient::new(vec!["t2-fail", "t1-done", "t1-tool"]));
        client.ping_once.store(true, Ordering::SeqCst);
        let session = wake_builder(
            &dir,
            WakeBehavior::CustomBtc(RECORD_FACTS_NO_WAKE),
            Limits::default(),
            client.clone(),
            journal.clone(),
            vec![],
            &["ping"],
        )
        .build()
        .unwrap();
        session.select_mode("build").await.unwrap();
        session.start().await.unwrap();

        session.submit("run tool in t1").await.unwrap();
        assert_eq!(
            session
                .state()
                .variables
                .get("last_facts_tools")
                .and_then(|v| v.as_str()),
            Some("1")
        );

        // Turn 2 fails at provider with Transport before appending any assistant item -> suspended.
        *client.fault.lock().unwrap() = Some(ClientFault::TransportOnCall(3));
        let err = session.submit("turn 2 no tool").await.unwrap_err();
        assert!(matches!(err, Error::Transport), "{err:?}");

        let recover = journal
            .entries()
            .last()
            .cloned()
            .expect("suspended Recover");
        assert_eq!(
            recover
                .continuation
                .as_ref()
                .unwrap()
                .turn_tool_calls_executed,
            0
        );
        assert!(
            recover
                .continuation
                .as_ref()
                .unwrap()
                .turn_start_item_index
                .is_some()
        );

        // Restore current Recover with turn_start_item_index -> Turn 2 sees 0 tools & "t2-resumed".
        {
            let resume_client = Arc::new(WakeTestClient::new(vec!["t2-resumed"]));
            let restored = wake_builder(
                &dir,
                WakeBehavior::CustomBtc(RECORD_FACTS_NO_WAKE),
                Limits::default(),
                resume_client,
                Arc::new(MemoryJournal::default()),
                vec![],
                &["ping"],
            );
            let restored = Session::restore(restored, recover.clone()).await.unwrap();
            let outcome = restored.resume().await.unwrap();
            assert_eq!(outcome.content, "t2-resumed");
            let vars = restored.state().variables;
            assert_eq!(
                vars.get("last_facts_turn").and_then(|v| v.as_str()),
                Some("2")
            );
            assert_eq!(
                vars.get("last_facts_tools").and_then(|v| v.as_str()),
                Some("0")
            );
            assert_eq!(
                vars.get("last_facts_text").and_then(|v| v.as_str()),
                Some("t2-resumed")
            );
            restored.close().await.unwrap();
        }

        // Legacy Recover without `turn_start_item_index` still uses fallback boundary without counting Turn 1.
        let mut legacy_json = serde_json::to_value(&recover).unwrap();
        legacy_json["continuation"]
            .as_object_mut()
            .unwrap()
            .remove("turn_start_item_index");
        let legacy: Recover = serde_json::from_value(legacy_json).unwrap();
        let legacy_client = Arc::new(WakeTestClient::new(vec!["t2-legacy"]));
        let restored_legacy = wake_builder(
            &dir,
            WakeBehavior::CustomBtc(RECORD_FACTS_NO_WAKE),
            Limits::default(),
            legacy_client,
            Arc::new(MemoryJournal::default()),
            vec![],
            &["ping"],
        );
        let restored_legacy = Session::restore(restored_legacy, legacy).await.unwrap();
        let outcome = restored_legacy.resume().await.unwrap();
        assert_eq!(outcome.content, "t2-legacy");
        let vars = restored_legacy.state().variables;
        assert_eq!(
            vars.get("last_facts_tools").and_then(|v| v.as_str()),
            Some("0")
        );
        assert_eq!(
            vars.get("last_facts_text").and_then(|v| v.as_str()),
            Some("t2-legacy")
        );
        restored_legacy.close().await.unwrap();
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_veto_precedence_budget_exceeded_and_stuck_reset() {
    use microcrab_session::WakeVetoReason;

    // 550-char prompt exceeds tight max_context_bytes (600) after Turn 1 completes.
    const LARGE_WAKE_BTC: &str = r#"
let pad = "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";
let p = "";
let i = 0;
while i < 12 { p += pad; i += 1; }
session::request_wake(#{ prompt: p, reason: "same" });
"ok"
"#;

    // 1. Real BudgetExceeded veto when max_consecutive_agent_wakes > 0 and wake prompt overflows max_context_bytes.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, _client) = start_wake_session(
            &dir,
            WakeBehavior::CustomBtc(LARGE_WAKE_BTC),
            Limits {
                max_context_bytes: 600,
                max_consecutive_agent_wakes: 2,
                ..Limits::default()
            },
            vec!["ok"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        session.submit("hi").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        assert_no_more_turns(&mut turns).await;
        let eval = session.last_wake_evaluation().unwrap();
        assert!(eval.requested);
        assert!(!eval.enqueued);
        assert_eq!(eval.veto, Some(WakeVetoReason::BudgetExceeded));
        session.close().await.unwrap();
    }

    // 2. MaxWakeupsReached beats BudgetExceeded when both fail.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, _client) = start_wake_session(
            &dir,
            WakeBehavior::CustomBtc(LARGE_WAKE_BTC),
            Limits {
                max_context_bytes: 600,
                max_consecutive_agent_wakes: 0,
                ..Limits::default()
            },
            vec!["ok"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        session.submit("hi").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        assert_no_more_turns(&mut turns).await;
        let eval = session.last_wake_evaluation().unwrap();
        assert_eq!(eval.veto, Some(WakeVetoReason::MaxWakeupsReached));
        session.close().await.unwrap();
    }

    // 3. InboxPreempted beats MaxWakeupsReached & BudgetExceeded.
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::CustomBtc(LARGE_WAKE_BTC),
            Limits {
                max_context_bytes: 600,
                max_consecutive_agent_wakes: 0,
                ..Limits::default()
            },
            vec!["ok", "queued-ok"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        let mut wake_evals = session.subscribe_wake_evaluations();
        client.pause_on_call.store(1, Ordering::SeqCst);
        let fut = tokio::spawn({
            let session = session.clone();
            async move { session.submit("hi").await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), client.blocked.notified())
            .await
            .expect("Turn 1 reached provider");
        session
            .queue_submission("preempt".into(), "op-preempt".into(), false, false)
            .unwrap();
        client.release.notify_one();
        fut.await.unwrap().unwrap();
        expect_direct_turn(&mut turns, 1).await;
        let eval = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Some(eval) = wake_evals.borrow_and_update().clone()
                    && eval.turn_id == 1
                {
                    return eval;
                }
                wake_evals.changed().await.unwrap();
            }
        })
        .await
        .expect("Turn 1 wake evaluation recorded");
        assert_eq!(eval.veto, Some(WakeVetoReason::InboxPreempted));
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        session.close().await.unwrap();
    }

    // 4. StuckDetected after repeated 0-tool identical turns, then genuine tool execution resets tracker.
    {
        const STUCK_BTC: &str = r#"
let f = state::turn_facts();
if f.turn_id <= 3 {
    session::request_wake(#{ prompt: "retry work", reason: "same" });
}
"ok"
"#;
        let dir = tempfile::TempDir::new().unwrap();
        let (session, client) = start_wake_session(
            &dir,
            WakeBehavior::CustomBtcNoVars(STUCK_BTC),
            Limits {
                max_consecutive_agent_wakes: 5,
                ..Limits::default()
            },
            vec!["same", "same", "call-ping", "tool-done", "after-t3"],
            Arc::new(MemoryJournal::default()),
        )
        .await;
        let mut turns = session.subscribe_turns();
        session.submit("go").await.unwrap();
        expect_direct_turn(&mut turns, 1).await;
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![2]);
        assert_no_more_turns(&mut turns).await;
        let stuck_eval = session.last_wake_evaluation().unwrap();
        assert_eq!(stuck_eval.veto, Some(WakeVetoReason::StuckDetected));

        // Now execute a genuine tool in Turn 3 -> stuck streak resets and Turn 4 wakes cleanly.
        client.ping_once.store(true, Ordering::SeqCst);
        session.submit("make real progress").await.unwrap();
        expect_direct_turn(&mut turns, 3).await;
        assert_eq!(wait_for_completed_turns(&mut turns, 1).await, vec![4]);
        session.close().await.unwrap();
    }
}
