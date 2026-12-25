#![cfg(feature = "wasm")]
//! Integration tests for `v0.6.14` payload-free lifecycle observation through `Auditor`.

use microcrab_agent_types::{LifecycleEventKind, RoundEdge};
use microcrab_auditor::{
    AuditBody, Auditor, AuditorError, BoxFuture, ChannelAuditor, EndpointStatus, HookContext,
    HookPayload, Injection, LifecycleCollector, LifecycleEventPhase, LifecycleSpan,
    LifecycleSpanKind, LifecycleSpanOutcome, NoopAuditor, ObservingAuditor, SpanCauseKind,
    TimelineSummary, VariableView, VariablesChange,
};
use microcrab_generate_transport::{
    EmptyCompletionFacts, EmptyCompletionFinish, ModelEvent, ProviderError,
};
use microcrab_host_api::Host;
use microcrab_host_native::NativeHost;
use microcrab_protocol::{Moment, Response, ToolCall, Usage};
use microcrab_session::{
    Client, Error, Limits, Session,
    context::Content,
    policy::{PermissionConfig, SessionPermission},
    runtime::{
        Runtime, ToolRegistration,
        execution::ToolOutput,
        journal::MemoryJournal,
        tool::{AllowTools, Tool, ToolContext},
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::{Notify, mpsc::Sender};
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

fn build_observation_wat(wake_turn_1: bool, spin_on_turn_start: bool) -> String {
    let lc_events = [
        LifecycleEventKind::BeforeEnterEpoch.as_str(),
        LifecycleEventKind::BeforeSessionClose.as_str(),
        LifecycleEventKind::OnTurnEnded.as_str(),
        LifecycleEventKind::BeforeTurnComplete.as_str(),
        LifecycleEventKind::OnTurnStarted.as_str(),
    ];
    let round_hooks = [
        RoundEdge::BeforeRound.as_str(),
        RoundEdge::AfterRound.as_str(),
    ];
    let catalog = json!([{
        "name": "obs-agent",
        "modes": [{"name": "build", "role": "both"}],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "ping", "description": "ping tool", "parameters": {"type": "object"}}],
        "lifecycle_events": lc_events,
        "round_hooks": round_hooks,
    }])
    .to_string();

    let d_cat = hex_escape(&catalog);
    let d_ok = hex_escape("ok");
    let btc_script = if wake_turn_1 {
        r#"session::request_wake(#{ prompt: "wake follow-up", reason: "v0614" }); "ok""#
    } else {
        r#""ok""#
    };
    let d_btc = hex_escape(btc_script);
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
    let max_wake_turn = if wake_turn_1 { 1u64 } else { 0u64 };
    let on_turn_start_wat = if spin_on_turn_start {
        "(if (i32.eq (local.get $tag) (i32.const 7)) (then (loop $spin (br $spin))))"
    } else {
        ""
    };
    let exports = format!(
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
        (data (i32.const 7168) "{d_btc}")
        (data (i32.const 9216) "{d_err_c}")
        (data (i32.const 9472) "{d_err_m}")
        (func (export "on-event")
          (param $tag i32) (param $p1 i64) (param $p2 i64) (param $p3 i32) (param $p4 i32)
          (param $p5 i32) (param $p6 i32) (param $p7 i32) (param $p8 i32) (param $p9 i32)
          {on_turn_start_wat}
          ;; case 6: before-turn-complete ($p2 = turn-id)
          (if (i32.eq (local.get $tag) (i32.const 6))
            (then
              (if (i64.le_u (local.get $p2) (i64.const {max_wake_turn}))
                (then
                  (if (i64.ne (local.get $p2) (i64.const 0))
                    (then
                      (call $eval (i32.const 7168) (i32.const {btc_len}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 256))
                      (if (i32.load8_u (i32.const 256))
                        (then
                          (call $return (i32.const 1) (i32.const 9216) (i32.const {errc_len}) (i32.const 9472) (i32.const {errm_len}))
                          (return)))))))))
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
        (import "env" "return" (func $return (param i32 i32 i32 i32 i32)))
        (func (export "on-round")
          (param i32 i32 i64 i64 i64 i32 i64)
          (call $return (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))
      (core instance $r_env
        (export "memory" (memory $memory "memory"))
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
      (export "microcrab:agent/round@0.13.1" (instance $r_inst))
    )"#,
        btc_len = btc_script.len(),
        errc_len = "hook_failed".len(),
        errm_len = "eval failed in hook".len(),
    );
    wrapped.pop();
    wrapped.push_str(&exports);
    wrapped
}

#[expect(
    clippy::large_enum_variant,
    reason = "Test fixture deque holds a small number of scripted responses"
)]
enum ScriptedStep {
    EmptyResampleOnce,
    Reply(Response),
}

struct ScriptedClient {
    steps: Mutex<VecDeque<ScriptedStep>>,
    calls: AtomicUsize,
}

impl ScriptedClient {
    fn new(steps: Vec<ScriptedStep>) -> Self {
        Self {
            steps: Mutex::new(steps.into()),
            calls: AtomicUsize::new(0),
        }
    }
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
        auditor: &dyn Auditor,
        variables: &dyn VariableView,
        _cancel: CancellationToken,
        _events: Option<Sender<ModelEvent>>,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let req_wire = json!({"epoch": content.epoch, "turn": content.turn_id}).to_string();
        let _ = auditor
            .intervene(
                Moment::RequestPrepared,
                HookContext {
                    epoch: content.epoch,
                    subagent: content.subagent.clone(),
                    turn: content.turn_id,
                    round: content.round,
                    call_id: Some(format!("req-{idx}")),
                    request_body: Some(&req_wire),
                    max_request_bytes: Some(content.max_bytes.max(512)),
                    variables,
                    payload: HookPayload::None,
                },
            )
            .await;
        auditor.publish(
            Moment::RequestPrepared,
            AuditBody {
                epoch: content.epoch,
                turn_id: content.turn_id,
                round: content.round,
                call_id: Some(format!("req-{idx}")),
                sent_request: Some(req_wire),
                ..Default::default()
            },
        );
        match self.steps.lock().unwrap().pop_front() {
            Some(ScriptedStep::EmptyResampleOnce) => {
                Err(microcrab_generate_transport::Error::Provider(
                    ProviderError::empty_completion(EmptyCompletionFacts {
                        reasoning_present: false,
                        finish: EmptyCompletionFinish::Stop,
                    }),
                ))
            }
            Some(ScriptedStep::Reply(resp)) => {
                auditor.publish(
                    Moment::RoundCompleted,
                    AuditBody {
                        epoch: content.epoch,
                        turn_id: content.turn_id,
                        round: content.round,
                        call_id: Some(format!("req-{idx}")),
                        response: Some(resp.content.clone()),
                        ..Default::default()
                    },
                );
                Ok(resp)
            }
            None => Ok(Response {
                provider_metadata: None,
                content: format!("done-{idx}"),
                tool_calls: Vec::new(),
                usage: Usage::default(),
            }),
        }
    }
}

struct TimedSlowTool {
    name: &'static str,
    delay: Duration,
    output_text: &'static str,
    started: Option<Arc<Notify>>,
}

#[async_trait::async_trait]
impl Tool for TimedSlowTool {
    fn definition(&self) -> microcrab_protocol::ToolDefinition {
        microcrab_protocol::ToolDefinition {
            attachment_types: Vec::new(),
            name: self.name.into(),
            description: "timed test tool".into(),
            parameters: json!({"type": "object"}),
        }
    }

    async fn execute(&self, _args: Value, context: ToolContext) -> Result<ToolOutput, Error> {
        if let Some(notify) = &self.started {
            notify.notify_one();
        }
        tokio::select! {
            biased;
            _ = context.cancellation.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::sleep(self.delay) => Ok(ToolOutput::text(self.output_text)),
        }
    }
}

fn build_obs_session(
    dir: &tempfile::TempDir,
    wake_turn_1: bool,
    spin_on_turn_start: bool,
    client: Arc<dyn Client>,
    auditor: Arc<dyn Auditor>,
    extra_tools: Vec<ToolRegistration>,
    allow_names: &[&str],
) -> Session {
    let host: Arc<dyn Host> =
        Arc::new(NativeHost::new_filesystem(dir.path(), Default::default()).unwrap());
    let wat = build_observation_wat(wake_turn_1, spin_on_turn_start);
    let bytes = wat::parse_str(&wat).expect("valid observation WAT");
    let agent = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "obs-agent",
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
        agent: "obs-agent".into(),
        mode: "build".into(),
        overrides: allow.initial_overrides(),
        ..Default::default()
    };
    let runtime = Runtime::new(regs, Arc::new(allow))
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
    Session::builder_arc(client, runtime)
        .journal_arc(Arc::new(MemoryJournal::default()))
        .host(host)
        .limits(Limits::default())
        .agent(agent.agents()[0].clone())
        .permissions(perms)
        .auditor(auditor)
        .build()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn lifecycle_observation_captures_timeline_retries_overlap_cancellation_and_wake_causality() {
    let (collector, mut rx) = LifecycleCollector::new(512);
    let auditor: Arc<dyn Auditor> = Arc::new(ObservingAuditor::new(NoopAuditor, collector.clone()));

    let dir1 = tempfile::TempDir::new().unwrap();
    let slow_started = Arc::new(Notify::new());
    let client1 = Arc::new(ScriptedClient::new(vec![
        // Round 1 attempt 1 -> EmptyCompletion retry -> attempt 2 triggers `ping` tool
        ScriptedStep::EmptyResampleOnce,
        ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "calling ping".into(),
            tool_calls: vec![ToolCall {
                provider_metadata: None,
                id: "call-ping".into(),
                name: "ping".into(),
                arguments: json!({}),
            }],
            usage: Usage::default(),
        }),
        ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "turn1 ok".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        }),
        // Autonomous wake turn (turn 2)
        ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "wake turn ok".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        }),
    ]));

    let session1 = build_obs_session(
        &dir1,
        true,
        false,
        client1,
        auditor.clone(),
        vec![ToolRegistration::External(Arc::new(TimedSlowTool {
            name: "slow",
            delay: Duration::from_millis(80),
            output_text: "slow-done",
            started: Some(slow_started.clone()),
        }))],
        &["ping", "slow"],
    );
    session1.select_mode("build").await.unwrap();
    session1.start().await.unwrap();

    let mut turns = session1.subscribe_turns();
    assert_eq!(session1.submit("hello").await.unwrap().content, "turn1 ok");
    let t1 = tokio::time::timeout(Duration::from_secs(5), turns.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(t1.turn, 1);
    let t2 = tokio::time::timeout(Duration::from_secs(5), turns.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(t2.autonomous);
    assert_eq!(t2.turn, 2);

    // Trigger EpochPreparation via compact
    session1
        .compact("compacted summary", json!({}))
        .await
        .unwrap();

    // Overlapping concurrent slow tools + cancellation test on Session 2 & Session 3
    let dir2 = tempfile::TempDir::new().unwrap();
    let dir3 = tempfile::TempDir::new().unwrap();
    let cancel_started = Arc::new(Notify::new());
    let client2 = Arc::new(ScriptedClient::new(vec![
        ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "".into(),
            tool_calls: vec![ToolCall {
                provider_metadata: None,
                id: "call-slow-a".into(),
                name: "slow".into(),
                arguments: json!({}),
            }],
            usage: Usage::default(),
        }),
        ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "a-done".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        }),
    ]));
    let client3 = Arc::new(ScriptedClient::new(vec![ScriptedStep::Reply(Response {
        provider_metadata: None,
        content: "".into(),
        tool_calls: vec![ToolCall {
            provider_metadata: None,
            id: "call-slow-cancel".into(),
            name: "slow".into(),
            arguments: json!({}),
        }],
        usage: Usage::default(),
    })]));
    let session2 = build_obs_session(
        &dir2,
        false,
        false,
        client2,
        auditor.clone(),
        vec![ToolRegistration::External(Arc::new(TimedSlowTool {
            name: "slow",
            delay: Duration::from_millis(80),
            output_text: "a",
            started: None,
        }))],
        &["ping", "slow"],
    );
    let session3 = build_obs_session(
        &dir3,
        false,
        false,
        client3,
        auditor.clone(),
        vec![ToolRegistration::External(Arc::new(TimedSlowTool {
            name: "slow",
            delay: Duration::from_secs(10),
            output_text: "never",
            started: Some(cancel_started.clone()),
        }))],
        &["ping", "slow"],
    );
    session2.select_mode("build").await.unwrap();
    session2.start().await.unwrap();
    session3.select_mode("build").await.unwrap();
    session3.start().await.unwrap();

    let token3 = CancellationToken::new();
    let cancel_task = {
        let token = token3.clone();
        tokio::spawn(async move {
            cancel_started.notified().await;
            tokio::time::sleep(Duration::from_millis(25)).await;
            token.cancel();
        })
    };

    let cancel_submit = async {
        match session3
            .stream_with_cancellation("run-cancel", token3)
            .await
        {
            Ok(mut stream) => {
                while let Some(item) = stream.recv().await {
                    item?;
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    };
    let (res2, res3) = tokio::join!(session2.submit("run-slow"), cancel_submit);
    cancel_task.await.unwrap();
    assert_eq!(res2.unwrap().content, "a-done");
    assert!(matches!(res3, Err(Error::Cancelled)), "{res3:?}");

    session1.close().await.unwrap();
    session2.close().await.unwrap();
    session3.close().await.unwrap();

    // Cancelled real WASM LifecycleCallback (`on-turn-started`) -> CancelRequested -> Completed(Cancelled)
    let dir4 = tempfile::TempDir::new().unwrap();
    let client4 = Arc::new(ScriptedClient::new(vec![]));
    let session4 = build_obs_session(&dir4, false, true, client4, auditor, vec![], &["ping"]);
    session4.select_mode("build").await.unwrap();
    session4.start().await.unwrap();
    let cb_token = CancellationToken::new();
    let cancel_cb = {
        let token = cb_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            token.cancel();
        })
    };
    let cb_res = match session4
        .stream_with_cancellation("spin-callback", cb_token)
        .await
    {
        Ok(mut stream) => {
            let mut err = None;
            while let Some(item) = stream.recv().await {
                if let Err(e) = item {
                    err = Some(e);
                }
            }
            err.map_or(Ok(()), Err)
        }
        Err(e) => Err(e),
    };
    cancel_cb.await.unwrap();
    assert!(matches!(cb_res, Err(Error::Cancelled)), "{cb_res:?}");
    session4.close().await.unwrap();

    let events = rx.drain();
    let summary = TimelineSummary::from_spans(&events);

    // Verify all 11 lifecycle kinds appeared cleanly
    for required in [
        LifecycleSpanKind::Resolve,
        LifecycleSpanKind::ToolProjection,
        LifecycleSpanKind::EpochPreparation,
        LifecycleSpanKind::LifecycleCallback,
        LifecycleSpanKind::QueueWait,
        LifecycleSpanKind::WakeDelivery,
        LifecycleSpanKind::Turn,
        LifecycleSpanKind::RoundHook,
        LifecycleSpanKind::RoundAttempt,
        LifecycleSpanKind::ToolInvocation,
        LifecycleSpanKind::JoinWait,
    ] {
        let kind_summary = summary
            .kind(required)
            .unwrap_or_else(|| panic!("missing span kind {required:?}"));
        assert!(
            kind_summary.complete_spans >= 1,
            "expected completed spans for {required:?}: {kind_summary:?}"
        );
    }

    // Verify retry separated attempt=1 (Error) and attempt=2 (Ok, Cause=Retry)
    let attempts: Vec<_> = summary
        .spans
        .iter()
        .filter(|s| s.kind == LifecycleSpanKind::RoundAttempt)
        .collect();
    assert!(
        attempts
            .iter()
            .any(|s| s.attempt == Some(1) && s.outcome == Some(LifecycleSpanOutcome::Error)),
        "expected failed attempt=1 in {attempts:?}"
    );
    assert!(
        attempts.iter().any(|s| {
            s.attempt == Some(2)
                && s.outcome == Some(LifecycleSpanOutcome::Ok)
                && s.cause
                    .as_ref()
                    .is_some_and(|c| c.kind == SpanCauseKind::Retry)
        }),
        "expected retried attempt=2 in {attempts:?}"
    );

    // Verify WakeDelivery causally links to the triggered Turn
    let wake_span = summary
        .spans
        .iter()
        .find(|s| {
            s.kind == LifecycleSpanKind::WakeDelivery && s.outcome == Some(LifecycleSpanOutcome::Ok)
        })
        .expect("missing WakeDelivery span");
    let wake_turn = summary
        .spans
        .iter()
        .find(|s| {
            s.kind == LifecycleSpanKind::Turn
                && s.cause.as_ref().is_some_and(|c| {
                    c.kind == SpanCauseKind::AgentWake
                        && c.parent_span_id == Some(wake_span.span_id)
                })
        })
        .expect("missing Turn linked to WakeDelivery");
    assert_eq!(wake_turn.outcome, Some(LifecycleSpanOutcome::Ok));

    // Verify overlapping concurrent tool spans yield union < sum
    let tool_kind = summary.kind(LifecycleSpanKind::ToolInvocation).unwrap();
    assert!(
        tool_kind.union_duration_ns < tool_kind.sum_duration_ns,
        "expected overlapping tool durations union={} < sum={}",
        tool_kind.union_duration_ns,
        tool_kind.sum_duration_ns
    );

    // Verify cancelled in-flight tool invocation + JoinWait retain CancelRequested -> Completed(Cancelled)
    assert!(
        summary.spans.iter().any(|s| {
            s.kind == LifecycleSpanKind::ToolInvocation
                && s.call_id.as_deref() == Some("call-slow-cancel")
                && s.outcome == Some(LifecycleSpanOutcome::Cancelled)
                && s.cancel_to_complete_ns.is_some()
        }),
        "missing cancelled ToolInvocation with cancel latency"
    );
    assert!(
        summary.spans.iter().any(|s| {
            s.kind == LifecycleSpanKind::JoinWait
                && s.call_id.as_deref() == Some("call-slow-cancel")
                && s.outcome == Some(LifecycleSpanOutcome::Cancelled)
                && s.cancel_to_complete_ns.is_some()
        }),
        "missing cancelled JoinWait with cancel latency"
    );
    assert!(
        summary.spans.iter().any(|s| {
            s.kind == LifecycleSpanKind::LifecycleCallback
                && s.hook_name.as_deref() == Some("on-turn-started")
                && s.outcome == Some(LifecycleSpanOutcome::Cancelled)
                && s.cancel_to_complete_ns.is_some()
        }),
        "missing cancelled LifecycleCallback with cancel latency"
    );

    // Verify incomplete span endpoint classification (drop one Start and one End from stream)
    let first_start_id = events
        .iter()
        .find(|e| e.phase == LifecycleEventPhase::Started)
        .unwrap()
        .span_id;
    let second_end_id = events
        .iter()
        .find(|e| e.phase == LifecycleEventPhase::Completed && e.span_id != first_start_id)
        .unwrap()
        .span_id;
    let truncated: Vec<LifecycleSpan> = events
        .iter()
        .filter(|e| {
            !(e.span_id == first_start_id && e.phase == LifecycleEventPhase::Started)
                && !(e.span_id == second_end_id && e.phase == LifecycleEventPhase::Completed)
        })
        .cloned()
        .collect();
    let partial = TimelineSummary::from_spans(&truncated);
    assert_eq!(
        partial.span(first_start_id).unwrap().endpoint_status,
        EndpointStatus::MissingStart
    );
    assert_eq!(
        partial.span(second_end_id).unwrap().endpoint_status,
        EndpointStatus::MissingEnd
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lifecycle_observation_isolates_disabled_normal_stalled_and_disconnected_collectors() {
    // 1. Disabled: NoopAuditor / ChannelAuditor without lifecycle collector
    assert!(!NoopAuditor.observes_lifecycle());
    let (tx_disabled, mut rx_disabled) = tokio::sync::mpsc::unbounded_channel();
    let chan_only = Arc::new(ChannelAuditor::from_sender(tx_disabled));
    assert!(!chan_only.observes_lifecycle());
    {
        let dir = tempfile::TempDir::new().unwrap();
        let client = Arc::new(ScriptedClient::new(vec![ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "disabled-ok".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        })]));
        let session = build_obs_session(
            &dir,
            false,
            false,
            client,
            chan_only.clone(),
            vec![],
            &["ping"],
        );
        session.select_mode("build").await.unwrap();
        session.start().await.unwrap();
        assert_eq!(session.submit("hi").await.unwrap().content, "disabled-ok");
        session.close().await.unwrap();
        assert!(rx_disabled.try_recv().is_ok());
    }

    // 2. Normal bounded collector
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (tx, mut rx_audit) = tokio::sync::mpsc::unbounded_channel();
        let (collector, mut rx_spans) = LifecycleCollector::new(256);
        let auditor = Arc::new(ObservingAuditor::new(
            ChannelAuditor::from_sender(tx),
            collector.clone(),
        ));
        let client = Arc::new(ScriptedClient::new(vec![ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "normal-ok".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        })]));
        let session = build_obs_session(&dir, false, false, client, auditor, vec![], &["ping"]);
        session.select_mode("build").await.unwrap();
        session.start().await.unwrap();
        assert_eq!(session.submit("hi").await.unwrap().content, "normal-ok");
        session.close().await.unwrap();
        let m = collector.metrics();
        assert!(m.accepted > 0);
        assert_eq!(m.dropped_full, 0);
        assert_eq!(m.dropped_disconnected, 0);
        assert!(m.peak_in_flight <= 256);
        assert!(!rx_spans.drain().is_empty());
        assert!(rx_audit.try_recv().is_ok());
    }

    // 3. Stalled collector (capacity 2, receiver never polled -> bounded watchdog, AuditRecords intact)
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (tx, mut rx_audit) = tokio::sync::mpsc::unbounded_channel();
        let (collector, _stalled_rx) = LifecycleCollector::new(2);
        let auditor = Arc::new(ObservingAuditor::new(
            ChannelAuditor::from_sender(tx),
            collector.clone(),
        ));
        let client = Arc::new(ScriptedClient::new(vec![ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "stalled-ok".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        })]));
        let session = build_obs_session(&dir, false, false, client, auditor, vec![], &["ping"]);
        tokio::time::timeout(Duration::from_secs(5), async {
            session.select_mode("build").await.unwrap();
            session.start().await.unwrap();
            assert_eq!(session.submit("hi").await.unwrap().content, "stalled-ok");
            session.close().await.unwrap();
        })
        .await
        .expect("stalled lifecycle collector blocked Session");

        let m = collector.metrics();
        assert_eq!(m.accepted, 2);
        assert!(m.dropped_full > 0);
        assert_eq!(m.dropped_disconnected, 0);
        assert_eq!(m.peak_in_flight, 2);
        assert!(rx_audit.try_recv().is_ok());
    }

    // 4. Disconnected collector (receiver dropped -> dropped_disconnected counts up, AuditRecords intact)
    {
        let dir = tempfile::TempDir::new().unwrap();
        let (tx, mut rx_audit) = tokio::sync::mpsc::unbounded_channel();
        let (collector, rx_spans) = LifecycleCollector::new(8);
        drop(rx_spans);
        let auditor = Arc::new(ObservingAuditor::new(
            ChannelAuditor::from_sender(tx),
            collector.clone(),
        ));
        let client = Arc::new(ScriptedClient::new(vec![ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "disconnected-ok".into(),
            tool_calls: vec![],
            usage: Usage::default(),
        })]));
        let session = build_obs_session(&dir, false, false, client, auditor, vec![], &["ping"]);
        session.select_mode("build").await.unwrap();
        session.start().await.unwrap();
        assert_eq!(
            session.submit("hi").await.unwrap().content,
            "disconnected-ok"
        );
        session.close().await.unwrap();

        let m = collector.metrics();
        assert_eq!(m.accepted, 0);
        assert_eq!(m.dropped_full, 0);
        assert!(m.dropped_disconnected > 0);
        assert!(rx_audit.try_recv().is_ok());
    }
}

struct InterveningTestAuditor {
    sink: ChannelAuditor,
    interventions: AtomicUsize,
}

impl Auditor for InterveningTestAuditor {
    fn is_enabled(&self) -> bool {
        self.sink.is_enabled()
    }

    fn publish(&self, moment: Moment, body: AuditBody) {
        self.sink.publish(moment, body);
    }

    fn intervene<'a>(
        &'a self,
        moment: Moment,
        _context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        Box::pin(async move {
            self.interventions.fetch_add(1, Ordering::SeqCst);
            let mut set = serde_json::Map::new();
            if moment == Moment::RequestPrepared {
                set.insert("obs_hooked".into(), json!("yes"));
            }
            Ok(Injection {
                variables: VariablesChange {
                    set,
                    remove: Vec::new(),
                    ..Default::default()
                },
                ..Default::default()
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lifecycle_observation_excludes_payloads_preserves_intervention_and_is_agent_agnostic() {
    const SENTINEL_PROMPT: &str = "SECRET_PROMPT_ALPHA_9182";
    const SENTINEL_REPLY: &str = "SECRET_REPLY_BETA_7364";
    const SENTINEL_TOOL_ARG: &str = "SECRET_ARG_GAMMA_5541";
    const SENTINEL_TOOL_OUT: &str = "SECRET_TOOL_DELTA_3329";

    let (tx_audit, mut rx_audit) = tokio::sync::mpsc::unbounded_channel();
    let (collector, mut rx_spans) = LifecycleCollector::new(256);
    let inner = Arc::new(InterveningTestAuditor {
        sink: ChannelAuditor::from_sender(tx_audit),
        interventions: AtomicUsize::new(0),
    });
    let auditor: Arc<dyn Auditor> =
        Arc::new(ObservingAuditor::new(inner.clone(), collector.clone()));

    let dir = tempfile::TempDir::new().unwrap();
    let client = Arc::new(ScriptedClient::new(vec![
        ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: "calling slow".into(),
            tool_calls: vec![ToolCall {
                provider_metadata: None,
                id: "call-secret".into(),
                name: "slow".into(),
                arguments: json!({"secret": SENTINEL_TOOL_ARG}),
            }],
            usage: Usage::default(),
        }),
        ScriptedStep::Reply(Response {
            provider_metadata: None,
            content: SENTINEL_REPLY.into(),
            tool_calls: vec![],
            usage: Usage::default(),
        }),
    ]));

    let session = build_obs_session(
        &dir,
        false,
        false,
        client,
        auditor,
        vec![ToolRegistration::External(Arc::new(TimedSlowTool {
            name: "slow",
            delay: Duration::from_millis(5),
            output_text: SENTINEL_TOOL_OUT,
            started: None,
        }))],
        &["ping", "slow"],
    );
    session.select_mode("build").await.unwrap();
    session.start().await.unwrap();
    assert_eq!(
        session.submit(SENTINEL_PROMPT).await.unwrap().content,
        SENTINEL_REPLY
    );
    assert_eq!(
        session
            .state()
            .variables
            .get("obs_hooked")
            .and_then(|v| v.as_str()),
        Some("yes")
    );
    assert!(inner.interventions.load(Ordering::SeqCst) > 0);
    session.close().await.unwrap();

    let spans = rx_spans.drain();
    assert!(!spans.is_empty());
    let summary = TimelineSummary::from_spans(&spans);
    assert!(summary.complete_spans > 0);

    let spans_json = serde_json::to_string(&spans).unwrap();
    let summary_json = serde_json::to_string(&summary).unwrap();
    for sentinel in [
        SENTINEL_PROMPT,
        SENTINEL_REPLY,
        SENTINEL_TOOL_ARG,
        SENTINEL_TOOL_OUT,
    ] {
        assert!(
            !spans_json.contains(sentinel),
            "lifecycle spans leaked payload sentinel {sentinel}"
        );
        assert!(
            !summary_json.contains(sentinel),
            "timeline summary leaked payload sentinel {sentinel}"
        );
    }

    // Primary AuditRecords still received normally
    assert!(rx_audit.try_recv().is_ok());
}
