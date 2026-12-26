#![cfg(feature = "wasm")]
//! End-to-end Orchestrator tests:
//! 1. Rhai `session::delegate(action="start" | "link")` subordinate execution + peer messaging.
//! 2. Composed `orchestrator.component.wasm` catalog, topology workflows, loopback MCP + secret redaction, and reference mounting.

use async_trait::async_trait;
use microcrab_agent_types::{AgentInfo, AgentMode, AgentRole};
use microcrab_auditor::{Auditor, NoopAuditor, VariableView};
use microcrab_host_api::NetPolicy;
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_protocol::{Response, ToolCall, Usage};
use microcrab_session::{
    ChildFactory, ChildSession, Children, Client, DelegateUsage, Error, OwnedDelegateExecutor,
    Session,
    context::{Content, ContentItem},
    policy::PermissionConfig,
    runtime::{
        BuiltinTool, Runtime, ToolRegistration,
        execution::process::ProcessControl,
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

struct ScriptedClient {
    turns: Mutex<VecDeque<Vec<ToolCall>>>,
}

impl ScriptedClient {
    fn new(turns: Vec<Vec<ToolCall>>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
        }
    }
}

#[async_trait]
impl Client for ScriptedClient {
    async fn complete(
        &self,
        _: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let tool_calls = self.turns.lock().unwrap().pop_front().unwrap_or_default();
        Ok(Response {
            provider_metadata: None,
            content: "ok".into(),
            tool_calls,
            usage: Usage::default(),
        })
    }
}

fn subagent_catalog() -> Vec<AgentInfo> {
    vec![
        AgentInfo {
            name: "coding".into(),
            modes: vec![AgentMode {
                name: "build".into(),
                description: "Coding sub-agent".into(),
                prompt: "Implement tasks cleanly.".into(),
                role: AgentRole::SubAgent,
                permissions: vec![],
            }],
            tools: vec![],
            variables: Default::default(),
            prompt_overrides: None,
            lifecycle_events: vec![],
            round_hooks: vec![],
            collaboration_events: vec![],
        },
        AgentInfo {
            name: "universal".into(),
            modes: vec![AgentMode {
                name: "review".into(),
                description: "Reviewer sub-agent".into(),
                prompt: "Review peer work.".into(),
                role: AgentRole::SubAgent,
                permissions: vec![],
            }],
            tools: vec![],
            variables: Default::default(),
            prompt_overrides: None,
            lifecycle_events: vec![],
            round_hooks: vec![],
            collaboration_events: vec![],
        },
    ]
}

struct StubChildFactory {
    seq: AtomicUsize,
    catalog: Vec<AgentInfo>,
    host: Arc<dyn microcrab_host_api::Host>,
    spawned: Mutex<Vec<Session>>,
}

#[async_trait]
impl ChildFactory for StubChildFactory {
    async fn create(
        &self,
        _: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        _: &str,
        processes: Arc<dyn ProcessControl>,
    ) -> Result<ChildSession, Error> {
        let idx = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let id = format!("orch-child-{idx}");
        let info = self
            .catalog
            .iter()
            .find(|a| a.name == target)
            .cloned()
            .ok_or_else(|| Error::config("unknown child target"))?;
        let mode = requested_mode
            .map(str::to_owned)
            .unwrap_or_else(|| info.modes[0].name.clone());

        let runtime = Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new())))?;
        let session = Session::builder(ScriptedClient::new(vec![]), runtime)
            .session_id(id.clone())
            .is_main(false)
            .agent(info)
            .processes_parent(processes)
            .host(self.host.clone())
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

fn eval_rhai_wat_component(script: &str, declare_child: bool) -> Vec<u8> {
    let mut catalog = json!([{
        "name": "rhai-orch-fixture",
        "modes": [{"name": "orchestrate", "role": "main_agent"}],
        "variables": {"rules": [], "hints": []},
        "tools": [{"name": "deploy_pair", "description": "Deploy pair via Rhai", "parameters": {"type": "object"}}]
    }]);
    if declare_child {
        catalog
            .as_array_mut()
            .unwrap()
            .push(json!(subagent_catalog()[0]));
    }
    let catalog = catalog.to_string();
    let esc_cat: String = catalog.bytes().map(|b| format!("\\{b:02x}")).collect();
    let esc_script: String = script.bytes().map(|b| format!("\\{b:02x}")).collect();
    crate::typed_agent_fixture::resolved_component(
        &format!(
            r#"(component
      (import "microcrab:session/session@0.6.0" (instance $session
        (type $code (enum "absent" "unavailable" "denied" "invalid-argument" "limit" "cancelled" "script-error"))
        (export "error-code" (type $ec (eq $code)))
        (type $serr (record (field "code" $ec) (field "message" string)))
        (export "session-error" (type $se (eq $serr)))
        (export "eval-rhai" (func (param "script" string) (param "args-json" (option string)) (result (result string (error $se)))))))
      (alias export $session "eval-rhai" (func $eval_fn))
      (core module $storage
        (memory (export "memory") 2)
        (global $heap (mut i32) (i32.const 32768))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32)
          global.get $heap local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and local.tee $p
          local.get 3 i32.add global.set $heap
          local.get $p))
      (core instance $memory (instantiate $storage))
      (core func $eval_lower (canon lower (func $eval_fn) (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (core module $code
        (import "memory" "memory" (memory 2))
        (import "session" "eval-rhai" (func $eval (param i32 i32 i32 i32 i32 i32)))
        (data (i32.const 1024) "{esc_cat}")
        (data (i32.const 4096) "{esc_script}")
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 i32.const 1024 i32.store
          i32.const 8 i32.const {cat_len} i32.store
          i32.const 0)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 4096 i32.const {script_len} i32.const 0 i32.const 0 i32.const 0 i32.const 64 call $eval
          i32.const 64 i32.load8_u
          if
            i32.const 16 i32.const 1 i32.store8
            i32.const 20 i32.const 68 i32.load i32.store
            i32.const 24 i32.const 72 i32.load i32.store
            i32.const 16 return
          end
          i32.const 16 i32.const 0 i32.store8
          i32.const 20 i32.const 68 i32.load i32.store
          i32.const 24 i32.const 72 i32.load i32.store
          i32.const 16))
      (core instance $imports (export "eval-rhai" (func $eval_lower)))
      (core instance $instance (instantiate $code
        (with "memory" (instance $memory))
        (with "session" (instance $imports))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory")) (realloc (core func $memory "realloc")))))"#,
            cat_len = catalog.len(),
            script_len = script.len(),
        ),
        crate::typed_agent_fixture::READY_INIT_BODY,
        &catalog,
    )
}

fn bound_child_wat_component(info: &AgentInfo) -> Vec<u8> {
    let mut entry = serde_json::to_value(info).unwrap();
    entry["tools"] = json!([{
        "name": format!("{}_noop", info.name),
        "description": "No-op tool for cross-component binding test",
        "parameters": {"type": "object"}
    }]);
    let catalog = json!([entry]).to_string();
    let esc_cat: String = catalog.bytes().map(|b| format!("\\{b:02x}")).collect();
    let ok_json = r#"{"ok":true}"#;
    let esc_ok: String = ok_json.bytes().map(|b| format!("\\{b:02x}")).collect();
    crate::typed_agent_fixture::resolved_component(
        &format!(
            r#"(component
      (core module $storage
        (memory (export "memory") 1)
        (global $heap (mut i32) (i32.const 16384))
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $p i32)
          global.get $heap local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and local.tee $p
          local.get 3 i32.add global.set $heap
          local.get $p))
      (core instance $memory (instantiate $storage))
      (core module $code
        (import "memory" "memory" (memory 1))
        (data (i32.const 1024) "{esc_cat}")
        (data (i32.const 4096) "{esc_ok}")
        (func (export "describe") (param i32 i32) (result i32)
          i32.const 0 i32.const 0 i32.store8
          i32.const 4 i32.const 1024 i32.store
          i32.const 8 i32.const {cat_len} i32.store
          i32.const 0)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          i32.const 16 i32.const 0 i32.store8
          i32.const 20 i32.const 4096 i32.store
          i32.const 24 i32.const {ok_len} i32.store
          i32.const 16))
      (core instance $instance (instantiate $code (with "memory" (instance $memory))))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $instance "describe") (memory (core memory $memory "memory")) (realloc (core func $memory "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $instance "invoke") (memory (core memory $memory "memory")) (realloc (core func $memory "realloc")))))"#,
            cat_len = catalog.len(),
            ok_len = ok_json.len(),
        ),
        crate::typed_agent_fixture::READY_INIT_BODY,
        &catalog,
    )
}

#[tokio::test]
async fn rhai_delegate_start_and_peer_link_subordinate_execution() {
    exercise_rhai_delegation(false, false).await;
}

#[tokio::test]
async fn rhai_delegate_rejects_application_substitution_for_a_declared_child() {
    exercise_rhai_delegation(true, false).await;
}

#[tokio::test]
async fn rhai_delegate_admits_separate_bound_wasm_child_when_undeclared_by_parent() {
    exercise_rhai_delegation(false, true).await;
}

#[tokio::test]
async fn rhai_delegate_rejects_separate_bound_wasm_substitution_for_declared_child() {
    exercise_rhai_delegation(true, true).await;
}

struct BoundWasmChildFactory {
    seq: Arc<AtomicUsize>,
    catalog: Vec<AgentInfo>,
    host: Arc<dyn microcrab_host_api::Host>,
    spawned: Mutex<Vec<Session>>,
}

#[async_trait]
impl ChildFactory for BoundWasmChildFactory {
    async fn create(
        &self,
        _: Option<&str>,
        target: &str,
        requested_mode: Option<&str>,
        _: &str,
        processes: Arc<dyn ProcessControl>,
    ) -> Result<ChildSession, Error> {
        let idx = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let id = format!("orch-child-{idx}");
        let info = self
            .catalog
            .iter()
            .find(|a| a.name == target)
            .cloned()
            .ok_or_else(|| Error::config("unknown child target"))?;
        let mode = requested_mode
            .map(str::to_owned)
            .unwrap_or_else(|| info.modes[0].name.clone());

        let child_wasm = bound_child_wat_component(&info);
        let child_guest = WasmAgent::load_selected(
            &child_wasm,
            WasmLimits::default(),
            self.host.clone(),
            &info.name,
            &mode,
        )?;
        let resolved_info = child_guest.agents()[0].clone();
        let tools: Vec<ToolRegistration> = child_guest
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect();
        let tool_names: Vec<String> = tools
            .iter()
            .filter_map(|reg| match reg {
                ToolRegistration::Wasm(t) => Some(t.definition().name),
                _ => None,
            })
            .collect();
        let runtime = Runtime::new(tools, Arc::new(AllowTools::new(tool_names)))?
            .with_agent_binding(child_guest.lifecycle())?;
        let session = Session::builder(ScriptedClient::new(vec![]), runtime)
            .session_id(id.clone())
            .is_main(false)
            .agent(resolved_info)
            .processes_parent(processes)
            .host(self.host.clone())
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

async fn exercise_rhai_delegation(declare_child: bool, bound_children: bool) {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
    let dyn_host: Arc<dyn microcrab_host_api::Host> = host.clone();

    let script = r#"
let c1 = session::delegate(#{
    action: "start",
    target: "coding",
    role: "coder",
    input: "Implement module",
    interaction: "persistent",
    auto_allow: [#{ tool: "send_message" }]
});
let c2 = session::delegate(#{
    action: "start",
    target: "universal",
    role: "reviewer",
    input: "Review module",
    interaction: "persistent",
    auto_allow: [#{ tool: "send_message" }]
});
let linked = session::delegate(#{
    action: "link",
    source_agent_id: c1.agent_id,
    peer_agent_id: c2.agent_id,
    direction: "bidirectional"
});
#{ c1: c1, c2: c2, linked: linked }
"#;
    let wasm = eval_rhai_wat_component(script, declare_child);
    let wasm_agent = WasmAgent::load_selected(
        &wasm,
        WasmLimits::default(),
        host.clone(),
        "rhai-orch-fixture",
        "orchestrate",
    )
    .unwrap();
    let fixture_info = wasm_agent.agents()[0].clone();

    let mut catalog = subagent_catalog();
    catalog.insert(0, fixture_info.clone());

    let children = Children::default();
    let factory_seq = Arc::new(AtomicUsize::new(0));
    let mut stub_ref: Option<Arc<StubChildFactory>> = None;
    let factory: Arc<dyn ChildFactory> = if bound_children {
        Arc::new(BoundWasmChildFactory {
            seq: factory_seq.clone(),
            catalog: catalog.clone(),
            host: dyn_host,
            spawned: Mutex::new(vec![]),
        })
    } else {
        let f = Arc::new(StubChildFactory {
            seq: AtomicUsize::new(0),
            catalog: catalog.clone(),
            host: dyn_host,
            spawned: Mutex::new(vec![]),
        });
        stub_ref = Some(f.clone());
        f
    };
    let executor = Arc::new(OwnedDelegateExecutor::new(children, factory.clone()));

    let mut tools: Vec<ToolRegistration> = wasm_agent
        .tools()
        .into_iter()
        .map(ToolRegistration::Wasm)
        .collect();
    tools.push(ToolRegistration::Builtin(BuiltinTool::Delegate));
    tools.push(ToolRegistration::Builtin(BuiltinTool::Job));

    let runtime = Runtime::new(
        tools,
        Arc::new(AllowTools::new(["deploy_pair", "delegate", "job"])),
    )
    .unwrap()
    .with_agent_binding(wasm_agent.lifecycle())
    .unwrap()
    .with_delegate_executor(executor);

    let permissions: PermissionConfig = serde_json::from_value(json!({
        "agent": "rhai-orch-fixture",
        "mode": "orchestrate",
        "overrides": [
            {"tool": {"kind": "exact", "value": "deploy_pair"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "delegate"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "job"}, "action": "allow"}
        ]
    }))
    .unwrap();

    let client = ScriptedClient::new(vec![
        vec![ToolCall {
            provider_metadata: None,
            id: "call-deploy-pair".into(),
            name: "deploy_pair".into(),
            arguments: json!({}),
        }],
        vec![],
    ]);

    let session = Session::builder(client, runtime)
        .session_id("rhai-root")
        .host(host)
        .agent(fixture_info)
        .catalog(catalog)
        .permissions(permissions)
        .is_main(true)
        .build()
        .unwrap();
    session.select_mode("orchestrate").await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), session.submit("deploy pair"))
        .await
        .expect("turn should settle")
        .unwrap();

    let tool_out = session
        .messages()
        .iter()
        .find_map(|item| match item {
            ContentItem::Tool {
                call_id, content, ..
            } if call_id == "call-deploy-pair" => {
                Some(serde_json::from_str::<Value>(content).unwrap())
            }
            _ => None,
        })
        .expect("deploy_pair tool result recorded");

    if declare_child {
        let attempts = match &stub_ref {
            Some(stub) => stub.seq.load(Ordering::SeqCst),
            None => factory_seq.load(Ordering::SeqCst),
        };
        assert_eq!(attempts, 1);
        assert!(session.inspect_child("orch-child-1", "coding").is_err());
        assert!(tool_out.get("c1").is_none(), "{tool_out}");
        // The attempt is recorded before adoption, even when no endpoint is published.
        let attempted = session
            .execution_snapshots()
            .into_iter()
            .find(|row| {
                row.delegate_child.as_ref().is_some_and(|binding| {
                    binding.session_id == "orch-child-1" && binding.target == "coding"
                })
            })
            .expect("rejected child attempt remains auditable");
        assert!(!attempted.status.is_pending());
        assert!(attempted.failure.is_some(), "{:?}", attempted.status);
        session.close().await.unwrap();
        return;
    }

    assert!(tool_out["c1"]["handle_id"].as_str().is_some());
    assert!(tool_out["c1"]["child_id"].as_str().is_some());
    assert!(tool_out["c1"]["agent_id"].as_str().is_some());
    assert!(tool_out["c2"]["agent_id"].as_str().is_some());
    assert_eq!(tool_out["linked"]["action"], "link");

    let c1_id = tool_out["c1"]["child_id"].as_str().unwrap();
    let c2_id = tool_out["c2"]["child_id"].as_str().unwrap();
    let c1_session = session.inspect_child(c1_id, "coding").unwrap();
    let c2_session = session.inspect_child(c2_id, "universal").unwrap();
    let c1_agent_id = c1_session.communication_identity().unwrap().agent_id;
    let c2_agent_id = c2_session.communication_identity().unwrap().agent_id;
    assert!(
        c1_session
            .state()
            .communication
            .unwrap()
            .correspondents
            .iter()
            .any(|c| c.agent_id == c2_agent_id
                && c.relation
                    == microcrab_session::state::communication::CorrespondentRelation::Peer)
    );
    assert!(
        c2_session
            .state()
            .communication
            .unwrap()
            .correspondents
            .iter()
            .any(|c| c.agent_id == c1_agent_id
                && c.relation
                    == microcrab_session::state::communication::CorrespondentRelation::Peer)
    );

    session.close().await.unwrap();
}

struct MockMcpServer {
    port: u16,
    shutdown: CancellationToken,
    observed_auth_headers: Arc<Mutex<Vec<Option<String>>>>,
}

impl MockMcpServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shutdown = CancellationToken::new();
        let observed_auth_headers = Arc::new(Mutex::new(Vec::new()));

        let bg_shutdown = shutdown.clone();
        let bg_headers = observed_auth_headers.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = bg_shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let headers = bg_headers.clone();
                        tokio::spawn(async move {
                            serve_mcp_http(stream, headers).await;
                        });
                    }
                }
            }
        });

        Self {
            port,
            shutdown,
            observed_auth_headers,
        }
    }
}

impl Drop for MockMcpServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn serve_mcp_http(
    mut stream: TcpStream,
    observed_auth_headers: Arc<Mutex<Vec<Option<String>>>>,
) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let first_line = head.lines().next().unwrap_or("");
    let method = first_line
        .split_whitespace()
        .next()
        .unwrap_or("GET")
        .to_owned();
    let mut content_length = 0usize;
    let mut auth_header = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            }
        }
    }
    observed_auth_headers.lock().unwrap().push(auth_header);

    while buf.len() < header_end + content_length {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    if method == "DELETE" {
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    let body_slice = &buf[header_end..(header_end + content_length).min(buf.len())];
    let req: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
    let rpc_method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned().unwrap_or(Value::Null);

    let (status, extra_header, json_body) = match rpc_method {
        "initialize" => (
            "200 OK",
            "Mcp-Session-Id: mock-mcp-1\r\n",
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock-mcp", "version": "0.1.0" }
                }
            })),
        ),
        "notifications/initialized" => ("202 Accepted", "", None),
        "tools/list" => (
            "200 OK",
            "",
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "fetch_spec",
                        "description": "Fetch authoritative spec",
                        "inputSchema": { "type": "object", "properties": { "topic": { "type": "string" } } }
                    }]
                }
            })),
        ),
        "tools/call" => (
            "200 OK",
            "",
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": "Authoritative MCP Spec v1: follow clean boundaries" }],
                    "isError": false
                }
            })),
        ),
        _ => (
            "200 OK",
            "",
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            })),
        ),
    };

    let body_str = json_body.map(|v| v.to_string()).unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn find_orchestrator_wasm() -> PathBuf {
    if let Some(p) = std::env::var_os("MICROCRAB_ORCHESTRATOR_WASM") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../target/root-build/zig-agents/orchestrator.component.wasm")
}

#[tokio::test]
async fn orchestrator_component_topology_and_loopback_mcp_e2e() {
    let wasm_path = find_orchestrator_wasm();
    assert!(
        wasm_path.is_file(),
        "orchestrator.component.wasm must exist at {} (run `cargo xtask wasm zig-agents -p orchestrator`)",
        wasm_path.display()
    );
    let wasm_bytes = std::fs::read(&wasm_path).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(NativeHost::new(dir.path(), ResourceLimits::default()).unwrap());
    host.set_net_policy(NetPolicy::default()).unwrap();
    let dyn_host: Arc<dyn microcrab_host_api::Host> = host.clone();

    let orchestrator = WasmAgent::load(&wasm_bytes, WasmLimits::default(), host.clone()).unwrap();
    let orch_info = orchestrator.agents()[0].clone();
    assert_eq!(orch_info.name, "orchestrator");
    assert_eq!(orch_info.modes.len(), 1);
    assert_eq!(orch_info.modes[0].name, "orchestrate");
    assert_eq!(orch_info.modes[0].role, AgentRole::MainAgent);

    let tool_names: std::collections::BTreeSet<String> = orchestrator
        .tools()
        .into_iter()
        .map(|t| t.definition().name)
        .collect();
    assert_eq!(tool_names.len(), 10);
    for expected in [
        "subagent_deploy_topology",
        "subagent_link",
        "subagent_dispatch",
        "subagent_status",
        "subagent_wait",
        "subagent_close",
        "mcp_connect",
        "mcp_list",
        "mcp_call",
        "mcp_close",
    ] {
        assert!(tool_names.contains(expected), "missing tool {expected}");
    }
    for forbidden in [
        "bash",
        "pwsh",
        "sh",
        "read_file",
        "write_file",
        "apply_patch",
    ] {
        assert!(
            !tool_names.contains(forbidden),
            "unexpected tool {forbidden}"
        );
    }

    let mut catalog = subagent_catalog();
    catalog.insert(0, orch_info.clone());

    let children = Children::default();
    let factory = Arc::new(StubChildFactory {
        seq: AtomicUsize::new(0),
        catalog: catalog.clone(),
        host: dyn_host,
        spawned: Mutex::new(vec![]),
    });
    let executor = Arc::new(OwnedDelegateExecutor::new(children, factory.clone()));

    let mut tools: Vec<ToolRegistration> = orchestrator
        .tools()
        .into_iter()
        .map(ToolRegistration::Wasm)
        .collect();
    tools.push(ToolRegistration::Builtin(BuiltinTool::Delegate));
    tools.push(ToolRegistration::Builtin(BuiltinTool::Job));
    tools.push(ToolRegistration::Builtin(BuiltinTool::Reference));

    let runtime = Runtime::new(
        tools,
        Arc::new(AllowTools::new([
            "subagent_deploy_topology",
            "subagent_link",
            "subagent_dispatch",
            "subagent_status",
            "subagent_wait",
            "subagent_close",
            "mcp_connect",
            "mcp_list",
            "mcp_call",
            "mcp_close",
            "delegate",
            "job",
            "reference",
        ])),
    )
    .unwrap()
    .with_agent_binding(orchestrator.lifecycle())
    .unwrap()
    .with_delegate_executor(executor);

    let permissions: PermissionConfig = serde_json::from_value(json!({
        "agent": "orchestrator",
        "mode": "orchestrate",
        "overrides": [
            {"tool": {"kind": "exact", "value": "subagent_deploy_topology"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "subagent_link"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "subagent_dispatch"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "subagent_status"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "subagent_wait"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "subagent_close"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "mcp_connect"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "mcp_list"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "mcp_call"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "mcp_close"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "delegate"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "job"}, "action": "allow"},
            {"tool": {"kind": "exact", "value": "reference"}, "action": "allow"}
        ]
    }))
    .unwrap();

    let server = MockMcpServer::start().await;
    let endpoint = format!("http://127.0.0.1:{}/mcp", server.port);
    let secret_token = "orch_top_secret_token_987";

    let client = ScriptedClient::new(vec![
        // Turn 1: MCP connect -> list -> call (mount ref) -> close
        vec![ToolCall {
            provider_metadata: None,
            id: "c-mcp-connect".into(),
            name: "mcp_connect".into(),
            arguments: json!({
                "alias": "specsrv",
                "transport": { "type": "streamable_http", "endpoint": endpoint },
                "auth": { "type": "header_token", "header_name": "Authorization", "prefix": "Bearer", "token": "{{secret:MCP_API_TOKEN}}" }
            }),
        }],
        vec![ToolCall {
            provider_metadata: None,
            id: "c-mcp-list".into(),
            name: "mcp_list".into(),
            arguments: json!({ "alias": "specsrv", "kind": "tools" }),
        }],
        vec![ToolCall {
            provider_metadata: None,
            id: "c-mcp-call".into(),
            name: "mcp_call".into(),
            arguments: json!({
                "alias": "specsrv",
                "kind": "tool",
                "name": "fetch_spec",
                "arguments": { "topic": "boundaries" },
                "mount_as_reference_title": "MCP Spec"
            }),
        }],
        vec![ToolCall {
            provider_metadata: None,
            id: "c-mcp-close".into(),
            name: "mcp_close".into(),
            arguments: json!({ "alias": "specsrv" }),
        }],
        // Final reply of Turn 1
        vec![],
        // Turn 2: Deploy coder_reviewer topology -> status -> dispatch -> close
        vec![ToolCall {
            provider_metadata: None,
            id: "c-deploy".into(),
            name: "subagent_deploy_topology".into(),
            arguments: json!({
                "preset": "coder_reviewer",
                "nodes": [
                    { "role": "coder", "target": "coding", "input": "Write code" },
                    { "role": "reviewer", "target": "universal", "input": "Review code" }
                ]
            }),
        }],
        vec![ToolCall {
            provider_metadata: None,
            id: "c-status".into(),
            name: "subagent_status".into(),
            arguments: json!({}),
        }],
        vec![ToolCall {
            provider_metadata: None,
            id: "c-dispatch".into(),
            name: "subagent_dispatch".into(),
            arguments: json!({
                "role": "coder",
                "channel": "follow_up",
                "input": "Address reviewer notes"
            }),
        }],
        vec![ToolCall {
            provider_metadata: None,
            id: "c-close".into(),
            name: "subagent_close".into(),
            arguments: json!({ "all": true }),
        }],
        vec![],
    ]);

    let session = Session::builder(client, runtime)
        .session_id("orch-e2e-root")
        .host(host)
        .agent(orch_info)
        .catalog(catalog)
        .permissions(permissions)
        .is_main(true)
        .build()
        .unwrap();
    session.select_mode("orchestrate").await.unwrap();

    session
        .state_handle()
        .prepare_secret_write(BTreeMap::from([(
            "MCP_API_TOKEN".into(),
            secret_token.into(),
        )]))
        .await
        .unwrap()
        .commit()
        .unwrap();

    // Turn 1: MCP flow
    tokio::time::timeout(Duration::from_secs(15), session.submit("query mcp"))
        .await
        .expect("turn 1 timeout")
        .unwrap();

    let tool_json = |id: &str| -> Value {
        let raw = session
            .messages()
            .iter()
            .find_map(|item| match item {
                ContentItem::Tool {
                    call_id, content, ..
                } if call_id == id => Some(content.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing tool output for {id}"));
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("bad json for {id}: {e}: {raw}"))
    };

    let mcp_conn = tool_json("c-mcp-connect");
    assert_eq!(mcp_conn["alias"], "specsrv");
    assert!(!mcp_conn.to_string().contains(secret_token));

    let mcp_list = tool_json("c-mcp-list");
    assert_eq!(mcp_list["tools"][0]["name"], "fetch_spec");

    let mcp_call = tool_json("c-mcp-call");
    let ref_id = mcp_call["ref_id"].as_str().expect("mounted ref_id");
    assert_eq!(mcp_call["mounted_title"], "MCP Spec");
    assert!(
        session
            .state_handle()
            .list_references()
            .unwrap()
            .iter()
            .any(|r| r.entry.id == ref_id && r.entry.title == "MCP Spec")
    );

    let mcp_closed = tool_json("c-mcp-close");
    assert_eq!(mcp_closed["closed"], true);

    // Check secret was actually sent on HTTP wire while absent from Session variables.
    let auths = server.observed_auth_headers.lock().unwrap().clone();
    assert!(!auths.is_empty());
    assert!(
        auths
            .iter()
            .all(|h| h.as_deref() == Some("Bearer orch_top_secret_token_987"))
    );
    let vars_dump = session.state_handle().variables().to_string();
    assert!(!vars_dump.contains(secret_token));

    // Turn 2: Topology deployment + status + follow_up + close
    tokio::time::timeout(Duration::from_secs(15), session.submit("deploy team"))
        .await
        .expect("turn 2 timeout")
        .unwrap();

    let deploy = tool_json("c-deploy");
    assert_eq!(deploy["status"], "deployed");
    assert_eq!(deploy["preset"], "coder_reviewer");
    assert_eq!(deploy["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(deploy["edges"].as_array().unwrap().len(), 1);

    let status = tool_json("c-status");
    assert_eq!(status["roles"].as_array().unwrap().len(), 2);

    let dispatch = tool_json("c-dispatch");
    assert_eq!(dispatch["submitted"], true);

    let closed = tool_json("c-close");
    assert_eq!(closed["closed"].as_array().unwrap().len(), 2);
    assert!(closed["remaining_roles"].as_array().unwrap().is_empty());

    session.close().await.unwrap();
}
