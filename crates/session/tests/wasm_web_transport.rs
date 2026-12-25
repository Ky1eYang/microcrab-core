//! Shipped component linking and v0.4.0 `host/net@0.2.0` end-to-end Browser checks.
#![cfg(feature = "wasm")]

use microcrab_session::runtime::wasm::{WasmAgent, WasmLimits};
use std::sync::Arc;

/// Optional artifact gate. It discovers all three shipped guests against the
/// same Host without dialing anything or requiring registration metadata.
#[test]
#[ignore = "set MICROCRAB_BROWSER_WASM, MICROCRAB_CODING_WASM and MICROCRAB_UNIVERSAL_WASM to staged guest bytes"]
fn delivered_components_link_through_the_canonical_loader() {
    let temp = tempfile::tempdir().unwrap();
    let host =
        Arc::new(microcrab_host_native::NativeHost::new(temp.path(), Default::default()).unwrap());
    let load = |variable: &str| {
        let path = std::env::var_os(variable).unwrap_or_else(|| panic!("set {variable}"));
        WasmAgent::load(
            &std::fs::read(path).unwrap(),
            WasmLimits::default(),
            host.clone(),
        )
        .unwrap()
    };
    let coding_bytes = std::fs::read(
        std::env::var_os("MICROCRAB_CODING_WASM").expect("set MICROCRAB_CODING_WASM"),
    )
    .unwrap();
    let coding = WasmAgent::load_selected(
        &coding_bytes,
        WasmLimits::default(),
        host.clone(),
        "coding",
        "build",
    )
    .unwrap();
    assert!(!coding.agents().is_empty());
    assert!(!coding.tools().is_empty());
    let universal = load("MICROCRAB_UNIVERSAL_WASM");
    assert!(!universal.agents().is_empty());
    assert!(!universal.tools().is_empty());
    let browser_bytes = std::fs::read(
        std::env::var_os("MICROCRAB_BROWSER_WASM").expect("set MICROCRAB_BROWSER_WASM"),
    )
    .unwrap();
    let load_browser = |mode: &str| {
        WasmAgent::load_selected(
            &browser_bytes,
            WasmLimits::default(),
            host.clone(),
            "browser-use",
            mode,
        )
        .unwrap()
    };
    let agent = load_browser("observe");
    let names = agent
        .tools()
        .into_iter()
        .map(|tool| tool.definition().name)
        .collect::<std::collections::BTreeSet<_>>();
    // Both modes publish one exact catalog. Only the policy varies by mode.
    let interaction = load_browser("interaction");
    assert_eq!(agent.agents()[0].tools, interaction.agents()[0].tools);
    assert_eq!(agent.agents()[0].modes, interaction.agents()[0].modes);
    assert_eq!(agent.agents()[0].name, "browser-use");
    assert_eq!(
        agent.agents()[0]
            .modes
            .iter()
            .map(|mode| mode.name.as_str())
            .collect::<Vec<_>>(),
        ["observe", "interaction"],
    );
    let expected = [
        "connect",
        "status",
        "list_pages",
        "snapshot",
        "click",
        "type_text",
        "navigate",
        "screenshot",
        "press_key",
        "new_tab",
        "select_tab",
        "history_navigation",
        "close_tab",
        "scroll",
        "find",
        "set_checked",
        "select_option",
        "wait_for",
        "webmcp_list",
        "webmcp_invoke",
        "configure_connection",
        "read_network_detail",
        "execute_js",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(names, expected);
    use microcrab_permission::{
        Action, PermissionConfig, PolicySnapshot, compile, evaluate_compiled,
    };
    use serde_json::json;
    for mode in &agent.agents()[0].modes {
        let snapshot = PolicySnapshot {
            revision: 0,
            config: PermissionConfig {
                agent: agent.agents()[0].name.clone(),
                mode: mode.name.clone(),
                defaults: mode.permissions.clone(),
                ..Default::default()
            },
        };
        let script = compile(&snapshot, "execute_js").unwrap();
        for (args, interaction_action) in [
            (json!({}), Action::Allow),
            (json!({"world":"isolated"}), Action::Allow),
            (json!({"world":"main"}), Action::Ask),
        ] {
            assert_eq!(
                evaluate_compiled(&script, &args).unwrap(),
                if mode.name == "observe" {
                    Action::Deny
                } else {
                    interaction_action
                }
            );
        }
        if mode.name == "observe" {
            for name in [
                "connect",
                "screenshot",
                "configure_connection",
                "read_network_detail",
            ] {
                assert_eq!(
                    evaluate_compiled(&compile(&snapshot, name).unwrap(), &json!({})).unwrap(),
                    Action::Allow
                );
            }
        }
    }
}

mod browser_net02 {
    use super::net_test_server::{MockCdpServer, Ready};
    use microcrab_host_api::{NetPolicy, NetRule};
    use microcrab_host_native::{NativeHost, ResourceLimits};
    use microcrab_session::{
        Auditor, Client, Session, VariableView,
        context::{Content, ContentItem},
        policy::{PermissionConfig, SessionPermission},
        runtime::{
            BuiltinTool, Runtime, ToolRegistration,
            execution::{ExecutionId, ExecutionStatus},
            tool::AllowTools,
            wasm::{WasmAgent, WasmLimits},
        },
    };
    use serde_json::{Value, json};
    use std::{sync::Arc, time::Duration};
    use tokio_util::sync::CancellationToken;

    const TEST_TIMEOUT: Duration = Duration::from_secs(15);

    #[derive(Default)]
    struct Model(std::sync::Mutex<Option<microcrab_protocol::ToolCall>>);

    #[async_trait::async_trait]
    impl Client for Model {
        async fn complete(
            &self,
            _: &Content,
            _: &dyn Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<microcrab_protocol::Response, microcrab_generate_transport::Error> {
            Ok(microcrab_protocol::Response {
                provider_metadata: None,
                content: "done".into(),
                tool_calls: self.0.lock().unwrap().take().into_iter().collect(),
                usage: Default::default(),
            })
        }
    }

    async fn invoke(
        session: &Session,
        model: &Model,
        call_id: &str,
        name: &str,
        arguments: Value,
    ) -> Value {
        *model.0.lock().unwrap() = Some(microcrab_protocol::ToolCall {
            provider_metadata: None,
            id: call_id.into(),
            name: name.into(),
            arguments,
        });
        tokio::time::timeout(TEST_TIMEOUT, session.submit(call_id))
            .await
            .unwrap_or_else(|_| panic!("{call_id} did not settle"))
            .unwrap_or_else(|error| panic!("{call_id} did not submit: {error:#}"));
        let output = session
            .messages()
            .into_iter()
            .find_map(|item| match item {
                ContentItem::Tool {
                    call_id: id,
                    content,
                    ..
                } if id == call_id => Some(content),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing tool output for {call_id}"));
        serde_json::from_str(&output).unwrap_or_else(|error| {
            panic!("invalid JSON from {call_id}: {error}; output: {output}")
        })
    }

    #[tokio::test]
    #[ignore = "set MICROCRAB_BROWSER_WASM to the composed Browser Component"]
    async fn browser_net02_end_to_end() {
        let path = std::env::var_os("MICROCRAB_BROWSER_WASM").expect("set MICROCRAB_BROWSER_WASM");
        let bytes =
            std::fs::read(&path).unwrap_or_else(|error| panic!("cannot read {path:?}: {error}"));

        let server = MockCdpServer::start().await;
        let port = server.port;
        let unauthorized_port = if port == u16::MAX { port - 1 } else { port + 1 };

        let temp = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHost::new(temp.path(), ResourceLimits::default()).unwrap());
        host.set_net_policy(NetPolicy {
            disabled: false,
            allow_listen: false,
            allow_udp: false,
            allow_outbound: vec![NetRule::parse(&format!("127.0.0.1:{port}")).unwrap()],
            allow_bind: Vec::new(),
        })
        .unwrap();

        let agent = WasmAgent::load_selected(
            &bytes,
            WasmLimits::default(),
            host.clone(),
            "browser-use",
            "observe",
        )
        .unwrap_or_else(|error| panic!("Browser Component did not link: {error:?}"));

        let permission = Arc::new(AllowTools::new([
            "connect",
            "status",
            "list_pages",
            "screenshot",
            "configure_connection",
            "job",
        ]));
        let runtime = Runtime::new(
            agent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .chain([ToolRegistration::Builtin(BuiltinTool::Job)])
                .collect(),
            permission.clone(),
        )
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
        let model = Arc::new(Model::default());
        let session = Session::builder_arc(model.clone(), runtime)
            .session_id("browser-net02-session")
            .host(host.clone())
            .agent(agent.agents()[0].clone())
            .permissions(PermissionConfig {
                overrides: SessionPermission::initial_overrides(permission.as_ref()),
                ..Default::default()
            })
            .build()
            .unwrap();
        session.select_mode("observe").await.unwrap();

        // 1. Unauthorized port must be denied by Host NetPolicy before dialing.
        let denied = invoke(
            &session,
            &model,
            "denied-connect",
            "connect",
            json!({"endpoint": format!("http://127.0.0.1:{unauthorized_port}")}),
        )
        .await;
        assert_eq!(
            denied["diagnostic"]["code"], "permission_denied",
            "expected NetPolicy denial: {denied}"
        );
        assert_eq!(denied["diagnostic"]["layer"], "host", "{denied}");

        // 2. Discovery URL returning a different authority must be rejected by Browser.
        let mismatch = invoke(
            &session,
            &model,
            "mismatch-connect",
            "connect",
            json!({"endpoint": format!("http://127.0.0.1:{port}/exact/../mismatch?signature=%2f&query=雪")}),
        )
        .await;
        assert!(
            mismatch["failure"].is_object() && mismatch["failure"]["code"] != "transport_failure",
            "expected authority mismatch rejection (not transport_failure): {mismatch}"
        );

        // 3. Valid HTTP /json/version discovery -> WS upgrade -> Browser.getVersion -> StreamJob.
        let first = invoke(
            &session,
            &model,
            "first-connect",
            "connect",
            json!({"endpoint": format!("http://127.0.0.1:{port}")}),
        )
        .await;
        assert_eq!(first["tool"], "connect", "{first}");
        assert_eq!(first["status"], "running", "{first}");
        let initial = first["initial"]["chunks"][0]["content"]
            .as_str()
            .unwrap_or_else(|| panic!("missing initial chunk: {first}"));
        let ready: Ready<'_> = serde_json::from_str(initial).unwrap();
        assert_eq!(ready.status, "connected", "{first}");
        let first_conn = ready.connect_id.to_owned();
        let first_job = first["id"].as_str().unwrap().to_owned();
        let first_exec = ExecutionId(first["execution_id"].as_u64().unwrap());

        let duplicate = invoke(
            &session,
            &model,
            "duplicate-connect",
            "connect",
            json!({"endpoint": format!("http://127.0.0.1:{port}")}),
        )
        .await;
        assert_eq!(duplicate["failure"]["code"], "denied", "{duplicate}");

        // 4. Foreground status + list_pages succeed concurrently while StreamJob is open.
        let status = invoke(
            &session,
            &model,
            "check-status",
            "status",
            json!({"connect_id": &first_conn}),
        )
        .await;
        assert_eq!(status["status"], "connected", "{status}");

        let pages = invoke(
            &session,
            &model,
            "check-pages",
            "list_pages",
            json!({"connect_id": &first_conn}),
        )
        .await;
        let pages_str = pages.to_string();
        assert!(
            pages_str.contains("Mock Tab"),
            "expected Mock Tab in list_pages: {pages}"
        );
        let capture = invoke(
            &session,
            &model,
            "enable-network",
            "configure_connection",
            json!({
                "connect_id": &first_conn,
                "page_ref": pages["pages"][0]["ref"],
                "network_enabled": true,
                "url_prefix": format!("http://127.0.0.1:{port}/")
            }),
        )
        .await;
        assert_eq!(capture["network"], "enabled", "{capture}");

        let registry = session.executions();
        let mut changes = registry.subscribe();
        server.emit_network_event();
        tokio::time::timeout(TEST_TIMEOUT, async {
            loop {
                let page = registry.read(first_exec, 0, 8192).unwrap();
                if page.chunks.iter().any(|chunk| {
                    chunk.channel.as_deref() == Some("network")
                        && chunk.content.contains("request_finished")
                }) {
                    break;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("idle Browser produced no network summary");

        let late = invoke(
            &session,
            &model,
            "list-after-soft-wait",
            "list_pages",
            json!({"connect_id": &first_conn}),
        )
        .await;
        assert_eq!(late["pages"][0]["title"], "Mock Tab", "{late}");

        // 5. Cancel the StreamJob and verify the server sees socket close, then reconnect.
        let cancel = invoke(
            &session,
            &model,
            "cancel-job",
            "job",
            json!({"action": "cancel", "id": &first_job}),
        )
        .await;
        assert!(
            matches!(cancel["status"].as_str(), Some("cancelled" | "cancelling")),
            "{cancel}"
        );
        server.wait_first_ws_closed(TEST_TIMEOUT).await;

        let settled = tokio::time::timeout(TEST_TIMEOUT, async {
            loop {
                let row = registry.get(first_exec).unwrap();
                if !row.status.is_pending() {
                    break row;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("StreamJob did not settle after cancel");
        assert_eq!(settled.status, ExecutionStatus::Cancelled, "{settled:?}");

        let _ = invoke(
            &session,
            &model,
            "release-job",
            "job",
            json!({"action": "release", "id": &first_job}),
        )
        .await;

        let second = invoke(
            &session,
            &model,
            "second-connect",
            "connect",
            json!({"endpoint": format!("http://127.0.0.1:{port}")}),
        )
        .await;
        assert_eq!(second["status"], "running", "{second}");
        let second_init = second["initial"]["chunks"][0]["content"].as_str().unwrap();
        let second_ready: Ready<'_> = serde_json::from_str(second_init).unwrap();
        assert_ne!(second_ready.connect_id, first_conn);

        tokio::time::timeout(TEST_TIMEOUT, session.close())
            .await
            .expect("Session close did not settle")
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "set MICROCRAB_BROWSER_WASM to the composed Browser Component"]
    async fn browser_screenshot_wire_limit_preserves_guest_error_and_allows_reconnect() {
        let path = std::env::var_os("MICROCRAB_BROWSER_WASM").expect("set MICROCRAB_BROWSER_WASM");
        let bytes =
            std::fs::read(&path).unwrap_or_else(|error| panic!("cannot read {path:?}: {error}"));

        let server = MockCdpServer::start().await;
        let port = server.port;

        let temp = tempfile::tempdir().unwrap();
        let host = Arc::new(NativeHost::new(temp.path(), ResourceLimits::default()).unwrap());
        host.set_net_policy(NetPolicy {
            disabled: false,
            allow_listen: false,
            allow_udp: false,
            allow_outbound: vec![NetRule::parse(&format!("127.0.0.1:{port}")).unwrap()],
            allow_bind: Vec::new(),
        })
        .unwrap();

        let agent = WasmAgent::load_selected(
            &bytes,
            WasmLimits::default(),
            host.clone(),
            "browser-use",
            "observe",
        )
        .unwrap_or_else(|error| panic!("Browser Component did not link: {error:?}"));

        let permission = Arc::new(AllowTools::new([
            "connect",
            "status",
            "list_pages",
            "screenshot",
            "job",
        ]));
        let runtime = Runtime::new(
            agent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .chain([ToolRegistration::Builtin(BuiltinTool::Job)])
                .collect(),
            permission.clone(),
        )
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
        let model = Arc::new(Model::default());
        let session = Session::builder_arc(model.clone(), runtime)
            .session_id("browser-wire-limit-session")
            .host(host.clone())
            .agent(agent.agents()[0].clone())
            .permissions(PermissionConfig {
                overrides: SessionPermission::initial_overrides(permission.as_ref()),
                ..Default::default()
            })
            .build()
            .unwrap();
        session.select_mode("observe").await.unwrap();

        let first = invoke(
            &session,
            &model,
            "first-connect",
            "connect",
            json!({"endpoint": format!("http://127.0.0.1:{port}")}),
        )
        .await;
        let initial = first["initial"]["chunks"][0]["content"].as_str().unwrap();
        let ready: Ready<'_> = serde_json::from_str(initial).unwrap();
        let first_conn = ready.connect_id.to_owned();

        let pages = invoke(
            &session,
            &model,
            "list-pages",
            "list_pages",
            json!({"connect_id": &first_conn}),
        )
        .await;
        let page_ref = pages["pages"][0]["ref"].as_str().unwrap().to_owned();

        let oversized = invoke(
            &session,
            &model,
            "oversized-shot",
            "screenshot",
            json!({"connect_id": &first_conn, "page_ref": &page_ref}),
        )
        .await;
        assert_eq!(
            oversized["failure"]["code"], "screenshot_wire_limit",
            "expected screenshot_wire_limit rather than host diagnostic: {oversized}"
        );

        let status = invoke(
            &session,
            &model,
            "status-after-wire-limit",
            "status",
            json!({"connect_id": &first_conn}),
        )
        .await;
        assert_eq!(status["failure"]["code"], "stale_connection", "{status}");

        let second = invoke(
            &session,
            &model,
            "second-connect",
            "connect",
            json!({"endpoint": format!("http://127.0.0.1:{port}")}),
        )
        .await;
        assert_eq!(second["status"], "running", "{second}");
        let second_init = second["initial"]["chunks"][0]["content"].as_str().unwrap();
        let second_ready: Ready<'_> = serde_json::from_str(second_init).unwrap();
        assert_ne!(second_ready.connect_id, first_conn);

        tokio::time::timeout(TEST_TIMEOUT, session.close())
            .await
            .expect("Session close did not settle")
            .unwrap();
    }
}

mod net_test_server {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use tokio_util::sync::CancellationToken;

    #[derive(serde::Deserialize)]
    pub struct Ready<'a> {
        pub status: &'a str,
        pub connect_id: &'a str,
    }

    pub struct MockCdpServer {
        pub port: u16,
        first_ws_closed: CancellationToken,
        emit_network: Arc<tokio::sync::Notify>,
        shutdown: CancellationToken,
    }

    impl MockCdpServer {
        pub async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let first_ws_closed = CancellationToken::new();
            let emit_network = Arc::new(tokio::sync::Notify::new());
            let shutdown = CancellationToken::new();
            let ws_count = Arc::new(AtomicUsize::new(0));

            let bg_closed = first_ws_closed.clone();
            let bg_emit = emit_network.clone();
            let bg_shutdown = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = bg_shutdown.cancelled() => break,
                        res = listener.accept() => {
                            let Ok((stream, _)) = res else { break };
                            let closed = bg_closed.clone();
                            let count = ws_count.clone();
                            let emit = bg_emit.clone();
                            tokio::spawn(async move {
                                handle_conn(stream, port, count, closed, emit).await;
                            });
                        }
                    }
                }
            });

            Self {
                port,
                first_ws_closed,
                emit_network,
                shutdown,
            }
        }

        pub async fn wait_first_ws_closed(&self, timeout: Duration) {
            tokio::time::timeout(timeout, self.first_ws_closed.cancelled())
                .await
                .expect("mock CDP server never saw first WebSocket close");
        }

        pub fn emit_network_event(&self) {
            self.emit_network.notify_one();
        }
    }

    impl Drop for MockCdpServer {
        fn drop(&mut self) {
            self.shutdown.cancel();
        }
    }

    async fn handle_conn(
        mut stream: TcpStream,
        port: u16,
        ws_count: Arc<AtomicUsize>,
        first_ws_closed: CancellationToken,
        emit_network: Arc<tokio::sync::Notify>,
    ) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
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

        let req = String::from_utf8_lossy(&buf[..header_end]);
        let first_line = req.lines().next().unwrap_or("");
        let path = first_line.split_whitespace().nth(1).unwrap_or("/");

        let mut ws_key = None;
        for line in req.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("sec-websocket-key")
            {
                ws_key = Some(v.trim().to_owned());
            }
        }

        if let Some(key) = ws_key {
            let ws_index = ws_count.fetch_add(1, Ordering::Relaxed);
            let accept_src = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = STANDARD.encode(sha1_digest(accept_src.as_bytes()));
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(resp.as_bytes()).await.is_err() {
                if ws_index == 0 {
                    first_ws_closed.cancel();
                }
                return;
            }
            let mut ws_buf = buf[header_end..].to_vec();
            let mut sent_unsolicited = false;
            let mut delay_next_targets = false;
            loop {
                let frame = tokio::select! {
                    frame = read_client_frame(&mut stream, &mut ws_buf) => frame,
                    _ = emit_network.notified(), if ws_index == 0 => {
                        let response = json!({
                            "method": "Network.responseReceived",
                            "sessionId": "fixture-session",
                            "params": {
                                "requestId": "fixture-request",
                                "response": {
                                    "url": format!("http://127.0.0.1:{port}/fixture"),
                                    "mimeType": "application/json",
                                    "status": 200
                                }
                            }
                        });
                        let finished = json!({
                            "method": "Network.loadingFinished",
                            "sessionId": "fixture-session",
                            "params": {"requestId": "fixture-request"}
                        });
                        for event in [response, finished] {
                            if write_server_frame(&mut stream, 0x1, event.to_string().as_bytes()).await.is_err() {
                                first_ws_closed.cancel();
                                return;
                            }
                        }
                        delay_next_targets = true;
                        continue;
                    }
                };
                let Some((opcode, payload)) = frame else {
                    break;
                };
                if opcode == 0x8 {
                    let _ = write_server_frame(&mut stream, 0x8, &[]).await;
                    break;
                }
                if opcode == 0x9 {
                    let _ = write_server_frame(&mut stream, 0xA, &payload).await;
                    continue;
                }
                if opcode != 0x1 {
                    continue;
                }
                let Ok(val) = serde_json::from_slice::<Value>(&payload) else {
                    continue;
                };
                let id = val["id"].as_u64().unwrap_or(0);
                let method = val["method"].as_str().unwrap_or("");
                if method == "Target.getTargets" && delay_next_targets {
                    delay_next_targets = false;
                    tokio::time::sleep(Duration::from_millis(1_100)).await;
                }
                let reply = match method {
                    "Browser.getVersion" => json!({
                        "id": id,
                        "result": {"product": "MockBrowser/1.0", "protocolVersion": "1.3"}
                    }),
                    "Target.getTargets" => json!({
                        "id": id,
                        "result": {
                            "targetInfos": [{
                                "targetId": "target-page-1",
                                "type": "page",
                                "title": "Mock Tab",
                                "url": format!("http://127.0.0.1:{port}/app")
                            }]
                        }
                    }),
                    "Target.attachToTarget" => {
                        json!({"id": id, "result": {"sessionId": "fixture-session"}})
                    }
                    "Page.captureScreenshot" => json!({
                        "id": id,
                        "sessionId": val["sessionId"],
                        "result": {"data": "A".repeat(300 * 1024)}
                    }),
                    _ => json!({"id": id, "sessionId": val["sessionId"], "result": {}}),
                };
                if write_server_frame(&mut stream, 0x1, reply.to_string().as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if method == "Browser.getVersion" && !sent_unsolicited {
                    sent_unsolicited = true;
                    let ev = json!({
                        "method": "Target.targetCreated",
                        "params": {
                            "targetInfo": {
                                "targetId": "bg-1",
                                "type": "page",
                                "title": "Background",
                                "url": "about:blank"
                            }
                        }
                    });
                    let _ = write_server_frame(&mut stream, 0x1, ev.to_string().as_bytes()).await;
                }
            }
            if ws_index == 0 {
                first_ws_closed.cancel();
            }
            return;
        }

        let body = if path == "/exact/../mismatch?signature=%2f&query=%E9%9B%AA" {
            let wrong_port = if port == u16::MAX { port - 1 } else { port + 1 };
            format!(
                r#"{{"webSocketDebuggerUrl":"ws://127.0.0.1:{wrong_port}/devtools/browser/mock"}}"#
            )
        } else {
            format!(r#"{{"webSocketDebuggerUrl":"ws://127.0.0.1:{port}/devtools/browser/mock"}}"#)
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    }

    async fn read_client_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
        let mut tmp = [0u8; 4096];
        loop {
            if buf.len() >= 2 {
                let opcode = buf[0] & 0x0f;
                let masked = (buf[1] & 0x80) != 0;
                let len7 = (buf[1] & 0x7f) as usize;
                let mut pos = 2usize;
                let len = match len7 {
                    0..=125 => len7,
                    126 => {
                        if buf.len() < pos + 2 {
                            0
                        } else {
                            let v = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
                            pos += 2;
                            v
                        }
                    }
                    127 => {
                        if buf.len() < pos + 8 {
                            0
                        } else {
                            let v =
                                u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap()) as usize;
                            pos += 8;
                            v
                        }
                    }
                    _ => return None,
                };
                if len7 >= 126 && pos == 2 {
                    // need more header bytes
                } else {
                    let mask_len = if masked { 4 } else { 0 };
                    if buf.len() >= pos + mask_len + len {
                        let mask = if masked {
                            let m = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
                            pos += 4;
                            Some(m)
                        } else {
                            None
                        };
                        let mut payload = buf[pos..pos + len].to_vec();
                        if let Some(m) = mask {
                            for (i, b) in payload.iter_mut().enumerate() {
                                *b ^= m[i % 4];
                            }
                        }
                        buf.drain(..pos + len);
                        return Some((opcode, payload));
                    }
                }
            }
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn write_server_frame(
        stream: &mut TcpStream,
        opcode: u8,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let mut out = Vec::with_capacity(10 + payload.len());
        out.push(0x80 | (opcode & 0x0f));
        if payload.len() <= 125 {
            out.push(payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        stream.write_all(&out).await
    }

    fn sha1_digest(data: &[u8]) -> [u8; 20] {
        let mut h = [
            0x67452301u32,
            0xEFCDAB89,
            0x98BADCFE,
            0x10325476,
            0xC3D2E1F0,
        ];
        let bit_len = (data.len() as u64) * 8;
        let mut msg = data.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for i in 0..16 {
                w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}
