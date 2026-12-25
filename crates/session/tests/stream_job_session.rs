//! End-to-end Gate 2 Session integration test proving `async-probe.component.wasm`
//! (`StreamJob`) runs through `Session`, `BuiltinTool::Job`, concurrent re-entry
//! (`probe_send`), cancellation/release, and `session.close()`.

use async_trait::async_trait;
use microcrab_auditor::{Auditor, VariableView};
use microcrab_host_api::{
    Capabilities, ErrorCategory, FsApi, HandleId, Host, HostAPI, HostError, HostInfo, NetApi,
    OpContext, Platform, ProcessApi, ShellApi, ToolError, net::SocketHandle,
};
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_protocol::{Response, ToolCall};
use microcrab_session::{
    Client, Limits, Session,
    context::{Content, ContentItem},
    policy::{Action, Matcher, Permission, PermissionConfig},
    runtime::{
        BuiltinTool, Runtime, ToolRegistration,
        execution::OutputPage,
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, tcp},
    sync::oneshot,
};
use tokio_util::sync::CancellationToken;

struct ProbeSocket {
    reader: tokio::sync::Mutex<tcp::OwnedReadHalf>,
    writer: tokio::sync::Mutex<tcp::OwnedWriteHalf>,
    cancel: CancellationToken,
}

struct LoopbackNetHost {
    inner: Arc<NativeHost>,
    next_id: AtomicU64,
    sockets: Mutex<HashMap<u64, Arc<ProbeSocket>>>,
}

impl LoopbackNetHost {
    fn new(inner: NativeHost) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(inner),
            next_id: AtomicU64::new(1),
            sockets: Mutex::new(HashMap::new()),
        })
    }
}

#[async_trait]
impl ProcessApi for LoopbackNetHost {}

#[async_trait]
impl ShellApi for LoopbackNetHost {}

#[async_trait]
impl FsApi for LoopbackNetHost {}

#[async_trait]
impl NetApi for LoopbackNetHost {
    async fn connect_tcp(
        &self,
        ctx: &OpContext,
        address: SocketAddr,
    ) -> microcrab_host_api::types::Result<SocketHandle> {
        if !address.ip().is_loopback() {
            return Err(HostError::new(ErrorCategory::Permission, "loopback only"));
        }
        let stream = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            res = TcpStream::connect(address) => res.map_err(|e| HostError::new(ErrorCategory::Io, e.to_string()))?,
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (rd, wr) = stream.into_split();
        self.sockets.lock().unwrap().insert(
            id,
            Arc::new(ProbeSocket {
                reader: tokio::sync::Mutex::new(rd),
                writer: tokio::sync::Mutex::new(wr),
                cancel: CancellationToken::new(),
            }),
        );
        Ok(SocketHandle(HandleId(id)))
    }

    async fn read(
        &self,
        ctx: &OpContext,
        socket: SocketHandle,
        max: usize,
    ) -> microcrab_host_api::types::Result<microcrab_host_api::Bytes> {
        let entry = self
            .sockets
            .lock()
            .unwrap()
            .get(&socket.0.0)
            .cloned()
            .ok_or_else(|| HostError::new(ErrorCategory::NotFound, "unknown socket"))?;
        let mut guard = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            _ = entry.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            g = entry.reader.lock() => g,
        };
        let mut buf = vec![0u8; max.clamp(1, 65_536)];
        let n = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            _ = entry.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            res = guard.read(&mut buf) => res.map_err(|e| HostError::new(ErrorCategory::Io, e.to_string()))?,
        };
        buf.truncate(n);
        Ok(microcrab_host_api::Bytes::from(buf))
    }

    async fn write(
        &self,
        ctx: &OpContext,
        socket: SocketHandle,
        data: microcrab_host_api::Bytes,
    ) -> microcrab_host_api::types::Result<usize> {
        let entry = self
            .sockets
            .lock()
            .unwrap()
            .get(&socket.0.0)
            .cloned()
            .ok_or_else(|| HostError::new(ErrorCategory::NotFound, "unknown socket"))?;
        let mut guard = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            _ = entry.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            g = entry.writer.lock() => g,
        };
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            _ = entry.cancel.cancelled() => return Err(HostError::new(ErrorCategory::Cancelled, "cancelled")),
            res = guard.write_all(&data) => res.map_err(|e| HostError::new(ErrorCategory::Io, e.to_string()))?,
        }
        Ok(data.len())
    }

    async fn close_socket(
        &self,
        _ctx: &OpContext,
        socket: SocketHandle,
    ) -> microcrab_host_api::types::Result<()> {
        let entry = self.sockets.lock().unwrap().remove(&socket.0.0);
        if let Some(entry) = entry {
            entry.cancel.cancel();
            let mut wr = entry.writer.lock().await;
            let _ = wr.shutdown().await;
        }
        Ok(())
    }
}

impl HostAPI for LoopbackNetHost {
    fn platform(&self) -> Platform {
        self.inner.platform()
    }
    fn capabilities(&self) -> &Capabilities {
        self.inner.capabilities()
    }
    fn supports(&self, operation: &str) -> bool {
        matches!(
            operation,
            "net.connect-tcp" | "net.read" | "net.write" | "net.close-socket"
        ) || self.inner.supports(operation)
    }
}

#[async_trait]
impl Host for LoopbackNetHost {
    fn info(&self) -> Result<HostInfo, ToolError> {
        self.inner.info()
    }
}

struct QueueClient(Mutex<VecDeque<ToolCall>>);

#[async_trait]
impl Client for QueueClient {
    async fn complete(
        &self,
        _: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        Ok(Response {
            provider_metadata: None,
            content: "done".into(),
            tool_calls: self.0.lock().unwrap().pop_front().into_iter().collect(),
            usage: Default::default(),
        })
    }
}

fn probe_wasm_bytes() -> Vec<u8> {
    let path = std::env::var_os("MICROCRAB_ASYNC_PROBE_WASM")
        .map(PathBuf::from)
        .expect("set MICROCRAB_ASYNC_PROBE_WASM to built async-probe.component.wasm");
    std::fs::read(&path).expect("read MICROCRAB_ASYNC_PROBE_WASM")
}

fn all_output(page: &OutputPage) -> String {
    page.chunks.iter().map(|c| c.content.as_str()).collect()
}

#[tokio::test]
#[ignore = "set MICROCRAB_ASYNC_PROBE_WASM"]
async fn zig_stream_job_runs_through_session_job_and_concurrent_reentry() {
    let root = tempfile::tempdir().unwrap();
    let local = NativeHost::new(root.path(), ResourceLimits::default()).unwrap();
    let host = LoopbackNetHost::new(local);
    let bytes = probe_wasm_bytes();
    let agent = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();

    let mut registrations: Vec<_> = agent
        .tools()
        .into_iter()
        .map(ToolRegistration::Wasm)
        .collect();
    registrations.push(ToolRegistration::Builtin(BuiltinTool::Job));
    let runtime = Runtime::new(
        registrations,
        Arc::new(AllowTools::new([
            "probe_connect",
            "probe_send",
            "probe_stats",
            "job",
        ])),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let queue = Arc::new(QueueClient(Mutex::new(VecDeque::new())));
    let session = Session::builder_arc(queue.clone(), runtime)
        .session_id("zig-stream-job-session")
        .host(host)
        .agent(agent.agents()[0].clone())
        .permissions(PermissionConfig {
            overrides: vec![
                Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("probe_connect".into())),
                    args: vec![],
                    action: Action::Allow,
                },
                Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("probe_send".into())),
                    args: vec![],
                    action: Action::Allow,
                },
                Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("probe_stats".into())),
                    args: vec![],
                    action: Action::Allow,
                },
                Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("job".into())),
                    args: vec![],
                    action: Action::Allow,
                },
            ],
            ..PermissionConfig::default()
        })
        .limits(Limits {
            max_tool_output_bytes: 8192,
            output_buffer_bytes: 65536,
            ..Limits::default()
        })
        .build()
        .unwrap();
    session.select_mode("default").await.unwrap();

    let run_call = |call: ToolCall, prompt: &'static str| {
        let queue = queue.clone();
        let session = &session;
        let cid = call.id.clone();
        async move {
            queue.0.lock().unwrap().push_back(call);
            tokio::time::timeout(Duration::from_secs(10), session.submit(prompt))
                .await
                .expect("tool turn must settle")
                .unwrap();
            session
                .messages()
                .into_iter()
                .rev()
                .find_map(|item| match item {
                    ContentItem::Tool {
                        call_id, content, ..
                    } if call_id == cid => Some(content),
                    _ => None,
                })
                .expect("missing tool message")
        }
    };

    // Server 1: echo server for concurrent send + explicit job cancel/release.
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut sock, _) = listener1.accept().await.unwrap();
        let mut buf = [0u8; 256];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let connect_out = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-connect-1".into(),
            name: "probe_connect".into(),
            arguments: json!({"host": "127.0.0.1", "port": addr1.port()}),
        },
        "connect 1",
    )
    .await;
    let receipt: Value = serde_json::from_str(&connect_out).unwrap();
    assert_eq!(receipt["status"], "running", "receipt={receipt}");
    let job_id = receipt["id"].as_str().unwrap().to_owned();
    let initial_str = receipt["initial"]["chunks"][0]["content"].as_str().unwrap();
    let initial_json: Value = serde_json::from_str(initial_str).unwrap();
    let conn_id = initial_json["conn_id"].as_u64().unwrap();
    assert_eq!(initial_json["connected"], true);

    // Concurrent re-entry on same retained Session/Store while StreamJob is running.
    let send_out = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-send-1".into(),
            name: "probe_send".into(),
            arguments: json!({"conn_id": conn_id, "payload": "hello-session"}),
        },
        "send 1",
    )
    .await;
    let send_json: Value = serde_json::from_str(&send_out).unwrap();
    assert_eq!(send_json["written"], 13, "send_json={send_json}");

    // Poll Job read until echoed chunk arrives.
    let mut read_text = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let page_out = run_call(
                ToolCall {
                    provider_metadata: None,
                    id: format!("s-read-{}", read_text.len()),
                    name: "job".into(),
                    arguments: json!({"id": job_id, "action": "read"}),
                },
                "read 1",
            )
            .await;
            let page: OutputPage = serde_json::from_str(&page_out).unwrap();
            read_text = all_output(&page);
            if read_text.contains("hello-session") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(read_text.contains("hello-session"));

    let _ = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-cancel-1".into(),
            name: "job".into(),
            arguments: json!({"id": job_id, "action": "cancel"}),
        },
        "cancel 1",
    )
    .await;
    let rel_out = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-release-1".into(),
            name: "job".into(),
            arguments: json!({"id": job_id, "action": "release"}),
        },
        "release 1",
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&rel_out).unwrap()["output_availability"],
        "released"
    );

    let stats_out = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-stats-1".into(),
            name: "probe_stats".into(),
            arguments: json!({}),
        },
        "stats 1",
    )
    .await;
    let stats_json: Value = serde_json::from_str(&stats_out).unwrap();
    assert_eq!(stats_json["active_producers"], 0, "stats={stats_json}");
    assert_eq!(stats_json["open_sockets"], 0, "stats={stats_json}");
    echo_task.abort();

    // Server 2: push data then EOF, wait for natural completion.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let (bye_tx, bye_rx) = oneshot::channel::<()>();
    let srv2 = tokio::spawn(async move {
        let (mut sock, _) = listener2.accept().await.unwrap();
        bye_rx.await.unwrap();
        sock.write_all(b"bye").await.unwrap();
        let _ = sock.shutdown().await;
    });

    let connect2_out = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-connect-2".into(),
            name: "probe_connect".into(),
            arguments: json!({"host": "127.0.0.1", "port": addr2.port()}),
        },
        "connect 2",
    )
    .await;
    let receipt2: Value = serde_json::from_str(&connect2_out).unwrap();
    let job2_id = receipt2["id"].as_str().unwrap().to_owned();
    let _ = bye_tx.send(());

    let mut wait2_rev: Option<u64> = None;
    let wait2_json = loop {
        let mut wait_args = json!({"id": job2_id, "action": "wait"});
        if let Some(rev) = wait2_rev {
            wait_args["args"] = json!({"revision": rev});
        }
        let wait2_out = run_call(
            ToolCall {
                provider_metadata: None,
                id: format!("s-wait-2-{}", wait2_rev.unwrap_or(0)),
                name: "job".into(),
                arguments: wait_args,
            },
            "wait 2",
        )
        .await;
        let wait2: Value = serde_json::from_str(&wait2_out).unwrap();
        if wait2["execution"]["status"] != "running" {
            break wait2;
        }
        wait2_rev = wait2["revision"].as_u64();
        assert!(
            wait2_rev.is_some(),
            "expected revision while running: {wait2}"
        );
    };
    assert_eq!(
        wait2_json["execution"]["status"], "succeeded",
        "wait2={wait2_json}"
    );

    let read2_out = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-read-2".into(),
            name: "job".into(),
            arguments: json!({"id": job2_id, "action": "read"}),
        },
        "read 2",
    )
    .await;
    let page2: OutputPage = serde_json::from_str(&read2_out).unwrap();
    assert!(all_output(&page2).contains("bye"));

    let _ = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-release-2".into(),
            name: "job".into(),
            arguments: json!({"id": job2_id, "action": "release"}),
        },
        "release 2",
    )
    .await;
    srv2.await.unwrap();

    // Server 3: silent server left open -> session.close() must cleanly terminate StreamJob.
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let srv3 = tokio::spawn(async move {
        let (_sock, _) = listener3.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let _connect3_out = run_call(
        ToolCall {
            provider_metadata: None,
            id: "s-connect-3".into(),
            name: "probe_connect".into(),
            arguments: json!({"host": "127.0.0.1", "port": addr3.port()}),
        },
        "connect 3",
    )
    .await;
    session.close().await.unwrap();
    assert!(!session.executions().has_pending());
    srv3.abort();
}
