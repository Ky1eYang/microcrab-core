//! Gate 2 Wasmtime 47.0.4 verification suite for the Zig 0.13.0 callback-async probe.
//! Exercises `[async-lift]`, `[callback][async-lift]`, `[async-lower]`, bounded
//! `stream<output-chunk>` backpressure, independent `future<result<_, tool-failure>>`
//! terminal outcomes, concurrent single-`Store` re-entry, and pending cancellation.

use super::{
    Creation, CreationOrigin, InitResult, Runtime,
    microcrab::{
        host::{host_info, net, types as host_types},
        session::types as abi,
    },
};
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, tcp},
    sync::{mpsc, oneshot},
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use wasmtime::{
    AsContextMut, Config, Engine, Store, StoreContextMut,
    component::{
        Accessor, AccessorTask, Component, FutureConsumer, HasData, Linker, ResourceTable,
        Source, StreamConsumer, StreamResult,
    },
};

fn probe_wasm_bytes() -> Vec<u8> {
    let path = std::env::var_os("MICROCRAB_ASYNC_PROBE_WASM")
        .map(PathBuf::from)
        .expect("set MICROCRAB_ASYNC_PROBE_WASM to built async-probe.component.wasm");
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "failed to read MICROCRAB_ASYNC_PROBE_WASM {}: {e}",
            path.display()
        )
    })
}

struct ProbeSocket {
    reader: tokio::sync::Mutex<tcp::OwnedReadHalf>,
    writer: tokio::sync::Mutex<tcp::OwnedWriteHalf>,
    cancel: CancellationToken,
}

#[derive(Default)]
struct ProbeNetRegistry {
    next_id: AtomicU64,
    sockets: Mutex<HashMap<u64, Arc<ProbeSocket>>>,
}

impl ProbeNetRegistry {
    fn insert(&self, stream: TcpStream) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (rd, wr) = stream.into_split();
        let entry = Arc::new(ProbeSocket {
            reader: tokio::sync::Mutex::new(rd),
            writer: tokio::sync::Mutex::new(wr),
            cancel: CancellationToken::new(),
        });
        self.sockets.lock().unwrap().insert(id, entry);
        id
    }

    fn get(&self, id: u64) -> Option<Arc<ProbeSocket>> {
        self.sockets.lock().unwrap().get(&id).cloned()
    }

    fn take(&self, id: u64) -> Option<Arc<ProbeSocket>> {
        let entry = self.sockets.lock().unwrap().remove(&id)?;
        entry.cancel.cancel();
        Some(entry)
    }

    fn cancel_all(&self) {
        for entry in self.sockets.lock().unwrap().values() {
            entry.cancel.cancel();
        }
    }
}

struct ProbeState {
    net: Arc<ProbeNetRegistry>,
    job_cancel: CancellationToken,
    #[allow(dead_code)]
    table: ResourceTable,
}

struct ProbeNetData;

impl HasData for ProbeNetData {
    type Data<'a> = &'a mut ProbeState;
}

impl net::Host for ProbeState {}

fn host_err(category: host_types::ErrorCategory, message: impl Into<String>) -> host_types::HostError {
    host_types::HostError {
        category,
        retryable: false,
        message: message.into(),
    }
}

impl<T: Send> net::HostWithStore<T> for ProbeNetData {
    async fn resolve(
        _accessor: &Accessor<T, Self>,
        name: String,
    ) -> Result<Vec<String>, host_types::HostError> {
        if name == "127.0.0.1" || name == "localhost" {
            Ok(vec!["127.0.0.1".into()])
        } else {
            Err(host_err(host_types::ErrorCategory::Unsupported, "loopback only"))
        }
    }

    async fn connect_tcp(
        accessor: &Accessor<T, Self>,
        addr: net::SocketAddr,
    ) -> Result<net::SocketHandle, host_types::HostError> {
        let (registry, cancel) = accessor.with(|mut store| {
            let state = store.get();
            (state.net.clone(), state.job_cancel.clone())
        });
        let ip: std::net::IpAddr = addr
            .host
            .parse()
            .map_err(|e| host_err(host_types::ErrorCategory::Conflict, format!("{e}")))?;
        let target = SocketAddr::new(ip, addr.port);
        let stream = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(host_err(host_types::ErrorCategory::Cancelled, "connect cancelled"));
            }
            res = TcpStream::connect(target) => {
                res.map_err(|e| host_err(host_types::ErrorCategory::Io, e.to_string()))?
            }
        };
        let id = registry.insert(stream);
        Ok(net::SocketHandle { id })
    }

    async fn listen_tcp(
        _accessor: &Accessor<T, Self>,
        _addr: net::SocketAddr,
    ) -> Result<net::ListenerHandle, host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }

    async fn accept(
        _accessor: &Accessor<T, Self>,
        _l: net::ListenerHandle,
    ) -> Result<(net::SocketHandle, net::SocketAddr), host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }

    async fn read(
        accessor: &Accessor<T, Self>,
        s: net::SocketHandle,
        max: u32,
    ) -> Result<Vec<u8>, host_types::HostError> {
        let socket = accessor
            .with(|mut store| store.get().net.get(s.id))
            .ok_or_else(|| host_err(host_types::ErrorCategory::NotFound, "socket closed"))?;
        let mut guard = tokio::select! {
            biased;
            _ = socket.cancel.cancelled() => {
                return Err(host_err(host_types::ErrorCategory::Cancelled, "read cancelled"));
            }
            g = socket.reader.lock() => g,
        };
        let mut buf = vec![0u8; (max as usize).clamp(1, 65_536)];
        let n = tokio::select! {
            biased;
            _ = socket.cancel.cancelled() => {
                return Err(host_err(host_types::ErrorCategory::Cancelled, "read cancelled"));
            }
            res = guard.read(&mut buf) => {
                res.map_err(|e| host_err(host_types::ErrorCategory::Io, e.to_string()))?
            }
        };
        buf.truncate(n);
        Ok(buf)
    }

    async fn wait_for_receive_timeout(
        _accessor: &Accessor<T, Self>,
        _s: net::SocketHandle,
        _timeout_ms: u32,
    ) -> Result<(), host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }

    async fn write(
        accessor: &Accessor<T, Self>,
        s: net::SocketHandle,
        data: Vec<u8>,
    ) -> Result<u32, host_types::HostError> {
        let socket = accessor
            .with(|mut store| store.get().net.get(s.id))
            .ok_or_else(|| host_err(host_types::ErrorCategory::NotFound, "socket closed"))?;
        let mut guard = tokio::select! {
            biased;
            _ = socket.cancel.cancelled() => {
                return Err(host_err(host_types::ErrorCategory::Cancelled, "write cancelled"));
            }
            g = socket.writer.lock() => g,
        };
        tokio::select! {
            biased;
            _ = socket.cancel.cancelled() => {
                return Err(host_err(host_types::ErrorCategory::Cancelled, "write cancelled"));
            }
            res = guard.write_all(&data) => {
                res.map_err(|e| host_err(host_types::ErrorCategory::Io, e.to_string()))?;
            }
        }
        Ok(u32::try_from(data.len()).unwrap_or(u32::MAX))
    }

    async fn close_socket(
        accessor: &Accessor<T, Self>,
        s: net::SocketHandle,
    ) -> Result<(), host_types::HostError> {
        let entry = accessor.with(|mut store| store.get().net.take(s.id));
        if let Some(entry) = entry {
            let mut wr = entry.writer.lock().await;
            let _ = wr.shutdown().await;
        }
        Ok(())
    }

    async fn close_listener(
        _accessor: &Accessor<T, Self>,
        _l: net::ListenerHandle,
    ) -> Result<(), host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }

    async fn bind_udp(
        _accessor: &Accessor<T, Self>,
        _addr: net::SocketAddr,
    ) -> Result<net::UdpSocketHandle, host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }

    async fn send_to(
        _accessor: &Accessor<T, Self>,
        _u: net::UdpSocketHandle,
        _addr: net::SocketAddr,
        _data: Vec<u8>,
    ) -> Result<u32, host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }

    async fn recv_from(
        _accessor: &Accessor<T, Self>,
        _u: net::UdpSocketHandle,
        _max: u32,
    ) -> Result<net::Datagram, host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }

    async fn close_udp(
        _accessor: &Accessor<T, Self>,
        _u: net::UdpSocketHandle,
    ) -> Result<(), host_types::HostError> {
        Err(host_err(host_types::ErrorCategory::Unsupported, "unused in probe"))
    }
}

type ReserveFuture =
    Pin<Box<dyn Future<Output = Result<mpsc::OwnedPermit<abi::OutputChunk>, mpsc::error::SendError<()>>> + Send>>;

struct BoundedStreamConsumer {
    tx: mpsc::Sender<abi::OutputChunk>,
    reserve: Option<ReserveFuture>,
    cancel: CancellationToken,
    cancel_fut: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl BoundedStreamConsumer {
    fn new(tx: mpsc::Sender<abi::OutputChunk>, cancel: CancellationToken) -> Self {
        let cancel_fut = Box::pin(cancel.clone().cancelled_owned());
        Self {
            tx,
            reserve: None,
            cancel,
            cancel_fut,
        }
    }
}

impl<D: 'static> StreamConsumer<D> for BoundedStreamConsumer {
    type Item = abi::OutputChunk;

    fn poll_consume(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let me = self.get_mut();
        if me.cancel.is_cancelled() {
            me.reserve = None;
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        if me.cancel_fut.as_mut().poll(cx).is_ready() {
            me.reserve = None;
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        if me.reserve.is_none() {
            let sender = me.tx.clone();
            me.reserve = Some(Box::pin(async move {
                sender
                    .reserve_owned()
                    .await
                    .map_err(|_| mpsc::error::SendError(()))
            }));
        }
        let permit = match me.reserve.as_mut().expect("reserve set").as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                me.reserve = None;
                permit
            }
            Poll::Ready(Err(_)) => {
                me.reserve = None;
                return Poll::Ready(Ok(StreamResult::Dropped));
            }
            Poll::Pending => {
                return if finish {
                    me.reserve = None;
                    Poll::Ready(Ok(StreamResult::Cancelled))
                } else {
                    Poll::Pending
                };
            }
        };
        if source.remaining(&mut store) == 0 {
            drop(permit);
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let mut item: Option<abi::OutputChunk> = None;
        source.read(store, &mut item)?;
        if let Some(chunk) = item {
            permit.send(chunk);
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

struct OneshotFutureConsumer {
    tx: Option<oneshot::Sender<Result<(), abi::ToolFailure>>>,
}

impl OneshotFutureConsumer {
    fn new(tx: oneshot::Sender<Result<(), abi::ToolFailure>>) -> Self {
        Self { tx: Some(tx) }
    }
}

impl<D: 'static> FutureConsumer<D> for OneshotFutureConsumer {
    type Item = Result<(), abi::ToolFailure>;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<()>> {
        let me = self.get_mut();
        if source.remaining(&mut store) > 0 {
            let mut item: Option<Result<(), abi::ToolFailure>> = None;
            source.read(store, &mut item)?;
            if let (Some(tx), Some(val)) = (me.tx.take(), item) {
                let _ = tx.send(val);
            }
            return Poll::Ready(Ok(()));
        }
        if finish {
            me.tx.take();
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

enum ProbeInvokeOutcome {
    Final(String),
    StreamJob {
        initial: String,
        events: mpsc::Receiver<abi::OutputChunk>,
        terminal: oneshot::Receiver<Result<(), abi::ToolFailure>>,
        cancel: CancellationToken,
    },
    ToolFailure(abi::ToolFailure),
    WasmError(String),
}

enum ActorCmd {
    Init(oneshot::Sender<wasmtime::Result<InitResult>>),
    Invoke {
        name: String,
        args: String,
        stream_cap: usize,
        reply: oneshot::Sender<ProbeInvokeOutcome>,
    },
}

struct InitTask {
    bindings: Arc<Creation>,
    reply: oneshot::Sender<wasmtime::Result<InitResult>>,
}

impl AccessorTask<ProbeState> for InitTask {
    async fn run(self, accessor: &Accessor<ProbeState>) -> wasmtime::Result<()> {
        let res = self.bindings.call_on_session_created(accessor, CreationOrigin::New).await;
        let _ = self.reply.send(res);
        Ok(())
    }
}

struct InvokeTask {
    invoke: super::InlineInvoke,
    name: String,
    args: String,
    stream_cap: usize,
    net: Arc<ProbeNetRegistry>,
    reply: oneshot::Sender<ProbeInvokeOutcome>,
}

impl AccessorTask<ProbeState> for InvokeTask {
    async fn run(self, accessor: &Accessor<ProbeState>) -> wasmtime::Result<()> {
        let result = self.invoke.call_concurrent(accessor, (self.name, self.args)).await;
        let outcome = match result.map(|(result,)| result) {
            Err(err) => ProbeInvokeOutcome::WasmError(format!("{err:?}")),
            Ok(Err(failure)) => ProbeInvokeOutcome::ToolFailure(failure),
            Ok(Ok(abi::ToolOutput::Final(final_out))) => {
                ProbeInvokeOutcome::Final(final_out.content)
            }
            Ok(Ok(abi::ToolOutput::ProcessJob(_))) => {
                ProbeInvokeOutcome::WasmError("unexpected process-job from async probe".into())
            }
            Ok(Ok(abi::ToolOutput::StreamJob(stream_job))) => {
                let (ev_tx, ev_rx) = mpsc::channel(self.stream_cap.max(1));
                let (term_tx, term_rx) = oneshot::channel();
                let cancel = CancellationToken::new();
                let cancel_consumer = cancel.clone();
                let pipe_res = accessor.with(|mut access| -> wasmtime::Result<()> {
                    let s_ctx = access.as_context_mut();
                    stream_job
                        .events
                        .pipe(s_ctx, BoundedStreamConsumer::new(ev_tx, cancel_consumer.clone()))?;
                    let s_ctx = access.as_context_mut();
                    stream_job
                        .terminal
                        .pipe(s_ctx, OneshotFutureConsumer::new(term_tx))?;
                    Ok(())
                });
                let net_for_cancel = self.net.clone();
                let cancel_watcher = cancel.clone();
                tokio::spawn(async move {
                    cancel_watcher.cancelled().await;
                    net_for_cancel.cancel_all();
                });
                match pipe_res {
                    Ok(()) => ProbeInvokeOutcome::StreamJob {
                        initial: stream_job.initial,
                        events: ev_rx,
                        terminal: term_rx,
                        cancel,
                    },
                    Err(err) => ProbeInvokeOutcome::WasmError(format!("pipe failed: {err:?}")),
                }
            }
        };
        let _ = self.reply.send(outcome);
        Ok(())
    }
}

struct ProbeHarness {
    cmd_tx: mpsc::UnboundedSender<ActorCmd>,
    net: Arc<ProbeNetRegistry>,
    actor_task: tokio::task::JoinHandle<()>,
}

impl ProbeHarness {
    async fn start() -> Self {
        let bytes = probe_wasm_bytes();
        let mut config = Config::new();
        config
            .wasm_component_model(true)
            .wasm_component_model_async(true)
            .epoch_interruption(true);
        let engine = Engine::new(&config).expect("valid wasmtime config");
        let component = Component::new(&engine, &bytes).expect("compile async-probe component");
        let net = Arc::new(ProbeNetRegistry::default());
        let job_cancel = CancellationToken::new();
        let mut store = Store::new(
            &engine,
            ProbeState {
                net: net.clone(),
                job_cancel,
                table: ResourceTable::new(),
            },
        );
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|_| Ok(wasmtime::UpdateDeadline::Continue(1)));
        let mut linker = Linker::new(&engine);
        linker.instance("microcrab:host/types@0.2.0").unwrap();
        linker.instance("microcrab:host/process@0.2.0").unwrap();
        linker.instance("microcrab:session/types@0.6.0").unwrap();
        linker
            .instance("microcrab:host/host-info@0.2.0")
            .unwrap()
            .func_wrap(
                "host-info",
                |_store: StoreContextMut<'_, ProbeState>, (): ()| {
                    Ok((Ok::<String, host_info::CommunicationError>(
                        serde_json::json!({
                            "platform": std::env::consts::OS,
                            "shell": "pwsh",
                            "capabilities": [
                                "net",
                                "net.resolve",
                                "net.connect-tcp",
                                "net.read",
                                "net.write",
                                "net.close-socket"
                            ]
                        })
                        .to_string(),
                    ),))
                },
            )
            .unwrap();
        net::add_to_linker::<_, ProbeNetData>(&mut linker, |state| state).unwrap();
        let instance = linker
            .instantiate_async(&mut store, &component)
            .await
            .expect("instantiate async-probe");
        let bindings = Arc::new(Runtime::new(&mut store, &instance).expect("Runtime bindings"));
        let creation = Arc::new(Creation::new(&mut store, &instance).expect("probe creation binding"));
        let project = instance
            .get_typed_func::<(), (Result<String, String>,)>(&mut store, "project-tools")
            .expect("probe project-tools");
        store.run_concurrent(async |accessor| {
            let metadata = bindings.call_resolve(
                accessor, "async-probe".into(), "default".into(), "{}".into(),
            ).await.expect("probe resolve call").expect("probe resolution");
            let resolved: microcrab_agent_types::resolution::ResolvedAgent =
                serde_json::from_str(&metadata).unwrap();
            assert_eq!(resolved.identity.name, "async-probe");
            let (projection,) = project.call_concurrent(accessor, ()).await.expect("probe projection call");
            let projection: microcrab_agent_types::resolution::ToolProjection =
                serde_json::from_str(&projection.expect("probe projection")).unwrap();
            let identity = resolved.identity.clone();
            let agent = resolved.bind(&identity, "default", Some(projection)).unwrap();
            assert_eq!(agent.tools.len(), 3);
        }).await.expect("probe preparation");
        let invoke = instance.get_typed_func(&mut store, "invoke").expect("probe invoke");

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ActorCmd>();
        let actor_net = net.clone();
        let actor_task = tokio::spawn(async move {
            let res = store
                .run_concurrent(async move |accessor| {
                    let mut joins = Vec::new();
                    while let Some(cmd) = cmd_rx.recv().await {
                        match cmd {
                            ActorCmd::Init(reply) => {
                                if let Ok(j) = accessor.spawn(InitTask {
                                    bindings: creation.clone(),
                                    reply,
                                }) {
                                    joins.push(j);
                                }
                            }
                            ActorCmd::Invoke {
                                name,
                                args,
                                stream_cap,
                                reply,
                            } => {
                                if let Ok(j) = accessor.spawn(InvokeTask {
                                    invoke,
                                    name,
                                    args,
                                    stream_cap,
                                    net: actor_net.clone(),
                                    reply,
                                }) {
                                    joins.push(j);
                                }
                            }
                        }
                    }
                    for j in joins {
                        let _ = j.await;
                    }
                })
                .await;
            res.expect("run_concurrent succeeds cleanly");
            store.assert_concurrent_state_empty();
        });

        Self {
            cmd_tx,
            net,
            actor_task,
        }
    }

    async fn init(&self) -> InitResult {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx.send(ActorCmd::Init(tx)).unwrap();
        rx.await.unwrap().expect("init call ok")
    }

    async fn invoke(
        &self,
        name: &str,
        args: serde_json::Value,
        stream_cap: usize,
    ) -> ProbeInvokeOutcome {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Invoke {
                name: name.into(),
                args: args.to_string(),
                stream_cap,
                reply: tx,
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .expect("invoke timed out")
            .unwrap()
    }

    async fn shutdown(self) {
        let _ = &self.net;
        drop(self.cmd_tx);
        tokio::time::timeout(Duration::from_secs(10), self.actor_task)
            .await
            .expect("actor shutdown timed out")
            .expect("actor task joined without panic");
    }
}

async fn stats(harness: &ProbeHarness) -> serde_json::Value {
    match harness
        .invoke("probe_stats", serde_json::json!({}), 4)
        .await
    {
        ProbeInvokeOutcome::Final(json) => serde_json::from_str(&json).unwrap(),
        other => panic!(
            "expected Final from probe_stats, got {}",
            match other {
                ProbeInvokeOutcome::ToolFailure(f) => format!("ToolFailure({f:?})"),
                ProbeInvokeOutcome::WasmError(e) => format!("WasmError({e})"),
                ProbeInvokeOutcome::StreamJob { .. } => "StreamJob".into(),
                ProbeInvokeOutcome::Final(_) => unreachable!(),
            }
        ),
    }
}

#[tokio::test]
#[ignore = "set MICROCRAB_ASYNC_PROBE_WASM"]
async fn zig_async_probe_readiness_concurrent_reentry_and_ok_terminal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (close_tx, close_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (mut rd, mut wr) = sock.split();
        let mut close_rx = close_rx;
        let mut buf = [0u8; 256];
        loop {
            tokio::select! {
                biased;
                _ = &mut close_rx => {
                    let _ = wr.shutdown().await;
                    break;
                }
                n = rd.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            wr.write_all(&buf[..n]).await.unwrap();
                        }
                    }
                }
            }
        }
    });

    let harness = ProbeHarness::start().await;
    assert!(matches!(harness.init().await, InitResult::Ready));

    let (conn_id, mut events, terminal) = match harness
        .invoke(
            "probe_connect",
            serde_json::json!({"host": "127.0.0.1", "port": addr.port()}),
            8,
        )
        .await
    {
        ProbeInvokeOutcome::StreamJob {
            initial,
            events,
            terminal,
            ..
        } => {
            let v: serde_json::Value = serde_json::from_str(&initial).unwrap();
            assert_eq!(v["connected"], true);
            (v["conn_id"].as_u64().unwrap(), events, terminal)
        }
        ProbeInvokeOutcome::ToolFailure(f) => panic!("unexpected failure: {f:?}"),
        ProbeInvokeOutcome::WasmError(e) => panic!("unexpected wasm error: {e}"),
        ProbeInvokeOutcome::Final(s) => panic!("unexpected final: {s}"),
    };

    // Idle readiness: producer suspended in WAIT must have zero periodic callback re-entry.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let s1 = stats(&harness).await;
    assert_eq!(s1["active_producers"], 1);
    assert_eq!(s1["open_sockets"], 1);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let s2 = stats(&harness).await;
    assert_eq!(s2["callback_events"], s1["callback_events"]);

    // Concurrent re-entry on the same Store while probe_connect is waiting on tcp-read.
    match harness
        .invoke(
            "probe_send",
            serde_json::json!({"conn_id": conn_id, "payload": "hello-concurrent"}),
            4,
        )
        .await
    {
        ProbeInvokeOutcome::Final(s) => {
            let v: serde_json::Value = serde_json::from_str(&s).unwrap();
            assert_eq!(v["written"], 16);
        }
        _ => panic!("expected Final from probe_send"),
    }

    let chunk = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
        .expect("event chunk");
    assert_eq!(chunk.channel, "event");
    assert_eq!(chunk.content, "hello-concurrent");

    let _ = close_tx.send(());
    assert!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .is_none()
    );
    let term = tokio::time::timeout(Duration::from_secs(5), terminal)
        .await
        .unwrap()
        .unwrap();
    assert!(term.is_ok(), "expected Ok terminal, got {term:?}");

    let s3 = stats(&harness).await;
    assert_eq!(s3["active_producers"], 0);
    assert_eq!(s3["open_sockets"], 0);

    harness.shutdown().await;
    server.await.unwrap();
}

#[tokio::test]
#[ignore = "set MICROCRAB_ASYNC_PROBE_WASM"]
async fn zig_async_probe_bounded_output_backpressure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (send_done_tx, send_done_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        for msg in ["msg-1|", "msg-2|", "msg-3|", "msg-4|"] {
            sock.write_all(msg.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = send_done_tx.send(());
        let _ = sock.shutdown().await;
    });

    let harness = ProbeHarness::start().await;
    assert!(matches!(harness.init().await, InitResult::Ready));

    let (mut events, terminal) = match harness
        .invoke(
            "probe_connect",
            serde_json::json!({"host": "127.0.0.1", "port": addr.port()}),
            1,
        )
        .await
    {
        ProbeInvokeOutcome::StreamJob {
            events, terminal, ..
        } => (events, terminal),
        _ => panic!("expected StreamJob"),
    };

    // Hold consumer without draining while server sends 4 chunks into capacity-1 stream.
    send_done_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut combined = String::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
    {
        assert_eq!(chunk.channel, "event");
        combined.push_str(&chunk.content);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(combined, "msg-1|msg-2|msg-3|msg-4|");

    let term = tokio::time::timeout(Duration::from_secs(5), terminal)
        .await
        .unwrap()
        .unwrap();
    assert!(term.is_ok());

    let s = stats(&harness).await;
    assert_eq!(s["active_producers"], 0);
    assert_eq!(s["open_sockets"], 0);
    harness.shutdown().await;
    server.await.unwrap();
}

#[tokio::test]
#[ignore = "set MICROCRAB_ASYNC_PROBE_WASM"]
async fn zig_async_probe_independent_terminal_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (fail_tx, fail_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"normal-chunk").await.unwrap();
        fail_rx.await.unwrap();
        sock.write_all(b"FAIL:remote_boom").await.unwrap();
        let _ = sock.shutdown().await;
    });

    let harness = ProbeHarness::start().await;
    assert!(matches!(harness.init().await, InitResult::Ready));

    let (mut events, terminal) = match harness
        .invoke(
            "probe_connect",
            serde_json::json!({"host": "127.0.0.1", "port": addr.port()}),
            4,
        )
        .await
    {
        ProbeInvokeOutcome::StreamJob {
            events, terminal, ..
        } => (events, terminal),
        _ => panic!("expected StreamJob"),
    };

    let first = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
        .expect("normal chunk");
    assert_eq!(first.content, "normal-chunk");

    let _ = fail_tx.send(());
    assert!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .is_none()
    );
    let term = tokio::time::timeout(Duration::from_secs(5), terminal)
        .await
        .unwrap()
        .unwrap();
    let err = term.expect_err("expected peer failure");
    assert_eq!(err.kind, abi::FailureKind::Failed);
    assert_eq!(err.code, "peer_failure");
    assert_eq!(err.message, "remote_boom");
    assert!(!err.retryable);

    let s = stats(&harness).await;
    assert_eq!(s["active_producers"], 0);
    assert_eq!(s["open_sockets"], 0);
    harness.shutdown().await;
    server.await.unwrap();
}

#[tokio::test]
#[ignore = "set MICROCRAB_ASYNC_PROBE_WASM"]
async fn zig_async_probe_cancellation_while_pending_and_repeated_cycles() {
    let harness = ProbeHarness::start().await;
    assert!(matches!(harness.init().await, InitResult::Ready));

    for cycle in 0..3 {
        // Phase A: cancel while blocked in pending tcp-read.
        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_listener.local_addr().unwrap();
        let silent_server = tokio::spawn(async move {
            let (_sock, _) = silent_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let (mut events, terminal, cancel) = match harness
            .invoke(
                "probe_connect",
                serde_json::json!({"host": "127.0.0.1", "port": silent_addr.port()}),
                4,
            )
            .await
        {
            ProbeInvokeOutcome::StreamJob {
                events,
                terminal,
                cancel,
                ..
            } => (events, terminal, cancel),
            _ => panic!("expected StreamJob in cycle {cycle}"),
        };

        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel.cancel();

        assert!(
            tokio::time::timeout(Duration::from_secs(2), events.recv())
                .await
                .unwrap()
                .is_none()
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), terminal).await.unwrap();

        tokio::time::sleep(Duration::from_millis(20)).await;
        let s = stats(&harness).await;
        assert_eq!(s["active_producers"], 0);
        assert_eq!(s["open_sockets"], 0);
        silent_server.abort();

        // Phase B: subsequent clean echo cycle on the same retained Store.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let echo_server = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            done_rx.await.ok();
            let _ = sock.shutdown().await;
        });

        let (conn_id, mut events, terminal) = match harness
            .invoke(
                "probe_connect",
                serde_json::json!({"host": "127.0.0.1", "port": echo_addr.port()}),
                4,
            )
            .await
        {
            ProbeInvokeOutcome::StreamJob {
                initial,
                events,
                terminal,
                ..
            } => {
                let v: serde_json::Value = serde_json::from_str(&initial).unwrap();
                (v["conn_id"].as_u64().unwrap(), events, terminal)
            }
            _ => panic!("expected StreamJob in echo cycle {cycle}"),
        };
        let _ = harness
            .invoke(
                "probe_send",
                serde_json::json!({"conn_id": conn_id, "payload": "cycle-ok"}),
                4,
            )
            .await;
        let chunk = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk.content, "cycle-ok");
        let _ = done_tx.send(());
        assert!(events.recv().await.is_none());
        assert!(terminal.await.unwrap().is_ok());
        echo_server.await.unwrap();
    }

    // Cancel while blocked in stream-write backpressure (capacity = 1 full).
    let flood_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flood_addr = flood_listener.local_addr().unwrap();
    let flood_server = tokio::spawn(async move {
        let (mut sock, _) = flood_listener.accept().await.unwrap();
        for _ in 0..50 {
            if sock.write_all(b"flood-chunk").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    let (events, terminal, cancel) = match harness
        .invoke(
            "probe_connect",
            serde_json::json!({"host": "127.0.0.1", "port": flood_addr.port()}),
            1,
        )
        .await
    {
        ProbeInvokeOutcome::StreamJob {
            events,
            terminal,
            cancel,
            ..
        } => (events, terminal, cancel),
        _ => panic!("expected StreamJob for flood backpressure"),
    };
    tokio::time::sleep(Duration::from_millis(60)).await;
    cancel.cancel();
    drop(events);
    let _ = tokio::time::timeout(Duration::from_secs(2), terminal).await.unwrap();

    tokio::time::sleep(Duration::from_millis(20)).await;
    let final_stats = stats(&harness).await;
    assert_eq!(final_stats["active_producers"], 0);
    assert_eq!(final_stats["open_sockets"], 0);

    harness.shutdown().await;
    flood_server.abort();
}
