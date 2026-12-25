//! Concurrent `microcrab:host/net@0.2.0` adapter.
//! Delegates DNS and TCP operations to `NetApi`; UDP and unimplemented operations
//! return typed `ErrorCategory::Unsupported` until Gate 3.

use super::{
    ImportFailure, RuntimeState,
    host_process::{begin_state, error, host_error, record_failure_immediate, record_finish},
    microcrab::host::{net, types},
};
use microcrab_host_api::{self as host, NetApi, OpContext};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use wasmtime::component::{Accessor, HasData, Linker};

pub(super) struct NetSocketScope {
    pub backend: Arc<dyn host::Host>,
    pub principal: String,
    pub trace_id: String,
    pub cancel: CancellationToken,
    pub stream_owned: AtomicBool,
}

pub(super) struct HostNetData;

impl HasData for HostNetData {
    type Data<'a> = &'a mut RuntimeState;
}

pub(super) fn supported_operation(name: &str) -> bool {
    matches!(
        name,
        "net.resolve"
            | "net.connect-tcp"
            | "net.listen-tcp"
            | "net.accept"
            | "net.read"
            | "net.wait-for-receive-timeout"
            | "net.write"
            | "net.close-socket"
            | "net.close-listener"
            | "net.bind-udp"
            | "net.send-to"
            | "net.recv-from"
            | "net.close-udp"
    )
}

pub(super) fn add_to_linker(linker: &mut Linker<RuntimeState>) -> wasmtime::Result<()> {
    net::add_to_linker::<_, HostNetData>(linker, |state| state)
}

fn parse_socket_addr(
    addr: &net::SocketAddr,
) -> Result<SocketAddr, super::ImportFailure<types::HostError>> {
    if addr.host.is_empty() || addr.host.contains('\0') {
        return Err(error(
            types::ErrorCategory::Conflict,
            "Network host address must be nonempty without NUL",
        ));
    }
    let ip: std::net::IpAddr = addr.host.parse().map_err(|_| {
        error(
            types::ErrorCategory::Conflict,
            "Network socket-addr requires a valid resolved IP address",
        )
    })?;
    Ok(SocketAddr::new(ip, addr.port))
}

fn format_socket_addr(addr: SocketAddr) -> net::SocketAddr {
    net::SocketAddr {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

struct DialContext {
    ctx: OpContext,
    scope: Arc<NetSocketScope>,
    abort_on_drop: tokio_util::sync::DropGuard,
}

fn new_socket_scope(prep: &super::host_process::PreparedOp) -> DialContext {
    let cancel = prep.epoch.child_token();
    let scope = Arc::new(NetSocketScope {
        backend: prep.backend.clone(),
        principal: prep.context.principal.clone(),
        trace_id: prep.context.trace_id.clone(),
        cancel: cancel.clone(),
        stream_owned: AtomicBool::new(false),
    });
    let ctx = OpContext {
        deadline: prep.context.deadline,
        cancel: cancel.clone(),
        trace_id: prep.context.trace_id.clone(),
        principal: prep.context.principal.clone(),
    };
    DialContext {
        ctx,
        scope,
        abort_on_drop: cancel.drop_guard(),
    }
}

struct PreparedNetOp {
    backend: Arc<dyn host::Host>,
    context: OpContext,
    epoch: CancellationToken,
    socket_cancel: CancellationToken,
    started: std::time::Instant,
    foreground: bool,
    max_read_bytes: usize,
}

fn prepare_socket_op(
    state: &mut RuntimeState,
    id: u64,
    input_bytes: usize,
    read_max: Option<u32>,
    allow_cancelled: bool,
) -> Result<PreparedNetOp, types::HostError> {
    let mut scope_guard = state.net_sockets.get(&id).cloned();
    if scope_guard.is_none() {
        scope_guard = state.net_listeners.get(&id).cloned();
    }
    if scope_guard.is_none() {
        scope_guard = state.net_udp_sockets.get(&id).cloned();
    }
    if let Some(scope) = scope_guard
        && scope.stream_owned.load(Ordering::Acquire)
    {
        if !allow_cancelled && state.epoch_cancellation.is_cancelled() {
            return Err(error(
                types::ErrorCategory::Cancelled,
                "Host net operation cancelled",
            )
            .wire);
        }
        if !allow_cancelled && scope.cancel.is_cancelled() {
            return Err(error(
                types::ErrorCategory::Cancelled,
                "StreamJob socket operation cancelled",
            )
            .wire);
        }
        let max_read_bytes = read_max.map_or(0, |max| {
            usize::try_from(max).unwrap_or(usize::MAX).clamp(1, 65_536)
        });
        return Ok(PreparedNetOp {
            backend: scope.backend.clone(),
            context: OpContext {
                deadline: None,
                cancel: if allow_cancelled {
                    CancellationToken::new()
                } else {
                    scope.cancel.child_token()
                },
                trace_id: scope.trace_id.clone(),
                principal: scope.principal.clone(),
            },
            epoch: if allow_cancelled {
                CancellationToken::new()
            } else {
                state.epoch_cancellation.clone()
            },
            socket_cancel: scope.cancel.clone(),
            started: std::time::Instant::now(),
            foreground: false,
            max_read_bytes,
        });
    }

    if state.tool_context.is_some() {
        let max_read_bytes = match read_max {
            Some(max) => {
                let capped = usize::try_from(max)
                    .unwrap_or(usize::MAX)
                    .min(state.output_bytes_remaining.saturating_sub(128))
                    .min(65_536);
                if capped == 0 {
                    return Err(record_failure_immediate::<()>(
                        state,
                        Err(error(
                            types::ErrorCategory::Io,
                            "Network read budget exhausted",
                        )),
                    )
                    .unwrap_err());
                }
                capped
            }
            None => 0,
        };
        let prep = begin_state(state, input_bytes)
            .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
        let socket_cancel = state
            .net_sockets
            .get(&id)
            .map_or_else(CancellationToken::new, |s| s.cancel.clone());
        return Ok(PreparedNetOp {
            backend: prep.backend,
            context: prep.context,
            epoch: prep.epoch,
            socket_cancel,
            started: prep.started,
            foreground: true,
            max_read_bytes,
        });
    }

    if state.epoch_cancellation.is_cancelled() {
        return Err(error(
            types::ErrorCategory::Cancelled,
            "Host net operation cancelled",
        )
        .wire);
    }
    Err(error(
        types::ErrorCategory::Permission,
        "Background socket access requires StreamJob ownership",
    )
    .wire)
}

fn finish_socket_op<R>(
    state: &mut RuntimeState,
    foreground: bool,
    elapsed: Duration,
    result: Result<R, ImportFailure<types::HostError>>,
) -> Result<R, types::HostError> {
    if foreground {
        record_finish(state, elapsed, None, result)
    } else {
        result.map_err(|failure| failure.wire)
    }
}

impl net::Host for RuntimeState {}

impl<T: Send> net::HostWithStore<T> for HostNetData {
    async fn resolve(
        accessor: &Accessor<T, Self>,
        name: String,
    ) -> Result<Vec<String>, types::HostError> {
        let prep = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            if name.is_empty() || name.contains('\0') {
                return Err(record_failure_immediate::<()>(
                    state,
                    Err(error(
                        types::ErrorCategory::Conflict,
                        "Network hostname must be nonempty without NUL",
                    )),
                )
                .unwrap_err());
            }
            begin_state(state, name.len().saturating_add(16))
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.resolve cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.resolve cancelled")),
            work = NetApi::resolve(prep.backend.as_ref(), &prep.context, &name) => work
                .map(|addrs| addrs.into_iter().map(|ip| ip.to_string()).collect::<Vec<_>>())
                .map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
    }

    async fn connect_tcp(
        accessor: &Accessor<T, Self>,
        addr: net::SocketAddr,
    ) -> Result<net::SocketHandle, types::HostError> {
        let (prep, socket_addr) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let socket_addr = parse_socket_addr(&addr)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, addr.host.len().saturating_add(16))
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, socket_addr))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let dial = new_socket_scope(&prep);
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.connect-tcp cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.connect-tcp cancelled")),
            _ = dial.ctx.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.connect-tcp cancelled")),
            work = NetApi::connect_tcp(prep.backend.as_ref(), &dial.ctx, socket_addr) => work
                .map(|h| net::SocketHandle { id: h.0.0 })
                .map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        if res.is_ok() {
            dial.abort_on_drop.disarm();
        }
        let scope = dial.scope;
        accessor.with(|mut store| {
            let state = store.get();
            if let Ok(handle) = &res {
                state.net_sockets.insert(handle.id, scope);
                state.invocation_net_sockets.push(handle.id);
            }
            record_finish(state, elapsed, None, res)
        })
    }

    async fn listen_tcp(
        accessor: &Accessor<T, Self>,
        addr: net::SocketAddr,
    ) -> Result<net::ListenerHandle, types::HostError> {
        let (prep, socket_addr) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let socket_addr = parse_socket_addr(&addr)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, addr.host.len().saturating_add(16))
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, socket_addr))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let dial = new_socket_scope(&prep);
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.listen-tcp cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.listen-tcp cancelled")),
            _ = dial.ctx.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.listen-tcp cancelled")),
            work = NetApi::listen_tcp(prep.backend.as_ref(), &dial.ctx, socket_addr) => work
                .map(|h| net::ListenerHandle { id: h.0.0 })
                .map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        if res.is_ok() {
            dial.abort_on_drop.disarm();
        }
        let scope = dial.scope;
        accessor.with(|mut store| {
            let state = store.get();
            if let Ok(handle) = &res {
                state.net_listeners.insert(handle.id, scope);
                state.invocation_net_listeners.push(handle.id);
            }
            record_finish(state, elapsed, None, res)
        })
    }

    async fn accept(
        accessor: &Accessor<T, Self>,
        l: net::ListenerHandle,
    ) -> Result<(net::SocketHandle, net::SocketAddr), types::HostError> {
        let (prep, listener_cancel) =
            accessor.with(|mut store| -> Result<_, types::HostError> {
                let state = store.get();
                let cancel = state
                    .net_listeners
                    .get(&l.id)
                    .map_or_else(CancellationToken::new, |s| s.cancel.clone());
                let prep = begin_state(state, 8)
                    .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
                Ok((prep, cancel))
            })?;
        let listener = host::net::ListenerHandle(host::HandleId(l.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let dial = new_socket_scope(&prep);
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.accept cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.accept cancelled")),
            _ = listener_cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.accept cancelled")),
            _ = dial.ctx.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.accept cancelled")),
            work = NetApi::accept(prep.backend.as_ref(), &dial.ctx, listener) => work
                .map(|(h, addr)| (net::SocketHandle { id: h.0.0 }, format_socket_addr(addr)))
                .map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        if res.is_ok() {
            dial.abort_on_drop.disarm();
        }
        let scope = dial.scope;
        accessor.with(|mut store| {
            let state = store.get();
            if let Ok((handle, _)) = &res {
                state.net_sockets.insert(handle.id, scope);
                state.invocation_net_sockets.push(handle.id);
            }
            record_finish(state, elapsed, None, res)
        })
    }

    async fn read(
        accessor: &Accessor<T, Self>,
        s: net::SocketHandle,
        max: u32,
    ) -> Result<Vec<u8>, types::HostError> {
        let prep = accessor
            .with(|mut store| prepare_socket_op(store.get(), s.id, 16, Some(max), false))?;
        let socket = host::net::SocketHandle(host::HandleId(s.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.read cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.read cancelled")),
            _ = prep.socket_cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.read cancelled")),
            work = NetApi::read(prep.backend.as_ref(), &prep.context, socket, prep.max_read_bytes) => work
                .map(|bytes| bytes.to_vec())
                .map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| {
            let state = store.get();
            if prep.foreground
                && let Ok(bytes) = &res
            {
                state.output_bytes_remaining =
                    state.output_bytes_remaining.saturating_sub(bytes.len());
            }
            finish_socket_op(state, prep.foreground, elapsed, res)
        })
    }

    async fn wait_for_receive_timeout(
        accessor: &Accessor<T, Self>,
        s: net::SocketHandle,
        timeout_ms: u32,
    ) -> Result<(), types::HostError> {
        let prep = accessor.with(|mut store| {
            let state = store.get();
            if !state.net_sockets.contains_key(&s.id) {
                return Err(error(types::ErrorCategory::NotFound, "Unknown network socket").wire);
            }
            if timeout_ms > 15_000 {
                return Err(error(
                    types::ErrorCategory::Conflict,
                    "Receive timeout exceeds 15000 ms",
                )
                .wire);
            }
            prepare_socket_op(state, s.id, 12, None, false)
        })?;
        let cancelled = || {
            Err(error(
                types::ErrorCategory::Cancelled,
                "Socket receive wait cancelled",
            ))
        };
        let result = tokio::select! {
            biased;
            _ = prep.epoch.cancelled() => cancelled(),
            _ = prep.context.cancel.cancelled() => cancelled(),
            _ = prep.socket_cancel.cancelled() => cancelled(),
            _ = tokio::time::sleep(Duration::from_millis(u64::from(timeout_ms))) => Ok(()),
        };
        accessor.with(|mut store| {
            finish_socket_op(store.get(), prep.foreground, prep.started.elapsed(), result)
        })
    }

    async fn write(
        accessor: &Accessor<T, Self>,
        s: net::SocketHandle,
        data: Vec<u8>,
    ) -> Result<u32, types::HostError> {
        let len = data.len();
        let prep = accessor.with(|mut store| {
            prepare_socket_op(store.get(), s.id, len.saturating_add(16), None, false)
        })?;
        let socket = host::net::SocketHandle(host::HandleId(s.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.write cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.write cancelled")),
            _ = prep.socket_cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.write cancelled")),
            work = async {
                let written = NetApi::write(
                    prep.backend.as_ref(),
                    &prep.context,
                    socket,
                    host::Bytes::from(data),
                )
                .await
                .map_err(host_error)?;
                u32::try_from(written).map_err(|_| {
                    error(
                        types::ErrorCategory::Conflict,
                        "Network write count exceeds wire range",
                    )
                })
            } => work,
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| finish_socket_op(store.get(), prep.foreground, elapsed, res))
    }

    async fn close_socket(
        accessor: &Accessor<T, Self>,
        s: net::SocketHandle,
    ) -> Result<(), types::HostError> {
        let prep = accessor.with(|mut store| {
            let state = store.get();
            let prep = prepare_socket_op(state, s.id, 8, None, true)?;
            if let Some(removed) = state.net_sockets.remove(&s.id) {
                removed.cancel.cancel();
            }
            state.invocation_net_sockets.retain(|id| *id != s.id);
            Ok::<_, types::HostError>(prep)
        })?;
        let socket = host::net::SocketHandle(host::HandleId(s.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.close-socket cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.close-socket cancelled")),
            work = NetApi::close_socket(prep.backend.as_ref(), &prep.context, socket) => work.map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| finish_socket_op(store.get(), prep.foreground, elapsed, res))
    }

    async fn close_listener(
        accessor: &Accessor<T, Self>,
        l: net::ListenerHandle,
    ) -> Result<(), types::HostError> {
        let prep = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let prep = begin_state(state, 8)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            if let Some(removed) = state.net_listeners.remove(&l.id) {
                removed.cancel.cancel();
            }
            state.invocation_net_listeners.retain(|id| *id != l.id);
            Ok(prep)
        })?;
        let listener = host::net::ListenerHandle(host::HandleId(l.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.close-listener cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.close-listener cancelled")),
            work = NetApi::close_listener(prep.backend.as_ref(), &prep.context, listener) => work.map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
    }

    async fn bind_udp(
        accessor: &Accessor<T, Self>,
        addr: net::SocketAddr,
    ) -> Result<net::UdpSocketHandle, types::HostError> {
        let (prep, socket_addr) = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let socket_addr = parse_socket_addr(&addr)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            let prep = begin_state(state, addr.host.len().saturating_add(16))
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            Ok((prep, socket_addr))
        })?;
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let dial = new_socket_scope(&prep);
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.bind-udp cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.bind-udp cancelled")),
            _ = dial.ctx.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.bind-udp cancelled")),
            work = NetApi::bind_udp(prep.backend.as_ref(), &dial.ctx, socket_addr) => work
                .map(|h| net::UdpSocketHandle { id: h.0.0 })
                .map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        if res.is_ok() {
            dial.abort_on_drop.disarm();
        }
        let scope = dial.scope;
        accessor.with(|mut store| {
            let state = store.get();
            if let Ok(handle) = &res {
                state.net_udp_sockets.insert(handle.id, scope);
                state.invocation_net_udp_sockets.push(handle.id);
            }
            record_finish(state, elapsed, None, res)
        })
    }

    async fn send_to(
        accessor: &Accessor<T, Self>,
        u: net::UdpSocketHandle,
        addr: net::SocketAddr,
        data: Vec<u8>,
    ) -> Result<u32, types::HostError> {
        let len = data.len();
        let (prep, socket_addr, udp_cancel) =
            accessor.with(|mut store| -> Result<_, types::HostError> {
                let state = store.get();
                let socket_addr = parse_socket_addr(&addr)
                    .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
                let cancel = state
                    .net_udp_sockets
                    .get(&u.id)
                    .map_or_else(CancellationToken::new, |s| s.cancel.clone());
                let prep = begin_state(
                    state,
                    addr.host.len().saturating_add(len).saturating_add(16),
                )
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
                Ok((prep, socket_addr, cancel))
            })?;
        let socket = host::UdpSocketHandle(host::HandleId(u.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.send-to cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.send-to cancelled")),
            _ = udp_cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.send-to cancelled")),
            work = async {
                let written = NetApi::send_to(
                    prep.backend.as_ref(),
                    &prep.context,
                    socket,
                    socket_addr,
                    host::Bytes::from(data),
                )
                .await
                .map_err(host_error)?;
                u32::try_from(written).map_err(|_| {
                    error(
                        types::ErrorCategory::Conflict,
                        "Network UDP write count exceeds wire range",
                    )
                })
            } => work,
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
    }

    async fn recv_from(
        accessor: &Accessor<T, Self>,
        u: net::UdpSocketHandle,
        max: u32,
    ) -> Result<net::Datagram, types::HostError> {
        let (prep, max_bytes, udp_cancel) =
            accessor.with(|mut store| -> Result<_, types::HostError> {
                let state = store.get();
                let capped = usize::try_from(max)
                    .unwrap_or(usize::MAX)
                    .min(state.output_bytes_remaining.saturating_sub(128))
                    .min(65_535);
                if capped == 0 {
                    return Err(record_failure_immediate::<()>(
                        state,
                        Err(error(
                            types::ErrorCategory::Io,
                            "Network UDP read budget exhausted",
                        )),
                    )
                    .unwrap_err());
                }
                let cancel = state
                    .net_udp_sockets
                    .get(&u.id)
                    .map_or_else(CancellationToken::new, |s| s.cancel.clone());
                let prep = begin_state(state, 16)
                    .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
                Ok((prep, capped, cancel))
            })?;
        let socket = host::UdpSocketHandle(host::HandleId(u.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.recv-from cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.recv-from cancelled")),
            _ = udp_cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.recv-from cancelled")),
            work = NetApi::recv_from(prep.backend.as_ref(), &prep.context, socket, max_bytes) => work
                .map(|dgram| net::Datagram {
                    addr: format_socket_addr(dgram.addr),
                    data: dgram.data.to_vec(),
                })
                .map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| {
            let state = store.get();
            if let Ok(dgram) = &res {
                state.output_bytes_remaining = state
                    .output_bytes_remaining
                    .saturating_sub(dgram.data.len());
            }
            record_finish(state, elapsed, None, res)
        })
    }

    async fn close_udp(
        accessor: &Accessor<T, Self>,
        u: net::UdpSocketHandle,
    ) -> Result<(), types::HostError> {
        let prep = accessor.with(|mut store| -> Result<_, types::HostError> {
            let state = store.get();
            let prep = begin_state(state, 8)
                .map_err(|e| record_failure_immediate::<()>(state, Err(e)).unwrap_err())?;
            if let Some(removed) = state.net_udp_sockets.remove(&u.id) {
                removed.cancel.cancel();
            }
            state.invocation_net_udp_sockets.retain(|id| *id != u.id);
            Ok(prep)
        })?;
        let socket = host::UdpSocketHandle(host::HandleId(u.id));
        let _cancel_on_drop = prep.context.cancel.clone().drop_guard();
        let res = tokio::select! { biased;
            _ = prep.epoch.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.close-udp cancelled")),
            _ = prep.context.cancel.cancelled() => Err(error(types::ErrorCategory::Cancelled, "Host net.close-udp cancelled")),
            work = NetApi::close_udp(prep.backend.as_ref(), &prep.context, socket) => work.map_err(host_error),
        };
        let elapsed = prep.started.elapsed();
        accessor.with(|mut store| record_finish(store.get(), elapsed, None, res))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_operation_covers_all_net02_primitives() {
        for op in [
            "net.resolve",
            "net.connect-tcp",
            "net.listen-tcp",
            "net.accept",
            "net.read",
            "net.wait-for-receive-timeout",
            "net.write",
            "net.close-socket",
            "net.close-listener",
            "net.bind-udp",
            "net.send-to",
            "net.recv-from",
            "net.close-udp",
        ] {
            assert!(supported_operation(op), "missing {op}");
        }
    }
}
