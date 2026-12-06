//! Remote network primitives (`NetApi`) forwarded over an active Host route.
#![forbid(unsafe_code)]
use super::{RemoteHost, payload};
use microcrab_host_api::{
    Bytes, Datagram, ErrorCategory, HandleId, HostAPI, HostError, ListenerHandle, NetApi,
    OpContext, SocketHandle, ToolError, UdpSocketHandle, types::Result,
};
use microcrab_host_protocol::{HostRequest, MAX_CHUNK_BYTES, NetAcceptReply, NetBytesReply, NetDatagramReply};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
};

const MAX_NET_HANDLES: usize = 256;
const MAX_NET_RPC_READ_BYTES: usize = 32 * 1024;
const MAX_UDP_RPC_PAYLOAD_BYTES: usize = 32 * 1024;

#[derive(Default)]
pub(crate) struct NetHandles {
    tcp_sockets: Mutex<HashMap<HandleId, OpContext>>,
    listeners: Mutex<HashMap<HandleId, OpContext>>,
    udp_sockets: Mutex<HashMap<HandleId, OpContext>>,
}

fn foreign(kind: &str) -> HostError {
    HostError::new(
        ErrorCategory::Permission,
        format!("{kind} handle belongs to another principal"),
    )
}

fn missing(kind: &str) -> HostError {
    HostError::new(
        ErrorCategory::NotFound,
        format!("unknown or closed {kind} handle"),
    )
}

fn check_owner(
    map: &Mutex<HashMap<HandleId, OpContext>>,
    kind: &str,
    id: HandleId,
    ctx: &OpContext,
    check_liveness: bool,
) -> Result<()> {
    let entries = map.lock().unwrap_or_else(|e| e.into_inner());
    let owner = entries.get(&id).ok_or_else(|| missing(kind))?;
    if owner.principal != ctx.principal {
        return Err(foreign(kind));
    }
    if check_liveness {
        owner.check()?;
    }
    Ok(())
}

fn insert_owner(
    map: &Mutex<HashMap<HandleId, OpContext>>,
    kind: &str,
    id: HandleId,
    owner: OpContext,
) -> Result<()> {
    owner.check()?;
    let mut entries = map.lock().unwrap_or_else(|e| e.into_inner());
    if entries.len() >= MAX_NET_HANDLES {
        return Err(HostError::new(
            ErrorCategory::Io,
            format!("remote {kind} handle limit exceeded"),
        ));
    }
    entries.insert(id, owner);
    Ok(())
}

impl NetHandles {
    pub(crate) fn clear_all(&self) {
        self.tcp_sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.udp_sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

async fn rpc<T: serde::de::DeserializeOwned>(
    host: &RemoteHost,
    ctx: &OpContext,
    method: HostRequest,
) -> Result<T> {
    let value = ctx
        .run(async {
            host.call(method, ctx.cancel.clone())
                .await
                .map_err(ToolError::into_host_error)
        })
        .await?;
    payload::decode(value).map_err(ToolError::into_host_error)
}

async fn rpc_cleanup_unit(host: &RemoteHost, ctx: &OpContext, method: HostRequest) -> Result<()> {
    host.call(method, ctx.cancel.clone())
        .await
        .map_err(ToolError::into_host_error)?;
    Ok(())
}

fn cleanup_ctx(ctx: &OpContext) -> OpContext {
    OpContext {
        deadline: None,
        cancel: tokio_util::sync::CancellationToken::new(),
        ..ctx.clone()
    }
}

#[async_trait::async_trait]
impl NetApi for RemoteHost {
    async fn resolve(&self, ctx: &OpContext, host: &str) -> Result<Vec<IpAddr>> {
        ctx.check()?;
        if !self.capabilities().supports("net.resolve") {
            return Err(HostError::unsupported_known("net.resolve"));
        }
        rpc(
            self,
            ctx,
            HostRequest::NetResolve {
                host: host.to_owned(),
            },
        )
        .await
    }

    async fn connect_tcp(&self, ctx: &OpContext, address: SocketAddr) -> Result<SocketHandle> {
        ctx.check()?;
        if !self.capabilities().supports("net.connect-tcp") {
            return Err(HostError::unsupported_known("net.connect-tcp"));
        }
        let handle: SocketHandle = rpc(self, ctx, HostRequest::NetConnectTcp { address }).await?;
        if let Err(err) = insert_owner(&self.net.tcp_sockets, "socket", handle.0, ctx.clone()) {
            let _ = rpc_cleanup_unit(
                self,
                &cleanup_ctx(ctx),
                HostRequest::NetCloseSocket { socket: handle },
            )
            .await;
            return Err(err);
        }
        Ok(handle)
    }

    async fn listen_tcp(&self, ctx: &OpContext, address: SocketAddr) -> Result<ListenerHandle> {
        ctx.check()?;
        if !self.capabilities().supports("net.listen-tcp") {
            return Err(HostError::unsupported_known("net.listen-tcp"));
        }
        let handle: ListenerHandle = rpc(self, ctx, HostRequest::NetListenTcp { address }).await?;
        if let Err(err) = insert_owner(&self.net.listeners, "listener", handle.0, ctx.clone()) {
            let _ = rpc_cleanup_unit(
                self,
                &cleanup_ctx(ctx),
                HostRequest::NetCloseListener { listener: handle },
            )
            .await;
            return Err(err);
        }
        Ok(handle)
    }

    async fn accept(
        &self,
        ctx: &OpContext,
        listener: ListenerHandle,
    ) -> Result<(SocketHandle, SocketAddr)> {
        ctx.check()?;
        if !self.capabilities().supports("net.accept") {
            return Err(HostError::unsupported_known("net.accept"));
        }
        check_owner(&self.net.listeners, "listener", listener.0, ctx, true)?;
        let reply: NetAcceptReply = rpc(self, ctx, HostRequest::NetAccept { listener }).await?;
        if let Err(err) = insert_owner(&self.net.tcp_sockets, "socket", reply.handle.0, ctx.clone())
        {
            let _ = rpc_cleanup_unit(
                self,
                &cleanup_ctx(ctx),
                HostRequest::NetCloseSocket {
                    socket: reply.handle,
                },
            )
            .await;
            return Err(err);
        }
        Ok((reply.handle, reply.peer))
    }

    async fn read(&self, ctx: &OpContext, socket: SocketHandle, max: usize) -> Result<Bytes> {
        ctx.check()?;
        if !self.capabilities().supports("net.read") {
            return Err(HostError::unsupported_known("net.read"));
        }
        check_owner(&self.net.tcp_sockets, "socket", socket.0, ctx, true)?;
        if max == 0 {
            return Ok(Bytes::new());
        }
        let max_bytes = max.min(MAX_NET_RPC_READ_BYTES) as u32;
        let reply: NetBytesReply = rpc(self, ctx, HostRequest::NetRead { socket, max_bytes }).await?;
        Ok(Bytes::from(reply.data))
    }

    async fn write(&self, ctx: &OpContext, socket: SocketHandle, data: Bytes) -> Result<usize> {
        ctx.check()?;
        if !self.capabilities().supports("net.write") {
            return Err(HostError::unsupported_known("net.write"));
        }
        check_owner(&self.net.tcp_sockets, "socket", socket.0, ctx, true)?;
        if data.is_empty() {
            return Ok(0);
        }
        let chunk = data.slice(..data.len().min(MAX_CHUNK_BYTES));
        let written: u32 = rpc(
            self,
            ctx,
            HostRequest::NetWrite {
                socket,
                data: chunk.to_vec(),
            },
        )
        .await?;
        Ok(written as usize)
    }

    async fn close_socket(&self, ctx: &OpContext, socket: SocketHandle) -> Result<()> {
        if !self.capabilities().supports("net.close-socket") {
            return Err(HostError::unsupported_known("net.close-socket"));
        }
        check_owner(&self.net.tcp_sockets, "socket", socket.0, ctx, false)?;
        self.net
            .tcp_sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&socket.0);
        rpc_cleanup_unit(self, ctx, HostRequest::NetCloseSocket { socket }).await
    }

    async fn close_listener(&self, ctx: &OpContext, listener: ListenerHandle) -> Result<()> {
        if !self.capabilities().supports("net.close-listener") {
            return Err(HostError::unsupported_known("net.close-listener"));
        }
        check_owner(&self.net.listeners, "listener", listener.0, ctx, false)?;
        self.net
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&listener.0);
        rpc_cleanup_unit(self, ctx, HostRequest::NetCloseListener { listener }).await
    }

    async fn bind_udp(&self, ctx: &OpContext, address: SocketAddr) -> Result<UdpSocketHandle> {
        ctx.check()?;
        if !self.capabilities().supports("net.bind-udp") {
            return Err(HostError::unsupported_known("net.bind-udp"));
        }
        let handle: UdpSocketHandle = rpc(self, ctx, HostRequest::NetBindUdp { address }).await?;
        if let Err(err) = insert_owner(&self.net.udp_sockets, "udp socket", handle.0, ctx.clone())
        {
            let _ = rpc_cleanup_unit(
                self,
                &cleanup_ctx(ctx),
                HostRequest::NetCloseUdp { socket: handle },
            )
            .await;
            return Err(err);
        }
        Ok(handle)
    }

    async fn send_to(
        &self,
        ctx: &OpContext,
        socket: UdpSocketHandle,
        address: SocketAddr,
        data: Bytes,
    ) -> Result<usize> {
        ctx.check()?;
        if !self.capabilities().supports("net.send-to") {
            return Err(HostError::unsupported_known("net.send-to"));
        }
        check_owner(&self.net.udp_sockets, "udp socket", socket.0, ctx, true)?;
        if data.len() > MAX_UDP_RPC_PAYLOAD_BYTES {
            return Err(HostError::known(
                ErrorCategory::Io,
                "UDP datagram exceeds remote frame byte limit",
            ));
        }
        let written: u32 = rpc(
            self,
            ctx,
            HostRequest::NetSendTo {
                socket,
                address,
                data: data.to_vec(),
            },
        )
        .await?;
        Ok(written as usize)
    }

    async fn recv_from(
        &self,
        ctx: &OpContext,
        socket: UdpSocketHandle,
        max: usize,
    ) -> Result<Datagram> {
        ctx.check()?;
        if !self.capabilities().supports("net.recv-from") {
            return Err(HostError::unsupported_known("net.recv-from"));
        }
        check_owner(&self.net.udp_sockets, "udp socket", socket.0, ctx, true)?;
        let max_bytes = max.clamp(1, MAX_NET_RPC_READ_BYTES) as u32;
        let reply: NetDatagramReply =
            rpc(self, ctx, HostRequest::NetRecvFrom { socket, max_bytes }).await?;
        Ok(Datagram {
            addr: reply.addr,
            data: Bytes::from(reply.data),
        })
    }

    async fn close_udp(&self, ctx: &OpContext, socket: UdpSocketHandle) -> Result<()> {
        if !self.capabilities().supports("net.close-udp") {
            return Err(HostError::unsupported_known("net.close-udp"));
        }
        check_owner(&self.net.udp_sockets, "udp socket", socket.0, ctx, false)?;
        self.net
            .udp_sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&socket.0);
        rpc_cleanup_unit(self, ctx, HostRequest::NetCloseUdp { socket }).await
    }
}
