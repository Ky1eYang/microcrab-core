//! Local OS network primitives (`NetApi`), scoped resource ownership, and
//! Host-side `(host/IP, port)` authorization enforcement.
use crate::NativeHost;
use async_trait::async_trait;
use bytes::Bytes;
use microcrab_host_api::{
    Datagram, HandleId, ListenerHandle, NetApi, NetPolicy, SocketHandle, UdpSocketHandle,
    types::{ErrorCategory, HostError, OpContext, Result},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream, UdpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
};
use tokio_util::sync::CancellationToken;

const MAX_RESOLVED_HOSTS: usize = 1024;
const MAX_TCP_READ_BYTES: usize = 65_536;
const MAX_TCP_WRITE_BYTES: usize = 1024 * 1024;
const MAX_UDP_PAYLOAD_BYTES: usize = 65_507;

static NEXT_NET_ID: AtomicU64 = AtomicU64::new(1);

fn next_id() -> Result<HandleId> {
    let id = NEXT_NET_ID
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| HostError::known(ErrorCategory::Io, "network handle IDs exhausted"))?;
    Ok(HandleId(id))
}

fn lock_err() -> HostError {
    HostError::known(ErrorCategory::Io, "network state lock poisoned")
}

fn missing_handle(kind: &str) -> HostError {
    HostError::new(
        ErrorCategory::NotFound,
        format!("unknown or closed {kind} handle"),
    )
}

fn foreign_handle(kind: &str) -> HostError {
    HostError::new(
        ErrorCategory::Permission,
        format!("{kind} handle belongs to another principal"),
    )
}

pub(crate) struct TcpSocketEntry {
    reader: Arc<tokio::sync::Mutex<Option<OwnedReadHalf>>>,
    writer: Arc<tokio::sync::Mutex<Option<OwnedWriteHalf>>>,
    owner: OpContext,
    closed: CancellationToken,
}

pub(crate) struct ListenerEntry {
    listener: Arc<tokio::sync::Mutex<Option<TcpListener>>>,
    owner: OpContext,
    closed: CancellationToken,
}

pub(crate) struct UdpSocketEntry {
    socket: Arc<UdpSocket>,
    owner: OpContext,
    closed: CancellationToken,
}

pub(crate) struct NetStore {
    policy: RwLock<NetPolicy>,
    resolved_hosts: Mutex<VecDeque<(IpAddr, String)>>,
    tcp_sockets: Mutex<HashMap<SocketHandle, Arc<TcpSocketEntry>>>,
    listeners: Mutex<HashMap<ListenerHandle, Arc<ListenerEntry>>>,
    udp_sockets: Mutex<HashMap<UdpSocketHandle, Arc<UdpSocketEntry>>>,
}

impl Default for NetStore {
    fn default() -> Self {
        Self {
            policy: RwLock::new(NetPolicy::default()),
            resolved_hosts: Mutex::new(VecDeque::new()),
            tcp_sockets: Mutex::new(HashMap::new()),
            listeners: Mutex::new(HashMap::new()),
            udp_sockets: Mutex::new(HashMap::new()),
        }
    }
}

impl NetStore {
    pub(crate) fn policy_snapshot(&self) -> Result<NetPolicy> {
        self.policy
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| lock_err())
    }

    pub(crate) fn set_policy(&self, policy: NetPolicy) -> Result<()> {
        *self.policy.write().map_err(|_| lock_err())? = policy;
        Ok(())
    }

    fn record_resolved(&self, host: &str, ips: &[IpAddr]) {
        let Ok(mut cache) = self.resolved_hosts.lock() else {
            return;
        };
        let lower = host.to_ascii_lowercase();
        for &ip in ips {
            if !cache.iter().any(|(cached_ip, cached_host)| *cached_ip == ip && *cached_host == lower)
            {
                if cache.len() >= MAX_RESOLVED_HOSTS {
                    cache.pop_front();
                }
                cache.push_back((ip, lower.clone()));
            }
        }
    }

    fn resolved_hosts_for(&self, ip: IpAddr) -> Vec<String> {
        let Ok(cache) = self.resolved_hosts.lock() else {
            return Vec::new();
        };
        cache
            .iter()
            .filter_map(|(cached_ip, host)| (*cached_ip == ip).then_some(host.clone()))
            .collect()
    }

    fn insert_tcp_socket(
        self: &Arc<Self>,
        stream: TcpStream,
        owner: OpContext,
    ) -> Result<SocketHandle> {
        owner.check()?;
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        let closed = CancellationToken::new();
        let handle = {
            let mut entries = self.tcp_sockets.lock().map_err(|_| lock_err())?;
            let handle = SocketHandle(next_id()?);
            entries.insert(
                handle,
                Arc::new(TcpSocketEntry {
                    reader: Arc::new(tokio::sync::Mutex::new(Some(read_half))),
                    writer: Arc::new(tokio::sync::Mutex::new(Some(write_half))),
                    owner: owner.clone(),
                    closed: closed.clone(),
                }),
            );
            handle
        };
        let store = Arc::downgrade(self);
        tokio::spawn(async move {
            let deadline = async {
                match owner.deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = closed.cancelled() => return,
                _ = owner.cancel.cancelled() => {},
                _ = deadline => {},
            }
            if let Some(store) = store.upgrade()
                && let Ok(mut entries) = store.tcp_sockets.lock()
                && let Some(entry) = entries.remove(&handle)
            {
                entry.closed.cancel();
            }
        });
        Ok(handle)
    }

    fn tcp_socket(&self, ctx: &OpContext, handle: SocketHandle) -> Result<Arc<TcpSocketEntry>> {
        let entry = self
            .tcp_sockets
            .lock()
            .map_err(|_| lock_err())?
            .get(&handle)
            .cloned()
            .ok_or_else(|| missing_handle("socket"))?;
        if entry.owner.principal != ctx.principal {
            return Err(foreign_handle("socket"));
        }
        entry.owner.check()?;
        if entry.closed.is_cancelled() {
            return Err(HostError::known(
                ErrorCategory::Cancelled,
                "socket handle closed",
            ));
        }
        Ok(entry)
    }

    fn close_tcp_socket(&self, ctx: &OpContext, handle: SocketHandle) -> Result<()> {
        let entry = {
            let mut entries = self.tcp_sockets.lock().map_err(|_| lock_err())?;
            let existing = entries
                .get(&handle)
                .ok_or_else(|| missing_handle("socket"))?;
            if existing.owner.principal != ctx.principal {
                return Err(foreign_handle("socket"));
            }
            entries
                .remove(&handle)
                .ok_or_else(|| missing_handle("socket"))?
        };
        entry.closed.cancel();
        Ok(())
    }

    fn insert_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        owner: OpContext,
    ) -> Result<ListenerHandle> {
        owner.check()?;
        let closed = CancellationToken::new();
        let handle = {
            let mut entries = self.listeners.lock().map_err(|_| lock_err())?;
            let handle = ListenerHandle(next_id()?);
            entries.insert(
                handle,
                Arc::new(ListenerEntry {
                    listener: Arc::new(tokio::sync::Mutex::new(Some(listener))),
                    owner: owner.clone(),
                    closed: closed.clone(),
                }),
            );
            handle
        };
        let store = Arc::downgrade(self);
        tokio::spawn(async move {
            let deadline = async {
                match owner.deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = closed.cancelled() => return,
                _ = owner.cancel.cancelled() => {},
                _ = deadline => {},
            }
            if let Some(store) = store.upgrade()
                && let Ok(mut entries) = store.listeners.lock()
                && let Some(entry) = entries.remove(&handle)
            {
                entry.closed.cancel();
            }
        });
        Ok(handle)
    }

    fn listener(&self, ctx: &OpContext, handle: ListenerHandle) -> Result<Arc<ListenerEntry>> {
        let entry = self
            .listeners
            .lock()
            .map_err(|_| lock_err())?
            .get(&handle)
            .cloned()
            .ok_or_else(|| missing_handle("listener"))?;
        if entry.owner.principal != ctx.principal {
            return Err(foreign_handle("listener"));
        }
        entry.owner.check()?;
        if entry.closed.is_cancelled() {
            return Err(HostError::known(
                ErrorCategory::Cancelled,
                "listener handle closed",
            ));
        }
        Ok(entry)
    }

    fn close_listener(&self, ctx: &OpContext, handle: ListenerHandle) -> Result<()> {
        let entry = {
            let mut entries = self.listeners.lock().map_err(|_| lock_err())?;
            let existing = entries
                .get(&handle)
                .ok_or_else(|| missing_handle("listener"))?;
            if existing.owner.principal != ctx.principal {
                return Err(foreign_handle("listener"));
            }
            entries
                .remove(&handle)
                .ok_or_else(|| missing_handle("listener"))?
        };
        entry.closed.cancel();
        Ok(())
    }

    fn insert_udp_socket(
        self: &Arc<Self>,
        socket: UdpSocket,
        owner: OpContext,
    ) -> Result<UdpSocketHandle> {
        owner.check()?;
        let closed = CancellationToken::new();
        let handle = {
            let mut entries = self.udp_sockets.lock().map_err(|_| lock_err())?;
            let handle = UdpSocketHandle(next_id()?);
            entries.insert(
                handle,
                Arc::new(UdpSocketEntry {
                    socket: Arc::new(socket),
                    owner: owner.clone(),
                    closed: closed.clone(),
                }),
            );
            handle
        };
        let store = Arc::downgrade(self);
        tokio::spawn(async move {
            let deadline = async {
                match owner.deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = closed.cancelled() => return,
                _ = owner.cancel.cancelled() => {},
                _ = deadline => {},
            }
            if let Some(store) = store.upgrade()
                && let Ok(mut entries) = store.udp_sockets.lock()
                && let Some(entry) = entries.remove(&handle)
            {
                entry.closed.cancel();
            }
        });
        Ok(handle)
    }

    fn udp_socket(&self, ctx: &OpContext, handle: UdpSocketHandle) -> Result<Arc<UdpSocketEntry>> {
        let entry = self
            .udp_sockets
            .lock()
            .map_err(|_| lock_err())?
            .get(&handle)
            .cloned()
            .ok_or_else(|| missing_handle("udp socket"))?;
        if entry.owner.principal != ctx.principal {
            return Err(foreign_handle("udp socket"));
        }
        entry.owner.check()?;
        if entry.closed.is_cancelled() {
            return Err(HostError::known(
                ErrorCategory::Cancelled,
                "udp socket handle closed",
            ));
        }
        Ok(entry)
    }

    fn close_udp_socket(&self, ctx: &OpContext, handle: UdpSocketHandle) -> Result<()> {
        let entry = {
            let mut entries = self.udp_sockets.lock().map_err(|_| lock_err())?;
            let existing = entries
                .get(&handle)
                .ok_or_else(|| missing_handle("udp socket"))?;
            if existing.owner.principal != ctx.principal {
                return Err(foreign_handle("udp socket"));
            }
            entries
                .remove(&handle)
                .ok_or_else(|| missing_handle("udp socket"))?
        };
        entry.closed.cancel();
        Ok(())
    }
}

async fn run_owned_net<T>(
    ctx: &OpContext,
    owner: &OpContext,
    closed: &CancellationToken,
    work: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    ctx.check()?;
    owner.check()?;
    if closed.is_cancelled() {
        return Err(HostError::known(
            ErrorCategory::Cancelled,
            "network handle closed",
        ));
    }
    let owner_deadline = async {
        match owner.deadline {
            Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        _ = closed.cancelled() => Err(HostError::known(ErrorCategory::Cancelled, "network handle closed")),
        _ = owner.cancel.cancelled() => Err(HostError::known(ErrorCategory::Cancelled, "network handle owner cancelled")),
        _ = owner_deadline => Err(HostError::known(ErrorCategory::Timeout, "network handle owner deadline exceeded")),
        res = ctx.run(work) => res,
    }
}

#[async_trait]
impl NetApi for NativeHost {
    async fn resolve(&self, ctx: &OpContext, host: &str) -> Result<Vec<IpAddr>> {
        ctx.check()?;
        if host.is_empty() || host.contains('\0') {
            return Err(HostError::known(
                ErrorCategory::Conflict,
                "network hostname must be nonempty without NUL",
            ));
        }
        let policy = self.net.policy_snapshot()?;
        policy.check_resolve(host)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.net.record_resolved(host, &[ip]);
            return Ok(vec![ip]);
        }
        let host_owned = host.to_owned();
        let addrs = ctx
            .run(async move {
                let iter = tokio::net::lookup_host((host_owned.as_str(), 0)).await?;
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for addr in iter {
                    let ip = addr.ip();
                    if seen.insert(ip) {
                        out.push(ip);
                    }
                }
                Ok(out)
            })
            .await?;
        self.net.record_resolved(host, &addrs);
        Ok(addrs)
    }

    async fn connect_tcp(&self, ctx: &OpContext, address: SocketAddr) -> Result<SocketHandle> {
        ctx.check()?;
        let policy = self.net.policy_snapshot()?;
        let resolved_hosts = self.net.resolved_hosts_for(address.ip());
        policy.check_outbound("net.connect-tcp", address, &resolved_hosts)?;
        let stream = ctx
            .run(async move { TcpStream::connect(address).await.map_err(HostError::from) })
            .await?;
        self.net.insert_tcp_socket(stream, ctx.clone())
    }

    async fn listen_tcp(&self, ctx: &OpContext, address: SocketAddr) -> Result<ListenerHandle> {
        ctx.check()?;
        let policy = self.net.policy_snapshot()?;
        policy.check_bind("net.listen-tcp", address, false)?;
        let listener = ctx
            .run(async move { TcpListener::bind(address).await.map_err(HostError::from) })
            .await?;
        self.net.insert_listener(listener, ctx.clone())
    }

    async fn accept(
        &self,
        ctx: &OpContext,
        listener_handle: ListenerHandle,
    ) -> Result<(SocketHandle, SocketAddr)> {
        ctx.check()?;
        let entry = self.net.listener(ctx, listener_handle)?;
        let accepted = run_owned_net(ctx, &entry.owner, &entry.closed, async {
            let guard = entry.listener.lock().await;
            let Some(listener) = guard.as_ref() else {
                return Err(HostError::known(
                    ErrorCategory::NotFound,
                    "closed listener handle",
                ));
            };
            listener.accept().await.map_err(HostError::from)
        })
        .await?;
        let (stream, peer) = accepted;
        let socket_handle = self.net.insert_tcp_socket(stream, ctx.clone())?;
        Ok((socket_handle, peer))
    }

    async fn read(&self, ctx: &OpContext, socket: SocketHandle, max: usize) -> Result<Bytes> {
        ctx.check()?;
        let entry = self.net.tcp_socket(ctx, socket)?;
        if max == 0 {
            return Ok(Bytes::new());
        }
        let max = max.min(MAX_TCP_READ_BYTES);
        run_owned_net(ctx, &entry.owner, &entry.closed, async {
            let mut guard = entry.reader.lock().await;
            let Some(reader) = guard.as_mut() else {
                return Err(HostError::known(
                    ErrorCategory::NotFound,
                    "closed socket handle",
                ));
            };
            let mut buf = vec![0u8; max];
            let n = reader.read(&mut buf).await?;
            buf.truncate(n);
            Ok(Bytes::from(buf))
        })
        .await
    }

    async fn write(&self, ctx: &OpContext, socket: SocketHandle, data: Bytes) -> Result<usize> {
        ctx.check()?;
        if data.len() > MAX_TCP_WRITE_BYTES {
            return Err(HostError::known(
                ErrorCategory::Io,
                "network TCP write chunk exceeds backend limit",
            ));
        }
        let entry = self.net.tcp_socket(ctx, socket)?;
        if data.is_empty() {
            return Ok(0);
        }
        run_owned_net(ctx, &entry.owner, &entry.closed, async {
            let mut guard = entry.writer.lock().await;
            let Some(writer) = guard.as_mut() else {
                return Err(HostError::known(
                    ErrorCategory::NotFound,
                    "closed socket handle",
                ));
            };
            writer.write(&data).await.map_err(HostError::from)
        })
        .await
    }

    async fn close_socket(&self, ctx: &OpContext, socket: SocketHandle) -> Result<()> {
        self.net.close_tcp_socket(ctx, socket)
    }

    async fn close_listener(&self, ctx: &OpContext, listener: ListenerHandle) -> Result<()> {
        self.net.close_listener(ctx, listener)
    }

    async fn bind_udp(&self, ctx: &OpContext, address: SocketAddr) -> Result<UdpSocketHandle> {
        ctx.check()?;
        let policy = self.net.policy_snapshot()?;
        policy.check_bind("net.bind-udp", address, true)?;
        let socket = ctx
            .run(async move { UdpSocket::bind(address).await.map_err(HostError::from) })
            .await?;
        self.net.insert_udp_socket(socket, ctx.clone())
    }

    async fn send_to(
        &self,
        ctx: &OpContext,
        socket: UdpSocketHandle,
        address: SocketAddr,
        data: Bytes,
    ) -> Result<usize> {
        ctx.check()?;
        if data.len() > MAX_UDP_PAYLOAD_BYTES {
            return Err(HostError::known(
                ErrorCategory::Io,
                "UDP datagram exceeds maximum payload bytes",
            ));
        }
        let policy = self.net.policy_snapshot()?;
        let resolved_hosts = self.net.resolved_hosts_for(address.ip());
        policy.check_outbound("net.send-to", address, &resolved_hosts)?;
        let entry = self.net.udp_socket(ctx, socket)?;
        run_owned_net(ctx, &entry.owner, &entry.closed, async {
            entry
                .socket
                .send_to(&data, address)
                .await
                .map_err(HostError::from)
        })
        .await
    }

    async fn recv_from(
        &self,
        ctx: &OpContext,
        socket: UdpSocketHandle,
        max: usize,
    ) -> Result<Datagram> {
        ctx.check()?;
        let entry = self.net.udp_socket(ctx, socket)?;
        let cap = max.clamp(1, MAX_UDP_PAYLOAD_BYTES);
        run_owned_net(ctx, &entry.owner, &entry.closed, async {
            let mut buf = vec![0u8; cap];
            let (n, addr) = entry.socket.recv_from(&mut buf).await?;
            buf.truncate(n);
            Ok(Datagram {
                addr,
                data: Bytes::from(buf),
            })
        })
        .await
    }

    async fn close_udp(&self, ctx: &OpContext, socket: UdpSocketHandle) -> Result<()> {
        self.net.close_udp_socket(ctx, socket)
    }
}
