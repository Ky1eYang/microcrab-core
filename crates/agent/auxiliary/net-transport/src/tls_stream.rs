//! TCP + Rustls async stream wrapper over `microcrab:host/net@0.2.0`.
//! Uses `UnbufferedClientConnection` (`rustls` without `std`) so `wasm32-unknown-unknown`
//! never references `UnixTime::now()`, and never holds a `RefCell` borrow across `.await`.
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::poll_fn,
    net::IpAddr,
    rc::Rc,
    sync::Arc,
    task::{Poll, Waker},
};
use rustls::{
    ClientConfig, RootCertStore,
    client::UnbufferedClientConnection,
    pki_types::ServerName,
    unbuffered::{ConnectionState, EncodeError, EncryptError},
};
use crate::entropy::SessionTimeProvider;
use crate::exports::microcrab::auxiliary::net_transport::TransportError;
use crate::microcrab::host::net::{self, SocketAddr, SocketHandle};
use crate::microcrab::host::types::{ErrorCategory, HostError};

pub fn map_host_error(err: HostError) -> TransportError {
    match err.category {
        ErrorCategory::Permission => TransportError::Denied,
        ErrorCategory::Unsupported => TransportError::Unsupported,
        ErrorCategory::Cancelled => TransportError::Cancelled,
        ErrorCategory::Timeout => TransportError::Timeout,
        ErrorCategory::Conflict => TransportError::InvalidRequest,
        ErrorCategory::NotFound | ErrorCategory::Io => TransportError::Io,
    }
}

async fn resolve_ip(host: &str) -> Result<String, TransportError> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let addrs = net::resolve(host.to_owned()).await.map_err(map_host_error)?;
    addrs.into_iter().next().ok_or(TransportError::Io)
}

#[derive(Default)]
struct WriteQueue {
    locked: bool,
    waiters: VecDeque<Waker>,
}

struct WriteGuard {
    queue: Rc<RefCell<WriteQueue>>,
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        let next = {
            let mut q = self.queue.borrow_mut();
            q.locked = false;
            q.waiters.pop_front()
        };
        if let Some(waker) = next {
            waker.wake();
        }
    }
}

struct TlsState {
    conn: UnbufferedClientConnection,
    incoming_tls: Vec<u8>,
    outgoing_tls: Vec<u8>,
    peer_closed: bool,
    closed: bool,
}

#[derive(Clone)]
pub struct SharedIo {
    socket: SocketHandle,
    close_sent: Rc<Cell<bool>>,
    rx_buf: Rc<RefCell<Vec<u8>>>,
    write_queue: Rc<RefCell<WriteQueue>>,
    tls: Option<Rc<RefCell<TlsState>>>,
}

enum StepEffect {
    Continue,
    Transmit(Vec<u8>),
    NeedRead,
    ReadyWrite,
    PeerClosed,
}

impl SharedIo {
    fn new(socket: SocketHandle) -> Self {
        Self {
            socket,
            close_sent: Rc::new(Cell::new(false)),
            rx_buf: Rc::new(RefCell::new(Vec::new())),
            write_queue: Rc::new(RefCell::new(WriteQueue::default())),
            tls: None,
        }
    }

    pub async fn wait_for_receive_timeout(&self, timeout_ms: u32) -> Result<(), TransportError> {
        net::wait_for_receive_timeout(self.socket, timeout_ms)
            .await
            .map_err(map_host_error)
    }

    pub async fn connect(host: &str, port: u16, use_tls: bool) -> Result<Self, TransportError> {
        let ip = resolve_ip(host).await?;
        let socket = net::connect_tcp(SocketAddr { host: ip, port })
            .await
            .map_err(map_host_error)?;

        let mut io = Self::new(socket);

        if !use_tls {
            return Ok(io);
        }

        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let server_name = match ServerName::try_from(clean_host.to_owned()) {
            Ok(name) => name,
            Err(_) => {
                let _ = net::close_socket(socket).await;
                return Err(TransportError::InvalidRequest);
            }
        };

        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = match ClientConfig::builder_with_details(
            Arc::new(rustls_rustcrypto::provider()),
            Arc::new(SessionTimeProvider),
        )
        .with_safe_default_protocol_versions()
        {
            Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
            Err(_) => {
                let _ = net::close_socket(socket).await;
                return Err(TransportError::Io);
            }
        };

        let conn = match UnbufferedClientConnection::new(Arc::new(config), server_name) {
            Ok(conn) => conn,
            Err(_) => {
                let _ = net::close_socket(socket).await;
                return Err(TransportError::Io);
            }
        };

        io.tls = Some(Rc::new(RefCell::new(TlsState {
            conn,
            incoming_tls: Vec::new(),
            outgoing_tls: Vec::new(),
            peer_closed: false,
            closed: false,
        })));

        if let Err(err) = io.finish_handshake().await {
            let _ = net::close_socket(socket).await;
            return Err(err);
        }
        Ok(io)
    }

    async fn acquire_write(&self) -> WriteGuard {
        let mut registered = false;
        poll_fn(|cx| {
            let mut q = self.write_queue.borrow_mut();
            if !q.locked {
                q.locked = true;
                Poll::Ready(())
            } else {
                if !registered {
                    q.waiters.push_back(cx.waker().clone());
                    registered = true;
                } else {
                    // Replace/refresh waker in case executor moved the task.
                    if let Some(last) = q.waiters.back_mut() {
                        *last = cx.waker().clone();
                    }
                }
                Poll::Pending
            }
        })
        .await;
        WriteGuard {
            queue: self.write_queue.clone(),
        }
    }

    async fn write_raw_locked(&self, mut data: &[u8]) -> Result<(), TransportError> {
        while !data.is_empty() {
            let chunk_len = data.len().min(65_536);
            let written = net::write(self.socket, data[..chunk_len].to_vec())
                .await
                .map_err(map_host_error)? as usize;
            if written == 0 {
                return Err(TransportError::Closed);
            }
            data = &data[written.min(chunk_len)..];
        }
        Ok(())
    }

    async fn write_raw(&self, data: &[u8]) -> Result<(), TransportError> {
        let _guard = self.acquire_write().await;
        self.write_raw_locked(data).await
    }

    fn advance_tls(&self, tls: &Rc<RefCell<TlsState>>) -> Result<StepEffect, TransportError> {
        let mut st = tls.borrow_mut();
        let TlsState {
            conn,
            incoming_tls,
            outgoing_tls,
            peer_closed,
            closed,
        } = &mut *st;
        let status = conn.process_tls_records(incoming_tls);
        let mut discard = status.discard;
        let mut decrypted = Vec::new();

        let effect = match status.state {
            Ok(ConnectionState::ReadTraffic(mut rt)) => {
                while let Some(res) = rt.next_record() {
                    let rec = res.map_err(|_| TransportError::Io)?;
                    discard += rec.discard;
                    decrypted.extend_from_slice(rec.payload);
                }
                StepEffect::Continue
            }
            Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                let mut scratch = vec![0u8; 4096];
                let written = match enc.encode(&mut scratch) {
                    Ok(n) => n,
                    Err(EncodeError::InsufficientSize(ins)) => {
                        scratch.resize(ins.required_size, 0);
                        enc.encode(&mut scratch).map_err(|_| TransportError::Io)?
                    }
                    Err(_) => return Err(TransportError::Io),
                };
                outgoing_tls.extend_from_slice(&scratch[..written]);
                StepEffect::Continue
            }
            Ok(ConnectionState::TransmitTlsData(tx)) => {
                tx.done();
                StepEffect::Transmit(std::mem::take(outgoing_tls))
            }
            Ok(ConnectionState::BlockedHandshake) => StepEffect::NeedRead,
            Ok(ConnectionState::WriteTraffic(_)) => StepEffect::ReadyWrite,
            Ok(ConnectionState::PeerClosed) => {
                *peer_closed = true;
                StepEffect::PeerClosed
            }
            Ok(ConnectionState::Closed) => {
                *peer_closed = true;
                *closed = true;
                StepEffect::PeerClosed
            }
            Ok(_) => StepEffect::Continue,
            Err(_) => {
                incoming_tls.drain(..discard.min(incoming_tls.len()));
                return Err(TransportError::Denied);
            }
        };

        if discard > 0 {
            let n = discard.min(incoming_tls.len());
            incoming_tls.drain(..n);
        }
        drop(st);

        if !decrypted.is_empty() {
            self.rx_buf.borrow_mut().extend_from_slice(&decrypted);
        }
        Ok(effect)
    }

    async fn finish_handshake(&self) -> Result<(), TransportError> {
        let Some(tls) = &self.tls else {
            return Ok(());
        };
        loop {
            match self.advance_tls(tls)? {
                StepEffect::Continue => {}
                StepEffect::Transmit(wire) => {
                    if !wire.is_empty() {
                        self.write_raw(&wire).await?;
                    }
                }
                StepEffect::NeedRead => {
                    let chunk = net::read(self.socket, 16_384)
                        .await
                        .map_err(map_host_error)?;
                    if chunk.is_empty() {
                        return Err(TransportError::Closed);
                    }
                    tls.borrow_mut().incoming_tls.extend_from_slice(&chunk);
                }
                StepEffect::ReadyWrite => return Ok(()),
                StepEffect::PeerClosed => return Err(TransportError::Closed),
            }
        }
    }

    pub async fn write_all(&self, data: &[u8]) -> Result<(), TransportError> {
        let Some(tls) = &self.tls else {
            return self.write_raw(data).await;
        };
        let _guard = self.acquire_write().await;

        let mut offset = 0usize;
        let mut scratch = vec![0u8; 16_384 + 512];
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(16_384);
            let slice = &data[offset..offset + chunk_len];

            enum WriteStep {
                Encrypted(Vec<u8>, usize),
                Transmit(Vec<u8>),
                Retry,
                NeedRead,
                Closed,
            }

            let wire_opt = {
                let mut st = tls.borrow_mut();
                if st.closed {
                    return Err(TransportError::Closed);
                }
                let TlsState {
                    conn,
                    incoming_tls,
                    outgoing_tls,
                    peer_closed,
                    closed,
                } = &mut *st;
                let status = conn.process_tls_records(incoming_tls);
                let mut discard = status.discard;
                let mut decrypted = Vec::new();

                let step = match status.state {
                    Ok(ConnectionState::WriteTraffic(mut wt)) => {
                        let encrypted_len = match wt.encrypt(slice, &mut scratch) {
                            Ok(n) => n,
                            Err(EncryptError::InsufficientSize(ins)) => {
                                scratch.resize(ins.required_size, 0);
                                wt.encrypt(slice, &mut scratch)
                                    .map_err(|_| TransportError::Io)?
                            }
                            Err(_) => return Err(TransportError::Io),
                        };
                        let mut combined = std::mem::take(outgoing_tls);
                        combined.extend_from_slice(&scratch[..encrypted_len]);
                        WriteStep::Encrypted(combined, chunk_len)
                    }
                    Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                        let mut tmp = vec![0u8; 4096];
                        let written = match enc.encode(&mut tmp) {
                            Ok(n) => n,
                            Err(EncodeError::InsufficientSize(ins)) => {
                                tmp.resize(ins.required_size, 0);
                                enc.encode(&mut tmp).map_err(|_| TransportError::Io)?
                            }
                            Err(_) => return Err(TransportError::Io),
                        };
                        outgoing_tls.extend_from_slice(&tmp[..written]);
                        WriteStep::Retry
                    }
                    Ok(ConnectionState::TransmitTlsData(tx)) => {
                        tx.done();
                        WriteStep::Transmit(std::mem::take(outgoing_tls))
                    }
                    Ok(ConnectionState::ReadTraffic(mut rt)) => {
                        while let Some(res) = rt.next_record() {
                            let rec = res.map_err(|_| TransportError::Io)?;
                            discard += rec.discard;
                            decrypted.extend_from_slice(rec.payload);
                        }
                        WriteStep::Retry
                    }
                    Ok(ConnectionState::BlockedHandshake) => WriteStep::NeedRead,
                    Ok(ConnectionState::PeerClosed) => {
                        *peer_closed = true;
                        WriteStep::Retry
                    }
                    Ok(ConnectionState::Closed) => {
                        *peer_closed = true;
                        *closed = true;
                        WriteStep::Closed
                    }
                    Ok(_) => WriteStep::Retry,
                    Err(_) => {
                        incoming_tls.drain(..discard.min(incoming_tls.len()));
                        return Err(TransportError::Io);
                    }
                };

                if discard > 0 {
                    let n = discard.min(incoming_tls.len());
                    incoming_tls.drain(..n);
                }
                drop(st);
                if !decrypted.is_empty() {
                    self.rx_buf.borrow_mut().extend_from_slice(&decrypted);
                }
                step
            };

            match wire_opt {
                WriteStep::Encrypted(wire, consumed) => {
                    self.write_raw_locked(&wire).await?;
                    offset += consumed;
                }
                WriteStep::Transmit(wire) => {
                    if !wire.is_empty() {
                        self.write_raw_locked(&wire).await?;
                    }
                }
                WriteStep::Retry => {}
                WriteStep::NeedRead => {
                    let chunk = net::read(self.socket, 16_384)
                        .await
                        .map_err(map_host_error)?;
                    if chunk.is_empty() {
                        return Err(TransportError::Closed);
                    }
                    tls.borrow_mut().incoming_tls.extend_from_slice(&chunk);
                }
                WriteStep::Closed => return Err(TransportError::Closed),
            }
        }
        Ok(())
    }

    fn take_rx(&self, cap: usize) -> Option<Vec<u8>> {
        let mut pre = self.rx_buf.borrow_mut();
        if pre.is_empty() {
            return None;
        }
        if pre.len() <= cap {
            Some(std::mem::take(&mut *pre))
        } else {
            Some(pre.drain(..cap).collect())
        }
    }

    pub async fn read_chunk(&self, max: u32) -> Result<Vec<u8>, TransportError> {
        let cap = (max as usize).max(1);
        if let Some(chunk) = self.take_rx(cap) {
            return Ok(chunk);
        }

        let Some(tls) = &self.tls else {
            return net::read(self.socket, max).await.map_err(map_host_error);
        };

        loop {
            if let Some(chunk) = self.take_rx(cap) {
                return Ok(chunk);
            }
            if tls.borrow().peer_closed {
                return Ok(Vec::new());
            }

            let step = match self.advance_tls(tls) {
                Ok(step) => step,
                Err(_) => return Err(TransportError::Io),
            };
            if let Some(chunk) = self.take_rx(cap) {
                return Ok(chunk);
            }

            match step {
                StepEffect::Continue => {}
                StepEffect::Transmit(wire) => {
                    if !wire.is_empty() {
                        self.write_raw(&wire).await?;
                    }
                }
                StepEffect::PeerClosed => {
                    if let Some(chunk) = self.take_rx(cap) {
                        return Ok(chunk);
                    }
                    return Ok(Vec::new());
                }
                StepEffect::NeedRead | StepEffect::ReadyWrite => {
                    let wire = net::read(self.socket, 65_536)
                        .await
                        .map_err(map_host_error)?;
                    if wire.is_empty() {
                        tls.borrow_mut().peer_closed = true;
                        return Ok(Vec::new());
                    }
                    tls.borrow_mut().incoming_tls.extend_from_slice(&wire);
                }
            }
        }
    }

    // Foreground invalidation and stream teardown can race on the same socket.
    // Claim the Host close only at dispatch, after any cancellable TLS writes.
    fn take_close(&self) -> Option<SocketHandle> {
        (!self.close_sent.replace(true)).then_some(self.socket)
    }

    pub async fn close(&self) -> Result<(), TransportError> {
        if let Some(tls) = &self.tls {
            let _guard = self.acquire_write().await;
            let wire_opt = {
                let mut st = tls.borrow_mut();
                if st.closed {
                    None
                } else {
                    let TlsState {
                        conn,
                        incoming_tls,
                        outgoing_tls,
                        ..
                    } = &mut *st;
                    let status = conn.process_tls_records(incoming_tls);
                    let discard = status.discard;
                    let mut out = std::mem::take(outgoing_tls);
                    if let Ok(ConnectionState::WriteTraffic(mut wt)) = status.state {
                        let mut scratch = [0u8; 256];
                        if let Ok(n) = wt.queue_close_notify(&mut scratch) {
                            out.extend_from_slice(&scratch[..n]);
                        }
                    }
                    if discard > 0 {
                        let n = discard.min(incoming_tls.len());
                        incoming_tls.drain(..n);
                    }
                    st.closed = true;
                    if out.is_empty() { None } else { Some(out) }
                }
            };
            if let Some(wire) = wire_opt {
                let _ = self.write_raw_locked(&wire).await;
            }
        }
        if let Some(socket) = self.take_close() {
            net::close_socket(socket).await.map_err(map_host_error)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreground_and_stream_share_one_close_per_socket_generation() {
        for stream_first in [false, true] {
            let foreground = SharedIo::new(SocketHandle { id: 7 });
            let stream = foreground.clone();
            let (first, second) = if stream_first {
                (&stream, &foreground)
            } else {
                (&foreground, &stream)
            };
            assert_eq!(first.take_close().map(|socket| socket.id), Some(7));
            assert!(second.take_close().is_none());
            assert!(first.take_close().is_none());
        }
    }
}
