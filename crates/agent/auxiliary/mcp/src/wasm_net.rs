//! WASM TCP + Rustls HTTP transport and Session-backed entropy/clock for `wasm32-unknown-unknown`.
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::poll_fn,
    net::IpAddr,
    pin::pin,
    rc::Rc,
    sync::Arc,
    task::{Poll, Waker},
    time::Duration,
};
use futures_util::future::{Either, select};
use rustls::{
    ClientConfig, RootCertStore,
    client::UnbufferedClientConnection,
    pki_types::{ServerName, UnixTime},
    time_provider::TimeProvider,
    unbuffered::{ConnectionState, EncodeError, EncryptError},
};

use crate::auth::Clock;
use crate::component::microcrab::host::net::{self, SocketAddr, SocketHandle};
use crate::component::microcrab::host::types::{ErrorCategory, HostError};
use crate::component::microcrab::session::session::eval_rhai;
use crate::error::McpError;
use crate::http::{
    HttpRequest, HttpResponse, HttpTransport, MAX_HEADER_BYTES, build_http_request_bytes,
    decode_chunked, find_header_end, parse_http_response_head,
};

thread_local! {
    static ENTROPY_POOL: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn refill_entropy_pool(pool: &mut Vec<u8>) -> Result<(), getrandom::Error> {
    let json =
        eval_rhai("session::random_bytes(32)", None).map_err(|_| getrandom::Error::UNEXPECTED)?;
    let hex: String = serde_json::from_str(&json).map_err(|_| getrandom::Error::UNEXPECTED)?;
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(getrandom::Error::UNEXPECTED);
    }
    pool.reserve(32);
    for pair in bytes.chunks_exact(2) {
        let hi = decode_hex_nibble(pair[0]).ok_or(getrandom::Error::UNEXPECTED)?;
        let lo = decode_hex_nibble(pair[1]).ok_or(getrandom::Error::UNEXPECTED)?;
        pool.push((hi << 4) | lo);
    }
    Ok(())
}

/// Custom `getrandom` v0.4 hook invoked synchronously by `rustls` (zero WASI imports).
#[unsafe(no_mangle)]
pub unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    if len == 0 {
        return Ok(());
    }
    if dest.is_null() {
        return Err(getrandom::Error::UNEXPECTED);
    }
    let out = unsafe { std::slice::from_raw_parts_mut(dest, len) };
    ENTROPY_POOL.with(|cell| {
        let mut pool = cell.borrow_mut();
        let mut offset = 0usize;
        while offset < out.len() {
            if pool.is_empty() {
                refill_entropy_pool(&mut pool)?;
            }
            let take = (out.len() - offset).min(pool.len());
            let drain_start = pool.len() - take;
            out[offset..offset + take].copy_from_slice(&pool[drain_start..]);
            pool.truncate(drain_start);
            offset += take;
        }
        Ok(())
    })
}

pub(crate) fn now_unix_ms() -> Result<u64, McpError> {
    let json = eval_rhai("session::now_unix_ms()", None)
        .map_err(|err| McpError::io(format!("session clock unavailable: {}", err.message)))?;
    let ms: i64 = serde_json::from_str(&json)
        .map_err(|err| McpError::io(format!("invalid session clock response: {err}")))?;
    u64::try_from(ms).map_err(|_| McpError::io("negative session clock timestamp"))
}

#[derive(Debug)]
struct SessionTimeProvider;

impl TimeProvider for SessionTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        now_unix_ms()
            .ok()
            .map(|ms| UnixTime::since_unix_epoch(Duration::from_millis(ms)))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct WasmClock;

impl Clock for WasmClock {
    fn now_unix_ms(&self) -> Result<u64, McpError> {
        now_unix_ms()
    }
}

pub(crate) fn map_host_error(err: HostError) -> McpError {
    match err.category {
        ErrorCategory::Permission => McpError::denied(err.message),
        ErrorCategory::Unsupported => McpError::unsupported(err.message),
        ErrorCategory::Cancelled => McpError::cancelled(err.message),
        ErrorCategory::Timeout => McpError::timeout(err.message),
        ErrorCategory::Conflict => McpError::invalid_request(err.message),
        ErrorCategory::NotFound | ErrorCategory::Io => McpError::io(err.message),
    }
}

async fn resolve_ip(host: &str) -> Result<String, McpError> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let addrs = net::resolve(host.to_owned()).await.map_err(map_host_error)?;
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| McpError::io("DNS resolution returned no addresses"))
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
struct SharedIo {
    socket: SocketHandle,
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
    async fn connect(host: &str, port: u16, use_tls: bool) -> Result<Self, McpError> {
        let ip = resolve_ip(host).await?;
        let socket = net::connect_tcp(SocketAddr { host: ip, port })
            .await
            .map_err(map_host_error)?;

        let write_queue = Rc::new(RefCell::new(WriteQueue::default()));
        let io = Self {
            socket,
            rx_buf: Rc::new(RefCell::new(Vec::new())),
            write_queue: write_queue.clone(),
            tls: None,
        };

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
                return Err(McpError::invalid_request("invalid TLS server name"));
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
                return Err(McpError::io("failed initializing TLS client configuration"));
            }
        };

        let conn = match UnbufferedClientConnection::new(Arc::new(config), server_name) {
            Ok(conn) => conn,
            Err(_) => {
                let _ = net::close_socket(socket).await;
                return Err(McpError::io("failed creating TLS client connection"));
            }
        };

        let tls_io = Self {
            socket,
            rx_buf: Rc::new(RefCell::new(Vec::new())),
            write_queue,
            tls: Some(Rc::new(RefCell::new(TlsState {
                conn,
                incoming_tls: Vec::new(),
                outgoing_tls: Vec::new(),
                peer_closed: false,
                closed: false,
            }))),
        };

        if let Err(err) = tls_io.finish_handshake().await {
            let _ = net::close_socket(socket).await;
            return Err(err);
        }
        Ok(tls_io)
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
                } else if let Some(last) = q.waiters.back_mut() {
                    *last = cx.waker().clone();
                }
                Poll::Pending
            }
        })
        .await;
        WriteGuard {
            queue: self.write_queue.clone(),
        }
    }

    async fn write_raw_locked(&self, mut data: &[u8]) -> Result<(), McpError> {
        while !data.is_empty() {
            let chunk_len = data.len().min(65_536);
            let written = net::write(self.socket, data[..chunk_len].to_vec())
                .await
                .map_err(map_host_error)? as usize;
            if written == 0 {
                return Err(McpError::closed("socket closed during write"));
            }
            data = &data[written.min(chunk_len)..];
        }
        Ok(())
    }

    async fn write_raw(&self, data: &[u8]) -> Result<(), McpError> {
        let _guard = self.acquire_write().await;
        self.write_raw_locked(data).await
    }

    fn advance_tls(&self, tls: &Rc<RefCell<TlsState>>) -> Result<StepEffect, McpError> {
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
                    let rec = res.map_err(|_| McpError::io("TLS read error"))?;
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
                        enc.encode(&mut scratch)
                            .map_err(|_| McpError::io("TLS encode error"))?
                    }
                    Err(_) => return Err(McpError::io("TLS encode error")),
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
            Err(err) => {
                incoming_tls.drain(..discard.min(incoming_tls.len()));
                return Err(McpError::denied(format!("TLS handshake/record error: {err}")));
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

    async fn finish_handshake(&self) -> Result<(), McpError> {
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
                        return Err(McpError::closed("peer closed during TLS handshake"));
                    }
                    tls.borrow_mut().incoming_tls.extend_from_slice(&chunk);
                }
                StepEffect::ReadyWrite => return Ok(()),
                StepEffect::PeerClosed => {
                    return Err(McpError::closed("peer closed during TLS handshake"));
                }
            }
        }
    }

    async fn write_all(&self, data: &[u8]) -> Result<(), McpError> {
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
                    return Err(McpError::closed("TLS stream closed"));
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
                                    .map_err(|_| McpError::io("TLS encrypt error"))?
                            }
                            Err(_) => return Err(McpError::io("TLS encrypt error")),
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
                                enc.encode(&mut tmp)
                                    .map_err(|_| McpError::io("TLS encode error"))?
                            }
                            Err(_) => return Err(McpError::io("TLS encode error")),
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
                            let rec = res.map_err(|_| McpError::io("TLS read error"))?;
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
                        return Err(McpError::io("TLS write error"));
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
                        return Err(McpError::closed("peer closed during TLS write"));
                    }
                    tls.borrow_mut().incoming_tls.extend_from_slice(&chunk);
                }
                WriteStep::Closed => return Err(McpError::closed("TLS stream closed")),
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

    async fn read_chunk(&self, max: u32) -> Result<Vec<u8>, McpError> {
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

            let step = self.advance_tls(tls)?;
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

    async fn read_chunk_bounded(
        &self,
        max: u32,
        deadline_ms: Option<u64>,
    ) -> Result<Vec<u8>, McpError> {
        let Some(deadline) = deadline_ms else {
            return self.read_chunk(max).await;
        };
        let now = now_unix_ms()?;
        if now >= deadline {
            return Err(McpError::timeout("HTTP request exceeded timeout-ms"));
        }
        let rem = u32::try_from(deadline - now).unwrap_or(u32::MAX).max(1);
        let read_fut = pin!(self.read_chunk(max));
        let wait_fut = pin!(net::wait_for_receive_timeout(self.socket, rem));
        match select(read_fut, wait_fut).await {
            Either::Left((res, _)) => res,
            Either::Right((wait_res, _)) => match wait_res {
                Ok(()) => Err(McpError::timeout("HTTP request exceeded timeout-ms")),
                Err(host_err) => Err(map_host_error(host_err)),
            },
        }
    }

    async fn close(&self) -> Result<(), McpError> {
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
        net::close_socket(self.socket).await.map_err(map_host_error)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct WasmHttpTransport;

impl HttpTransport for WasmHttpTransport {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, McpError> {
        let (endpoint, wire) = build_http_request_bytes(&req)?;
        let deadline_ms = match req.timeout_ms {
            Some(ms) if ms > 0 => Some(now_unix_ms()?.saturating_add(u64::from(ms))),
            Some(_) => return Err(McpError::invalid_request("timeout-ms must be greater than zero")),
            None => None,
        };
        let io = SharedIo::connect(&endpoint.host, endpoint.port, endpoint.use_tls).await?;
        let result = perform_http(&io, &wire, req.max_response_bytes, deadline_ms).await;
        let _ = io.close().await;
        result
    }
}

async fn perform_http(
    io: &SharedIo,
    wire: &[u8],
    max_bytes: usize,
    deadline_ms: Option<u64>,
) -> Result<HttpResponse, McpError> {
    io.write_all(wire).await?;

    let mut raw = Vec::new();
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(McpError::limit("HTTP response headers exceeded 64 KiB"));
        }
        let chunk = io.read_chunk_bounded(16_384, deadline_ms).await?;
        if chunk.is_empty() {
            return Err(McpError::closed("peer closed before sending HTTP headers"));
        }
        raw.extend_from_slice(&chunk);
    };

    let (status, headers, content_length, is_chunked) =
        parse_http_response_head(&raw[..header_end])?;
    if let Some(len) = content_length
        && len > max_bytes
    {
        return Err(McpError::limit(
            "HTTP Content-Length exceeds max-response-bytes",
        ));
    }

    let mut body_raw = raw[header_end..].to_vec();
    let body = if is_chunked {
        loop {
            if let Some(decoded) = decode_chunked(&body_raw, max_bytes)? {
                break decoded;
            }
            if body_raw.len() > max_bytes.saturating_add(MAX_HEADER_BYTES) {
                return Err(McpError::limit(
                    "HTTP chunked body exceeded max-response-bytes",
                ));
            }
            let chunk = io.read_chunk_bounded(65_536, deadline_ms).await?;
            if chunk.is_empty() {
                return Err(McpError::io("unexpected EOF during chunked HTTP response"));
            }
            body_raw.extend_from_slice(&chunk);
        }
    } else if let Some(expected) = content_length {
        while body_raw.len() < expected {
            let need = (expected - body_raw.len()).min(65_536) as u32;
            let chunk = io.read_chunk_bounded(need, deadline_ms).await?;
            if chunk.is_empty() {
                return Err(McpError::io(
                    "unexpected EOF before receiving Content-Length bytes",
                ));
            }
            body_raw.extend_from_slice(&chunk);
        }
        body_raw.truncate(expected);
        body_raw
    } else {
        loop {
            if body_raw.len() > max_bytes {
                return Err(McpError::limit("HTTP response body exceeded max-response-bytes"));
            }
            let chunk = io.read_chunk_bounded(65_536, deadline_ms).await?;
            if chunk.is_empty() {
                break;
            }
            if body_raw.len().saturating_add(chunk.len()) > max_bytes {
                return Err(McpError::limit("HTTP response body exceeded max-response-bytes"));
            }
            body_raw.extend_from_slice(&chunk);
        }
        body_raw
    };

    if body.len() > max_bytes {
        return Err(McpError::limit("HTTP response body exceeded max-response-bytes"));
    }

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}
