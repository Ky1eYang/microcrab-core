//! RFC 6455 WebSocket client, bounded frame queue, and `stream-job` background reader.
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::future::{Either, select};
use sha1::{Digest, Sha1};
use url::Url;
use wit_bindgen::rt::async_support::{FutureWriter, StreamWriter};
use crate::wit_future;
use crate::wit_stream;
use crate::entropy;
use crate::exports::microcrab::auxiliary::net_transport::{
    BudgetSnapshot, StreamHandles, TransportError, WsPullResult,
};
use crate::microcrab::session::types::{FailureKind, OutputChunk, ToolFailure};
use crate::tls_stream::SharedIo;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_INBOX_BYTES: usize = MAX_WS_MESSAGE_BYTES;
const MAX_INBOX_FRAMES: usize = 512;
const MAX_OUTBOUND_EVENTS: usize = 64;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const FOREGROUND_BUDGET_MS: u32 = 15_000;

fn tool_failure(code: &str, message: &str) -> ToolFailure {
    ToolFailure {
        kind: FailureKind::Failed,
        code: code.to_owned(),
        message: message.to_owned(),
        retryable: false,
    }
}

#[derive(Default)]
struct FrameAccumulator {
    wire: Vec<u8>,
    fragmented: Option<Vec<u8>>,
}

enum WsEvent {
    Text(String),
    Ping(Vec<u8>),
    Closed,
}

#[derive(PartialEq, Eq)]
enum DecodeStep {
    NeedMore,
}

fn try_decode_one(acc: &mut FrameAccumulator) -> Result<Result<WsEvent, DecodeStep>, TransportError> {
    let buf = &acc.wire;
    if buf.len() < 2 {
        return Ok(Err(DecodeStep::NeedMore));
    }
    let fin = (buf[0] & 0x80) != 0;
    let rsv = buf[0] & 0x70;
    if rsv != 0 {
        return Err(TransportError::Io);
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let len7 = buf[1] & 0x7f;

    let mut pos = 2usize;
    let payload_len: usize = match len7 {
        0..=125 => len7 as usize,
        126 => {
            if buf.len() < pos + 2 {
                return Ok(Err(DecodeStep::NeedMore));
            }
            let n = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            n
        }
        127 => {
            if buf.len() < pos + 8 {
                return Ok(Err(DecodeStep::NeedMore));
            }
            let n = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
            pos += 8;
            usize::try_from(n).map_err(|_| TransportError::Limit)?
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_WS_MESSAGE_BYTES {
        return Err(TransportError::Limit);
    }
    let mask_bytes = if masked {
        if buf.len() < pos + 4 {
            return Ok(Err(DecodeStep::NeedMore));
        }
        let m = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < pos + payload_len {
        return Ok(Err(DecodeStep::NeedMore));
    }

    let mut payload = buf[pos..pos + payload_len].to_vec();
    if let Some(mask) = mask_bytes {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    acc.wire.drain(..pos + payload_len);

    match opcode {
        0x8 => Ok(Ok(WsEvent::Closed)),
        0x9 => Ok(Ok(WsEvent::Ping(payload))),
        0xA => {
            // Pong control frame; continue decoding next frame if buffered.
            try_decode_one(acc)
        }
        0x1 => {
            if acc.fragmented.is_some() {
                return Err(TransportError::Io);
            }
            if fin {
                let text = String::from_utf8(payload).map_err(|_| TransportError::Io)?;
                Ok(Ok(WsEvent::Text(text)))
            } else {
                acc.fragmented = Some(payload);
                try_decode_one(acc)
            }
        }
        0x0 => {
            let Some(mut cur) = acc.fragmented.take() else {
                return Err(TransportError::Io);
            };
            if cur.len().saturating_add(payload.len()) > MAX_WS_MESSAGE_BYTES {
                return Err(TransportError::Limit);
            }
            cur.extend_from_slice(&payload);
            if fin {
                let text = String::from_utf8(cur).map_err(|_| TransportError::Io)?;
                Ok(Ok(WsEvent::Text(text)))
            } else {
                acc.fragmented = Some(cur);
                try_decode_one(acc)
            }
        }
        _ => Err(TransportError::Io),
    }
}

fn encode_frame(opcode: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut mask = [0u8; 4];
    entropy::random_bytes(&mut mask).map_err(|()| TransportError::Io)?;

    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    if payload.len() <= 125 {
        out.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    Ok(out)
}

enum ReadFrameOutcome {
    Text(String),
    Closed,
}

async fn read_next_ws_text_frame(
    io: &SharedIo,
    acc: &mut FrameAccumulator,
) -> Result<ReadFrameOutcome, TransportError> {
    loop {
        match try_decode_one(acc)? {
            Ok(WsEvent::Text(msg)) => return Ok(ReadFrameOutcome::Text(msg)),
            Ok(WsEvent::Ping(data)) => {
                let pong = encode_frame(0xA, &data)?;
                let _ = io.write_all(&pong).await;
                continue;
            }
            Ok(WsEvent::Closed) => {
                let close_reply = encode_frame(0x8, &[])?;
                let _ = io.write_all(&close_reply).await;
                return Ok(ReadFrameOutcome::Closed);
            }
            Err(DecodeStep::NeedMore) => {}
        }
        if acc.wire.len() > MAX_WS_MESSAGE_BYTES {
            return Err(TransportError::Limit);
        }
        let chunk = io.read_chunk(65_536).await?;
        if chunk.is_empty() {
            return Ok(ReadFrameOutcome::Closed);
        }
        acc.wire.extend_from_slice(&chunk);
    }
}

struct InnerState {
    closed: bool,
    stream_started: bool,
    inbox: VecDeque<String>,
    inbox_bytes: usize,
    outbound_events: VecDeque<OutputChunk>,
    terminal_override: Option<Result<(), ToolFailure>>,
    pull_waker: Option<Waker>,
    observer_waker: Option<Waker>,
    observer_paused: bool,
    control_waker: Option<Waker>,
    fg_acc: Option<FrameAccumulator>,
    wall_start_ms: u64,
}

impl InnerState {
    fn pop_inbox(&mut self) -> Option<String> {
        let message = self.inbox.pop_front()?;
        self.inbox_bytes -= message.len();
        Some(message)
    }
}

#[derive(Clone)]
struct ConnState {
    id: String,
    io: SharedIo,
    inner: Rc<RefCell<InnerState>>,
}

impl ConnState {
    fn wake_pull(&self) {
        if let Some(w) = self.inner.borrow_mut().pull_waker.take() {
            w.wake();
        }
    }

    fn wake_control(&self) {
        if let Some(w) = self.inner.borrow_mut().control_waker.take() {
            w.wake();
        }
    }

    fn wake_observer(&self) {
        let waker = self.inner.borrow_mut().observer_waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn mark_closed(&self) {
        {
            let mut st = self.inner.borrow_mut();
            st.closed = true;
        }
        self.wake_pull();
        self.wake_observer();
        self.wake_control();
    }

    fn poll_control(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut st = self.inner.borrow_mut();
        if st.closed || !st.outbound_events.is_empty() || st.terminal_override.is_some() {
            Poll::Ready(())
        } else {
            st.control_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

thread_local! {
    static CONNS: RefCell<HashMap<String, ConnState>> = RefCell::new(HashMap::new());
}

fn get_conn(id: &str) -> Result<ConnState, TransportError> {
    CONNS.with(|cell| {
        cell.borrow()
            .get(id)
            .cloned()
            .ok_or(TransportError::Stale)
    })
}

pub async fn ws_open(url_str: &str) -> Result<String, TransportError> {
    // Browser owns one live connection. A closed generation can be evicted
    // before a new handshake, while existing tasks keep their exact Rc.
    let busy = CONNS.with(|cell| {
        let mut connections = cell.borrow_mut();
        connections.retain(|_, conn| !conn.inner.borrow().closed);
        !connections.is_empty()
    });
    if busy {
        return Err(TransportError::Denied);
    }

    let url = Url::parse(url_str).map_err(|_| TransportError::InvalidRequest)?;
    let use_tls = match url.scheme() {
        "ws" => false,
        "wss" => true,
        _ => return Err(TransportError::InvalidRequest),
    };
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(TransportError::InvalidRequest);
    }
    let host = url.host_str().ok_or(TransportError::InvalidRequest)?;
    let port = url.port_or_known_default().ok_or(TransportError::InvalidRequest)?;
    let target = crate::http_client::request_target(url_str)?;
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };

    let mut key_raw = [0u8; 16];
    entropy::random_bytes(&mut key_raw).map_err(|()| TransportError::Io)?;
    let ws_key = STANDARD.encode(key_raw);

    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: microcrab-browser/0.1\r\n\r\n"
    );

    let io = SharedIo::connect(host, port, use_tls).await?;
    if let Err(err) = io.write_all(req.as_bytes()).await {
        let _ = io.close().await;
        return Err(err);
    }

    let mut raw = Vec::new();
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            let _ = io.close().await;
            return Err(TransportError::Limit);
        }
        match io.read_chunk(16_384).await {
            Ok(chunk) if !chunk.is_empty() => raw.extend_from_slice(&chunk),
            Ok(_) => {
                let _ = io.close().await;
                return Err(TransportError::Closed);
            }
            Err(err) => {
                let _ = io.close().await;
                return Err(err);
            }
        }
    };

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers);
    match parsed.parse(&raw[..header_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => {
            let _ = io.close().await;
            return Err(TransportError::Io);
        }
    }
    if parsed.code != Some(101) {
        let _ = io.close().await;
        return Err(TransportError::Io);
    }

    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    let mut accept_hdr: Option<&str> = None;
    for hdr in parsed.headers.iter() {
        let val = std::str::from_utf8(hdr.value).map_err(|_| TransportError::Io).unwrap_or("");
        if hdr.name.eq_ignore_ascii_case("upgrade") && val.eq_ignore_ascii_case("websocket") {
            has_upgrade = true;
        } else if hdr.name.eq_ignore_ascii_case("connection")
            && val.to_ascii_lowercase().contains("upgrade")
        {
            has_connection_upgrade = true;
        } else if hdr.name.eq_ignore_ascii_case("sec-websocket-accept") {
            accept_hdr = Some(val.trim());
        }
    }

    let mut hasher = Sha1::new();
    hasher.update(ws_key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    let expected_accept = STANDARD.encode(hasher.finalize());
    if !has_upgrade || !has_connection_upgrade || accept_hdr != Some(expected_accept.as_str()) {
        let _ = io.close().await;
        return Err(TransportError::Io);
    }

    let mut id_bytes = [0u8; 8];
    entropy::random_bytes(&mut id_bytes).map_err(|()| TransportError::Io)?;
    let id = format!(
        "conn_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id_bytes[0], id_bytes[1], id_bytes[2], id_bytes[3],
        id_bytes[4], id_bytes[5], id_bytes[6], id_bytes[7],
    );

    let acc = FrameAccumulator {
        wire: raw[header_end..].to_vec(),
        fragmented: None,
    };
    let now_ms = entropy::now_unix_ms().unwrap_or(0);
    let conn = ConnState {
        id: id.clone(),
        io,
        inner: Rc::new(RefCell::new(InnerState {
            closed: false,
            stream_started: false,
            inbox: VecDeque::new(),
            inbox_bytes: 0,
            outbound_events: VecDeque::new(),
            terminal_override: None,
            pull_waker: None,
            observer_waker: None,
            observer_paused: false,
            control_waker: None,
            fg_acc: Some(acc),
            wall_start_ms: now_ms,
        })),
    };
    CONNS.with(|cell| {
        cell.borrow_mut().insert(id.clone(), conn);
    });
    Ok(id)
}

pub fn ws_status(id: &str) -> Result<(), TransportError> {
    let conn = get_conn(id)?;
    if conn.inner.borrow().closed {
        Err(TransportError::Closed)
    } else {
        Ok(())
    }
}

pub async fn ws_send(id: &str, text: &str) -> Result<(), TransportError> {
    let conn = get_conn(id)?;
    if conn.inner.borrow().closed {
        return Err(TransportError::Closed);
    }
    let frame = encode_frame(0x1, text.as_bytes())?;
    conn.io.write_all(&frame).await
}

pub async fn ws_pull(
    id: &str,
    max_bytes: u32,
    soft_wait_ms: u32,
) -> Result<WsPullResult, TransportError> {
    let conn = get_conn(id)?;
    let stream_started = {
        let mut st = conn.inner.borrow_mut();
        if let Some(msg) = st.pop_inbox() {
            if msg.len() > max_bytes as usize {
                return Err(TransportError::Limit);
            }
            return Ok(WsPullResult::Message(msg));
        }
        if st.closed {
            return Ok(WsPullResult::Closed);
        }
        st.stream_started
    };

    if !stream_started {
        let mut acc = {
            let mut st = conn.inner.borrow_mut();
            st.fg_acc.take().unwrap_or_default()
        };
        if soft_wait_ms == 0 {
            loop {
                match try_decode_one(&mut acc) {
                    Ok(Ok(WsEvent::Text(msg))) => {
                        conn.inner.borrow_mut().fg_acc = Some(acc);
                        if msg.len() > max_bytes as usize {
                            return Err(TransportError::Limit);
                        }
                        return Ok(WsPullResult::Message(msg));
                    }
                    Ok(Ok(WsEvent::Ping(data))) => {
                        if let Ok(pong) = encode_frame(0xA, &data) {
                            let _ = conn.io.write_all(&pong).await;
                        }
                    }
                    Ok(Ok(WsEvent::Closed)) => {
                        conn.mark_closed();
                        return Ok(WsPullResult::Closed);
                    }
                    Ok(Err(DecodeStep::NeedMore)) => {
                        conn.inner.borrow_mut().fg_acc = Some(acc);
                        return Ok(WsPullResult::Empty);
                    }
                    Err(err) => {
                        conn.mark_closed();
                        return Err(err);
                    }
                }
            }
        }
        let res = read_next_ws_text_frame(&conn.io, &mut acc).await;
        match res {
            Ok(ReadFrameOutcome::Text(msg)) => {
                conn.inner.borrow_mut().fg_acc = Some(acc);
                if msg.len() > max_bytes as usize {
                    return Err(TransportError::Limit);
                }
                Ok(WsPullResult::Message(msg))
            }
            Ok(ReadFrameOutcome::Closed) => {
                conn.mark_closed();
                Ok(WsPullResult::Closed)
            }
            Err(err) => {
                conn.mark_closed();
                Err(err)
            }
        }
    } else if soft_wait_ms == 0 {
        Ok(WsPullResult::Empty)
    } else {
        let next = std::future::poll_fn(|cx| {
            let mut st = conn.inner.borrow_mut();
            if let Some(msg) = st.pop_inbox() {
                if msg.len() > max_bytes as usize {
                    return Poll::Ready(Err(TransportError::Limit));
                }
                return Poll::Ready(Ok(WsPullResult::Message(msg)));
            }
            if st.closed {
                return Poll::Ready(Ok(WsPullResult::Closed));
            }
            st.pull_waker = Some(cx.waker().clone());
            Poll::Pending
        });
        let timeout = conn.io.wait_for_receive_timeout(soft_wait_ms);
        match select(std::pin::pin!(next), std::pin::pin!(timeout)).await {
            Either::Left((result, _)) => {
                conn.inner.borrow_mut().pull_waker = None;
                result
            }
            Either::Right((result, _)) => {
                conn.inner.borrow_mut().pull_waker = None;
                result.map(|()| WsPullResult::Empty)
            }
        }
    }
}

pub fn ws_budget(id: &str) -> Result<BudgetSnapshot, TransportError> {
    let conn = get_conn(id)?;
    let st = conn.inner.borrow();
    if st.closed {
        return Err(TransportError::Closed);
    }
    let now = entropy::now_unix_ms().unwrap_or(st.wall_start_ms);
    let elapsed = u32::try_from(now.saturating_sub(st.wall_start_ms)).unwrap_or(u32::MAX);
    let rem = FOREGROUND_BUDGET_MS.saturating_sub(elapsed);
    Ok(BudgetSnapshot {
        transport_ms: rem,
        guest_ms: rem,
    })
}

pub fn ws_try_pull(id: &str, max_bytes: u32) -> Result<WsPullResult, TransportError> {
    let conn = get_conn(id)?;
    let mut state = conn.inner.borrow_mut();
    if let Some(message) = state.pop_inbox() {
        if message.len() > max_bytes as usize {
            return Err(TransportError::Limit);
        }
        return Ok(WsPullResult::Message(message));
    }
    Ok(if state.closed {
        WsPullResult::Closed
    } else {
        WsPullResult::Empty
    })
}

pub async fn ws_wait_ready(id: &str) -> Result<(), TransportError> {
    let conn = get_conn(id)?;
    std::future::poll_fn(|cx| {
        let mut state = conn.inner.borrow_mut();
        if state.closed {
            return Poll::Ready(Err(TransportError::Closed));
        }
        if !state.observer_paused && !state.inbox.is_empty() {
            return Poll::Ready(Ok(()));
        }
        state.observer_waker = Some(cx.waker().clone());
        Poll::Pending
    })
    .await
}

pub fn ws_pause_observer(id: &str, paused: bool) {
    if let Ok(conn) = get_conn(id) {
        if paused {
            let now = entropy::now_unix_ms().ok();
            let mut state = conn.inner.borrow_mut();
            state.observer_paused = true;
            if let Some(now) = now {
                state.wall_start_ms = now;
            }
        } else {
            conn.inner.borrow_mut().observer_paused = false;
            conn.wake_observer();
        }
    }
}

pub fn ws_settle(id: &str) -> Result<(), TransportError> {
    let conn = get_conn(id)?;
    let mut st = conn.inner.borrow_mut();
    if st.closed {
        return Err(TransportError::Closed);
    }
    st.wall_start_ms = entropy::now_unix_ms().unwrap_or(st.wall_start_ms);
    Ok(())
}

pub async fn ws_close(id: &str) -> Result<(), TransportError> {
    let conn = get_conn(id)?;
    if !conn.inner.borrow().closed {
        // A started stream owns the pending read and the final socket close.
        // Wake it first so foreground cleanup cannot retire its live handle.
        conn.mark_closed();
        if conn.inner.borrow().stream_started {
            return Ok(());
        }
        if let Ok(frame) = encode_frame(0x8, &[]) {
            let _ = conn.io.write_all(&frame).await;
        }
        let _ = conn.io.close().await;
    }
    Ok(())
}

pub fn ws_publish_event(id: &str, channel: &str, content: &str) -> Result<(), TransportError> {
    let conn = get_conn(id)?;
    {
        let mut st = conn.inner.borrow_mut();
        if st.closed {
            return Err(TransportError::Closed);
        }
        if st.outbound_events.len() >= MAX_OUTBOUND_EVENTS {
            return Err(TransportError::Limit);
        }
        st.outbound_events.push_back(OutputChunk {
            channel: channel.to_owned(),
            content: content.to_owned(),
        });
    }
    conn.wake_control();
    Ok(())
}

pub fn ws_finish_stream(
    id: &str,
    error_code: Option<&str>,
    error_message: Option<&str>,
) -> Result<(), TransportError> {
    let conn = get_conn(id)?;
    let outcome = match (error_code, error_message) {
        (Some(code), Some(msg)) => Err(tool_failure(code, msg)),
        (Some(code), None) => Err(tool_failure(code, "Browser connection ended.")),
        (None, Some(msg)) => Err(tool_failure("connection_failed", msg)),
        (None, None) => Ok(()),
    };
    {
        let mut st = conn.inner.borrow_mut();
        st.terminal_override = Some(outcome);
        st.closed = true;
    }
    conn.wake_control();
    conn.wake_pull();
    conn.wake_observer();
    Ok(())
}

pub async fn ws_start_stream(id: &str) -> Result<StreamHandles, TransportError> {
    let conn = get_conn(id)?;
    let acc = {
        let mut st = conn.inner.borrow_mut();
        if st.closed {
            return Err(TransportError::Closed);
        }
        if st.stream_started {
            return Err(TransportError::InvalidRequest);
        }
        st.stream_started = true;
        st.fg_acc.take().unwrap_or_default()
    };

    let (events_tx, events_rx) = wit_stream::new::<OutputChunk>();
    let (term_tx, term_rx) = wit_future::new::<Result<(), ToolFailure>>(|| Ok(()));

    wit_bindgen::spawn(run_ws_stream(conn, acc, events_tx, term_tx));
    Ok(StreamHandles {
        events: events_rx,
        terminal: term_rx,
    })
}

async fn run_ws_stream(
    conn: ConnState,
    mut acc: FrameAccumulator,
    mut events_tx: StreamWriter<OutputChunk>,
    term_tx: FutureWriter<Result<(), ToolFailure>>,
) {
    let mut terminal_result: Result<(), ToolFailure> = Ok(());
    'socket: loop {
        let mut read_fut: Pin<&mut _> = std::pin::pin!(read_next_ws_text_frame(&conn.io, &mut acc));
        let incoming = loop {
            let next = conn.inner.borrow_mut().outbound_events.pop_front();
            if let Some(chunk) = next {
                if events_tx.write_one(chunk).await.is_some() {
                    break 'socket;
                }
                continue;
            }
            if let Some(over) = conn.inner.borrow_mut().terminal_override.take() {
                terminal_result = over;
                break 'socket;
            }
            if conn.inner.borrow().closed {
                break 'socket;
            }
            let control = std::future::poll_fn(|cx| conn.poll_control(cx));
            // Keep the same pending read across output wakes. A Bridge read
            // can already have consumed bytes when its RPC is cancelled.
            if let Either::Left((result, _)) = select(read_fut.as_mut(), std::pin::pin!(control)).await {
                break result;
            }
        };
        match incoming {
            Ok(ReadFrameOutcome::Text(msg)) => {
                let overflowed = {
                    let mut st = conn.inner.borrow_mut();
                    if st.inbox.len() >= MAX_INBOX_FRAMES
                        || msg.len() > MAX_INBOX_BYTES - st.inbox_bytes
                    {
                        true
                    } else {
                        st.inbox_bytes += msg.len();
                        st.inbox.push_back(msg);
                        false
                    }
                };
                conn.wake_pull();
                conn.wake_observer();
                if overflowed {
                    conn.mark_closed();
                    terminal_result = Err(tool_failure(
                        "limit",
                        "Browser WebSocket inbox exceeded bounded capacity.",
                    ));
                    break;
                }
            }
            Ok(ReadFrameOutcome::Closed) => {
                conn.mark_closed();
                break;
            }
            Err(TransportError::Cancelled) => {
                conn.mark_closed();
                terminal_result = Err(ToolFailure {
                    kind: FailureKind::Cancelled,
                    code: "cancelled".to_owned(),
                    message: "Browser connection cancelled.".to_owned(),
                    retryable: false,
                });
                break;
            }
            Err(_) => {
                conn.mark_closed();
                terminal_result = Err(tool_failure(
                    "connection_receive_failed",
                    "The Browser connection receiver stopped; inspect the Job status before reconnecting.",
                ));
                break;
            }
        }
    }

    conn.mark_closed();
    let _ = conn.io.close().await;
    drop(events_tx);
    let _ = term_tx.write(terminal_result).await;
    let _ = &conn.id;
}
