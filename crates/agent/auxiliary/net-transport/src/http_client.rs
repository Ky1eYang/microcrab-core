//! Bounded HTTP/1.1 GET client over `SharedIo` for Chrome `/json/version` discovery.
use std::fmt::Write as _;
use url::Url;
use crate::exports::microcrab::auxiliary::net_transport::{HttpResponse, TransportError};
use crate::tls_stream::SharedIo;

const MAX_HEADER_BYTES: usize = 64 * 1024;

pub(crate) fn request_target(url: &str) -> Result<String, TransportError> {
    let (_, rest) = url.split_once("://").ok_or(TransportError::InvalidRequest)?;
    let suffix = rest.find(['/', '?']).map_or("", |index| &rest[index..]);
    // Preserve the authorized path and query, including existing escapes.
    // An HTTP request target encodes non-ASCII UTF-8 bytes as percent escapes.
    let mut target = String::with_capacity(suffix.len() + 1);
    if !suffix.starts_with('/') {
        target.push('/');
    }
    for byte in suffix.bytes() {
        match byte {
            b'!'..=b'~' => target.push(char::from(byte)),
            0x80..=0xff => write!(target, "%{byte:02X}").map_err(|_| TransportError::Io)?,
            _ => return Err(TransportError::InvalidRequest),
        }
    }
    Ok(target)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn decode_chunked(mut src: &[u8], limit: usize) -> Result<Option<Vec<u8>>, TransportError> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = src.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&src[..line_end]).map_err(|_| TransportError::Io)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| TransportError::Io)?;
        src = &src[line_end + 2..];
        if chunk_len == 0 {
            if src.starts_with(b"\r\n") {
                return Ok(Some(out));
            }
            if find_header_end(src).is_some() {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        if out.len().saturating_add(chunk_len) > limit {
            return Err(TransportError::Limit);
        }
        if src.len() < chunk_len + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&src[..chunk_len]);
        if &src[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(TransportError::Io);
        }
        src = &src[chunk_len + 2..];
    }
}

pub async fn http_get(url_str: &str, max_bytes: u32) -> Result<HttpResponse, TransportError> {
    let url = Url::parse(url_str).map_err(|_| TransportError::InvalidRequest)?;
    let use_tls = match url.scheme() {
        "http" => false,
        "https" => true,
        _ => return Err(TransportError::InvalidRequest),
    };
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(TransportError::InvalidRequest);
    }
    let host = url.host_str().ok_or(TransportError::InvalidRequest)?;
    let port = url.port_or_known_default().ok_or(TransportError::InvalidRequest)?;

    let target = request_target(url_str)?;
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nAccept: application/json\r\nUser-Agent: microcrab-browser/0.1\r\n\r\n"
    );

    let io = SharedIo::connect(host, port, use_tls).await?;
    let res = perform_http_get(&io, req.as_bytes(), max_bytes as usize).await;
    let _ = io.close().await;
    res
}

async fn perform_http_get(
    io: &SharedIo,
    req: &[u8],
    max_bytes: usize,
) -> Result<HttpResponse, TransportError> {
    io.write_all(req).await?;

    let mut raw = Vec::new();
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(TransportError::Limit);
        }
        let chunk = io.read_chunk(16_384).await?;
        if chunk.is_empty() {
            return Err(TransportError::Io);
        }
        raw.extend_from_slice(&chunk);
    };

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers);
    match parsed.parse(&raw[..header_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(TransportError::Io),
    }
    let status = parsed.code.ok_or(TransportError::Io)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for hdr in parsed.headers.iter() {
        if hdr.name.eq_ignore_ascii_case("content-length") {
            let val = std::str::from_utf8(hdr.value).map_err(|_| TransportError::Io)?;
            let len = val.trim().parse::<usize>().map_err(|_| TransportError::Io)?;
            content_length = Some(len);
        } else if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
            let val = std::str::from_utf8(hdr.value).map_err(|_| TransportError::Io)?;
            if val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    if let Some(len) = content_length
        && len > max_bytes
    {
        return Err(TransportError::Limit);
    }

    let mut body_raw = raw[header_end..].to_vec();
    let body_bytes = if is_chunked {
        loop {
            if let Some(decoded) = decode_chunked(&body_raw, max_bytes)? {
                break decoded;
            }
            if body_raw.len() > max_bytes.saturating_add(MAX_HEADER_BYTES) {
                return Err(TransportError::Limit);
            }
            let chunk = io.read_chunk(65_536).await?;
            if chunk.is_empty() {
                return Err(TransportError::Io);
            }
            body_raw.extend_from_slice(&chunk);
        }
    } else if let Some(expected) = content_length {
        while body_raw.len() < expected {
            let need = (expected - body_raw.len()).min(65_536) as u32;
            let chunk = io.read_chunk(need).await?;
            if chunk.is_empty() {
                return Err(TransportError::Io);
            }
            body_raw.extend_from_slice(&chunk);
        }
        body_raw.truncate(expected);
        body_raw
    } else {
        loop {
            if body_raw.len() > max_bytes {
                return Err(TransportError::Limit);
            }
            let chunk = io.read_chunk(65_536).await?;
            if chunk.is_empty() {
                break;
            }
            if body_raw.len().saturating_add(chunk.len()) > max_bytes {
                return Err(TransportError::Limit);
            }
            body_raw.extend_from_slice(&chunk);
        }
        body_raw
    };

    if body_bytes.len() > max_bytes {
        return Err(TransportError::Limit);
    }
    let body = String::from_utf8(body_bytes).map_err(|_| TransportError::Io)?;
    Ok(HttpResponse { status, body })
}
