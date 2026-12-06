//! Pure HTTP/1.1 framing, URL policy validation, and chunked decoding.
use std::{fmt::Write as _, future::Future, net::IpAddr};
use url::Url;

use crate::error::{ErrorCode, McpError};

pub(crate) const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const HARD_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) timeout_ms: Option<u32>,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) max_response_bytes: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedEndpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) use_tls: bool,
    pub(crate) host_header: String,
    pub(crate) target: String,
}

pub(crate) trait HttpTransport {
    fn send(&self, req: HttpRequest) -> impl Future<Output = Result<HttpResponse, McpError>>;
}

pub(crate) fn clamp_max_response_bytes(requested: Option<u32>) -> Result<usize, McpError> {
    match requested {
        None => Ok(DEFAULT_MAX_RESPONSE_BYTES),
        Some(0) => Err(McpError::invalid_request(
            "max-response-bytes must be greater than zero",
        )),
        Some(n) => Ok((n as usize).min(HARD_MAX_RESPONSE_BYTES)),
    }
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub(crate) fn validate_endpoint_url(raw: &str) -> Result<Url, McpError> {
    let url = Url::parse(raw)
        .map_err(|err| McpError::invalid_request(format!("invalid URL: {err}")))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(McpError::invalid_request(
            "URL must not contain userinfo or fragments",
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| McpError::invalid_request("URL is missing host"))?;
    let _ = url
        .port_or_known_default()
        .ok_or_else(|| McpError::invalid_request("URL is missing port"))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_host(host) => Ok(url),
        "http" => Err(McpError::denied(
            "plain http is only permitted for loopback hosts; use https",
        )),
        other => Err(McpError::unsupported(format!(
            "unsupported URL scheme {other:?}"
        ))),
    }
}

pub(crate) fn request_target(url: &Url) -> Result<String, McpError> {
    let mut target = String::new();
    let path = url.path();
    if path.is_empty() {
        target.push('/');
    } else {
        target.push_str(path);
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    let mut encoded = String::with_capacity(target.len());
    for byte in target.bytes() {
        match byte {
            b'!'..=b'~' => encoded.push(char::from(byte)),
            0x80..=0xff => {
                write!(encoded, "%{byte:02X}")
                    .map_err(|_| McpError::io("failed encoding request target"))?;
            }
            _ => {
                return Err(McpError::invalid_request(
                    "URL path/query contains disallowed control characters",
                ));
            }
        }
    }
    Ok(encoded)
}

pub(crate) fn validate_header_name(name: &str) -> Result<(), McpError> {
    if name.is_empty() {
        return Err(McpError::invalid_request("header name must not be empty"));
    }
    let valid = name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    });
    if !valid {
        return Err(McpError::invalid_request(
            "header name contains invalid token characters",
        ));
    }
    Ok(())
}

pub(crate) fn validate_header_value(value: &str) -> Result<(), McpError> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(McpError::invalid_request(
            "header value contains disallowed control characters",
        ));
    }
    Ok(())
}

pub(crate) fn build_http_request_bytes(
    req: &HttpRequest,
) -> Result<(ParsedEndpoint, Vec<u8>), McpError> {
    if req.method.is_empty()
        || !req
            .method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(McpError::invalid_request("invalid HTTP method"));
    }
    let url = validate_endpoint_url(&req.url)?;
    let host = url
        .host_str()
        .ok_or_else(|| McpError::invalid_request("URL is missing host"))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| McpError::invalid_request("URL is missing port"))?;
    let use_tls = url.scheme() == "https";
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let target = request_target(&url)?;

    let mut wire = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: microcrab-mcp/0.1\r\n",
        method = req.method
    );
    let mut has_content_length = false;
    for (name, value) in &req.headers {
        validate_header_name(name)?;
        validate_header_value(value)?;
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "host" | "connection" | "transfer-encoding" | "content-length"
        ) {
            return Err(McpError::invalid_request(format!(
                "reserved framing header {name:?} cannot be overridden"
            )));
        }
        let _ = writeln!(wire, "{name}: {value}\r");
    }
    if !req.body.is_empty() || matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        let _ = writeln!(wire, "Content-Length: {}\r", req.body.len());
        has_content_length = true;
    }
    let _ = has_content_length;
    wire.push_str("\r\n");

    let mut bytes = wire.into_bytes();
    bytes.extend_from_slice(&req.body);

    Ok((
        ParsedEndpoint {
            host,
            port,
            use_tls,
            host_header,
            target,
        },
        bytes,
    ))
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

pub(crate) fn parse_http_response_head(
    head_bytes: &[u8],
) -> Result<(u16, Vec<(String, String)>, Option<usize>, bool), McpError> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers);
    match parsed.parse(head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err(McpError::io("incomplete HTTP response headers"));
        }
        Err(_) => {
            return Err(McpError::io("malformed HTTP response headers"));
        }
    }
    let status = parsed
        .code
        .ok_or_else(|| McpError::io("missing HTTP status code"))?;
    let mut out_headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for hdr in parsed.headers.iter() {
        let name = hdr.name.to_owned();
        let value = std::str::from_utf8(hdr.value)
            .map_err(|_| McpError::io("non-UTF-8 HTTP response header"))?
            .trim()
            .to_owned();
        if name.eq_ignore_ascii_case("content-length") {
            let len = value
                .parse::<usize>()
                .map_err(|_| McpError::io("invalid Content-Length header"))?;
            if let Some(prev) = content_length
                && prev != len
            {
                return Err(McpError::io("conflicting Content-Length headers"));
            }
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        out_headers.push((name, value));
    }
    Ok((status, out_headers, content_length, is_chunked))
}

pub(crate) fn decode_chunked(mut src: &[u8], limit: usize) -> Result<Option<Vec<u8>>, McpError> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = src.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&src[..line_end])
            .map_err(|_| McpError::io("invalid chunked transfer header"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| McpError::io("invalid chunked transfer length"))?;
        src = &src[line_end + 2..];
        if chunk_len == 0 {
            if src.starts_with(b"\r\n") || find_header_end(src).is_some() {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        if out.len().saturating_add(chunk_len) > limit {
            return Err(McpError::limit("HTTP chunked response exceeds max-response-bytes"));
        }
        if src.len() < chunk_len + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&src[..chunk_len]);
        if &src[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(McpError::io("malformed chunked transfer terminator"));
        }
        src = &src[chunk_len + 2..];
    }
}

pub(crate) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn content_type(headers: &[(String, String)]) -> Option<&str> {
    header_value(headers, "content-type")
        .map(|ct| ct.split(';').next().unwrap_or(ct).trim())
}

pub(crate) fn mcp_session_id(headers: &[(String, String)]) -> Option<&str> {
    header_value(headers, "mcp-session-id").filter(|s| !s.is_empty())
}

pub(crate) fn www_authenticate(headers: &[(String, String)]) -> Option<&str> {
    header_value(headers, "www-authenticate")
}

#[allow(dead_code)]
pub(crate) fn _status_to_error(status: u16, code: ErrorCode, msg: &str) -> McpError {
    McpError::new(code, Some(status), msg, matches!(status, 408 | 429 | 500..=599))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_https_and_loopback_http_only() {
        assert!(validate_endpoint_url("https://mcp.example.com/mcp").is_ok());
        assert!(validate_endpoint_url("http://127.0.0.1:8080/mcp").is_ok());
        assert!(validate_endpoint_url("http://localhost:3000/mcp").is_ok());
        assert!(validate_endpoint_url("http://[::1]:3000/mcp").is_ok());

        let remote_http = validate_endpoint_url("http://mcp.example.com/mcp").unwrap_err();
        assert_eq!(remote_http.code, ErrorCode::Denied);

        assert_eq!(
            validate_endpoint_url("https://user:pass@mcp.example.com/mcp")
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            validate_endpoint_url("https://mcp.example.com/mcp#frag")
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn rejects_header_injection_and_reserved_headers() {
        let req = HttpRequest {
            method: "POST".into(),
            url: "https://mcp.example.com/mcp".into(),
            headers: vec![("X-Test".into(), "bad\r\nInjected: 1".into())],
            body: b"{}".to_vec(),
            timeout_ms: None,
            max_response_bytes: 1024,
        };
        assert_eq!(
            build_http_request_bytes(&req).unwrap_err().code,
            ErrorCode::InvalidRequest
        );

        let reserved = HttpRequest {
            method: "POST".into(),
            url: "https://mcp.example.com/mcp".into(),
            headers: vec![("Host".into(), "evil.com".into())],
            body: b"{}".to_vec(),
            timeout_ms: None,
            max_response_bytes: 1024,
        };
        assert_eq!(
            build_http_request_bytes(&reserved).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn decodes_chunked_and_enforces_limit() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw, 64).unwrap(), Some(b"hello world".to_vec()));
        assert_eq!(
            decode_chunked(raw, 8).unwrap_err().code,
            ErrorCode::Limit
        );
        assert_eq!(decode_chunked(b"5\r\nhel", 64).unwrap(), None);
    }

    #[test]
    fn parses_response_headers_and_lookups() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nMcp-Session-Id: sess-42\r\nContent-Length: 10\r\n\r\n";
        let (status, headers, cl, chunked) = parse_http_response_head(head).unwrap();
        assert_eq!(status, 200);
        assert_eq!(cl, Some(10));
        assert!(!chunked);
        assert_eq!(content_type(&headers), Some("text/event-stream"));
        assert_eq!(mcp_session_id(&headers), Some("sess-42"));
    }
}
