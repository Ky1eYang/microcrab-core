//! MCP JSON-RPC 2.0 protocol client over Streamable HTTP and stdio.
use serde_json::{Value, json};

use crate::auth::{AuthConfig, AuthManager, Clock};
use crate::error::McpError;
use crate::http::{
    HttpRequest, HttpResponse, HttpTransport, clamp_max_response_bytes, content_type,
    mcp_session_id, validate_endpoint_url, validate_header_value, www_authenticate,
};
use crate::sse::extract_jsonrpc_response;
use crate::stdio::{NdjsonBuffer, StdioTransport, encode_ndjson_line};

pub(crate) const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Debug, Clone)]
pub(crate) struct HttpConfig {
    pub(crate) endpoint: String,
    pub(crate) protocol_version: Option<String>,
    pub(crate) timeout_ms: Option<u32>,
    pub(crate) max_response_bytes: Option<u32>,
}

#[derive(Debug, Clone)]
pub(crate) struct StdioConfig {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) program: String,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) args: Vec<String>,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) cwd: Option<String>,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) env: Vec<(String, String)>,
    pub(crate) timeout_ms: Option<u32>,
    pub(crate) max_response_bytes: Option<u32>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum TransportConfig {
    StreamableHttp(HttpConfig),
    Stdio(StdioConfig),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct ConnectSpec {
    pub(crate) transport: TransportConfig,
    pub(crate) auth: AuthConfig,
    pub(crate) client_name: String,
    pub(crate) client_version: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SessionInfo {
    pub(crate) protocol_version: String,
    pub(crate) mcp_session_id: Option<String>,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) server_info_json: String,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) capabilities_json: String,
}

struct HttpSession<H, C> {
    http: H,
    clock: C,
    endpoint: String,
    protocol_version: String,
    mcp_session_id: Option<String>,
    timeout_ms: Option<u32>,
    max_response_bytes: usize,
    auth: AuthManager,
}

struct StdioSession<S> {
    stdio: S,
    reader: NdjsonBuffer,
    max_response_bytes: usize,
}

enum SessionTransport<H, C, S> {
    Http(HttpSession<H, C>),
    Stdio(StdioSession<S>),
}

pub(crate) struct McpSession<H, C, S> {
    transport: SessionTransport<H, C, S>,
    next_id: u64,
    closed: bool,
}

impl<H: HttpTransport, C: Clock, S: StdioTransport> McpSession<H, C, S> {
    pub(crate) async fn connect_http(
        cfg: HttpConfig,
        auth_cfg: AuthConfig,
        client_name: &str,
        client_version: &str,
        http: H,
        clock: C,
    ) -> Result<(Self, SessionInfo), McpError> {
        let _ = validate_endpoint_url(&cfg.endpoint)?;
        if client_name.trim().is_empty() || client_version.trim().is_empty() {
            return Err(McpError::invalid_request(
                "client-name and client-version must not be empty",
            ));
        }
        let max_response_bytes = clamp_max_response_bytes(cfg.max_response_bytes)?;
        let protocol_version = cfg
            .protocol_version
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_PROTOCOL_VERSION.to_owned());
        validate_header_value(&protocol_version)?;
        let auth = AuthManager::new(auth_cfg)?;

        let mut session = Self {
            transport: SessionTransport::Http(HttpSession {
                http,
                clock,
                endpoint: cfg.endpoint,
                protocol_version: protocol_version.clone(),
                mcp_session_id: None,
                timeout_ms: cfg.timeout_ms,
                max_response_bytes,
                auth,
            }),
            next_id: 1,
            closed: false,
        };

        let init_params = json!({
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": client_name,
                "version": client_version,
            }
        });
        let result = session.rpc_request("initialize", Some(init_params)).await?;
        let negotiated_version = result
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .unwrap_or(&protocol_version)
            .to_owned();
        validate_header_value(&negotiated_version)?;

        let server_info_json = serde_json::to_string(result.get("serverInfo").unwrap_or(&json!({})))
            .map_err(|err| McpError::protocol(format!("failed serializing serverInfo: {err}")))?;
        let capabilities_json =
            serde_json::to_string(result.get("capabilities").unwrap_or(&json!({})))
                .map_err(|err| {
                    McpError::protocol(format!("failed serializing capabilities: {err}"))
                })?;

        let session_id = match &mut session.transport {
            SessionTransport::Http(h) => {
                h.protocol_version = negotiated_version.clone();
                h.mcp_session_id.clone()
            }
            SessionTransport::Stdio(_) => None,
        };

        session
            .send_notification("notifications/initialized", None)
            .await?;

        Ok((
            session,
            SessionInfo {
                protocol_version: negotiated_version,
                mcp_session_id: session_id,
                server_info_json,
                capabilities_json,
            },
        ))
    }

    pub(crate) async fn connect_stdio(
        cfg: StdioConfig,
        auth_cfg: AuthConfig,
        client_name: &str,
        client_version: &str,
        stdio: S,
    ) -> Result<(Self, SessionInfo), McpError> {
        if !matches!(auth_cfg, AuthConfig::None) {
            return Err(McpError::invalid_request(
                "stdio transport only supports auth-config::none",
            ));
        }
        if client_name.trim().is_empty() || client_version.trim().is_empty() {
            return Err(McpError::invalid_request(
                "client-name and client-version must not be empty",
            ));
        }
        if cfg.timeout_ms == Some(0) {
            return Err(McpError::invalid_request(
                "timeout-ms must be greater than zero",
            ));
        }
        let max_response_bytes = clamp_max_response_bytes(cfg.max_response_bytes)?;
        let mut session = Self {
            transport: SessionTransport::Stdio(StdioSession {
                stdio,
                reader: NdjsonBuffer::new(max_response_bytes),
                max_response_bytes,
            }),
            next_id: 1,
            closed: false,
        };

        let init_params = json!({
            "protocolVersion": DEFAULT_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": client_name,
                "version": client_version,
            }
        });
        let result = match session.rpc_request("initialize", Some(init_params)).await {
            Ok(res) => res,
            Err(err) => {
                let _ = session.close().await;
                return Err(err);
            }
        };
        let negotiated_version = result
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_PROTOCOL_VERSION)
            .to_owned();
        let server_info_json = serde_json::to_string(result.get("serverInfo").unwrap_or(&json!({})))
            .map_err(|err| McpError::protocol(format!("failed serializing serverInfo: {err}")))?;
        let capabilities_json =
            serde_json::to_string(result.get("capabilities").unwrap_or(&json!({})))
                .map_err(|err| {
                    McpError::protocol(format!("failed serializing capabilities: {err}"))
                })?;

        if let Err(err) = session
            .send_notification("notifications/initialized", None)
            .await
        {
            let _ = session.close().await;
            return Err(err);
        }

        Ok((
            session,
            SessionInfo {
                protocol_version: negotiated_version,
                mcp_session_id: None,
                server_info_json,
                capabilities_json,
            },
        ))
    }

    pub(crate) async fn list_tools(&mut self, cursor: Option<&str>) -> Result<String, McpError> {
        let params = cursor.map(|c| json!({ "cursor": c }));
        let result = self.rpc_request("tools/list", params).await?;
        serialize_result(&result)
    }

    pub(crate) async fn call_tool(
        &mut self,
        name: &str,
        arguments_json: &str,
    ) -> Result<String, McpError> {
        if name.trim().is_empty() {
            return Err(McpError::invalid_request("tool name must not be empty"));
        }
        let arguments = parse_json_object(arguments_json, "arguments-json")?;
        let params = json!({
            "name": name,
            "arguments": arguments,
        });
        let result = self.rpc_request("tools/call", Some(params)).await?;
        serialize_result(&result)
    }

    pub(crate) async fn list_resources(
        &mut self,
        cursor: Option<&str>,
    ) -> Result<String, McpError> {
        let params = cursor.map(|c| json!({ "cursor": c }));
        let result = self.rpc_request("resources/list", params).await?;
        serialize_result(&result)
    }

    pub(crate) async fn read_resource(&mut self, uri: &str) -> Result<String, McpError> {
        if uri.trim().is_empty() {
            return Err(McpError::invalid_request("resource uri must not be empty"));
        }
        let params = json!({ "uri": uri });
        let result = self.rpc_request("resources/read", Some(params)).await?;
        serialize_result(&result)
    }

    pub(crate) async fn list_prompts(&mut self, cursor: Option<&str>) -> Result<String, McpError> {
        let params = cursor.map(|c| json!({ "cursor": c }));
        let result = self.rpc_request("prompts/list", params).await?;
        serialize_result(&result)
    }

    pub(crate) async fn get_prompt(
        &mut self,
        name: &str,
        arguments_json: Option<&str>,
    ) -> Result<String, McpError> {
        if name.trim().is_empty() {
            return Err(McpError::invalid_request("prompt name must not be empty"));
        }
        let params = match arguments_json {
            Some(raw) if !raw.trim().is_empty() => {
                let args = parse_json_object(raw, "arguments-json")?;
                json!({ "name": name, "arguments": args })
            }
            _ => json!({ "name": name }),
        };
        let result = self.rpc_request("prompts/get", Some(params)).await?;
        serialize_result(&result)
    }

    pub(crate) async fn ping(&mut self) -> Result<(), McpError> {
        let _ = self.rpc_request("ping", None).await?;
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> Result<(), McpError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        match &mut self.transport {
            SessionTransport::Http(h) => {
                let Some(sid) = h.mcp_session_id.clone() else {
                    return Ok(());
                };
                let resp = send_http_with_auth(
                    h,
                    "DELETE",
                    Vec::new(),
                    vec![("Mcp-Session-Id".to_owned(), sid)],
                )
                .await?;
                if matches!(resp.status, 200 | 202 | 204 | 404 | 405) {
                    Ok(())
                } else {
                    Err(McpError::http_status(
                        resp.status,
                        format!("MCP DELETE session returned HTTP {}", resp.status),
                    ))
                }
            }
            SessionTransport::Stdio(s) => s.stdio.close().await,
        }
    }

    async fn send_notification(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), McpError> {
        if self.closed {
            return Err(McpError::closed("MCP connection is closed"));
        }
        let mut msg = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            msg["params"] = p;
        }

        match &mut self.transport {
            SessionTransport::Http(h) => {
                let body = serde_json::to_vec(&msg).map_err(|err| {
                    McpError::protocol(format!("failed serializing notification: {err}"))
                })?;
                let mut extra = vec![
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                    (
                        "Accept".to_owned(),
                        "application/json, text/event-stream".to_owned(),
                    ),
                    (
                        "MCP-Protocol-Version".to_owned(),
                        h.protocol_version.clone(),
                    ),
                ];
                if let Some(sid) = &h.mcp_session_id {
                    extra.push(("Mcp-Session-Id".to_owned(), sid.clone()));
                }
                let resp = send_http_with_auth(h, "POST", body, extra).await?;
                if matches!(resp.status, 200 | 202 | 204) {
                    Ok(())
                } else {
                    Err(McpError::http_status(
                        resp.status,
                        format!("MCP notification {method} returned HTTP {}", resp.status),
                    ))
                }
            }
            SessionTransport::Stdio(s) => {
                let bytes = encode_ndjson_line(&msg)?;
                s.stdio.write_all(&bytes).await
            }
        }
    }

    async fn rpc_request(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, McpError> {
        if self.closed {
            return Err(McpError::closed("MCP connection is closed"));
        }
        let id_num = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let id = json!(id_num);
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(p) = params {
            msg["params"] = p;
        }

        let response = match &mut self.transport {
            SessionTransport::Http(h) => {
                let body = serde_json::to_vec(&msg).map_err(|err| {
                    McpError::protocol(format!("failed serializing JSON-RPC request: {err}"))
                })?;
                let mut extra = vec![
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                    (
                        "Accept".to_owned(),
                        "application/json, text/event-stream".to_owned(),
                    ),
                    (
                        "MCP-Protocol-Version".to_owned(),
                        h.protocol_version.clone(),
                    ),
                ];
                if let Some(sid) = &h.mcp_session_id {
                    extra.push(("Mcp-Session-Id".to_owned(), sid.clone()));
                }
                let resp = send_http_with_auth(h, "POST", body, extra).await?;
                if let Some(sid) = mcp_session_id(&resp.headers) {
                    validate_header_value(sid)?;
                    h.mcp_session_id = Some(sid.to_owned());
                }
                if !(200..300).contains(&resp.status) {
                    return Err(McpError::http_status(
                        resp.status,
                        format!("MCP {method} returned HTTP {}", resp.status),
                    ));
                }
                let ct = content_type(&resp.headers).unwrap_or("application/json");
                if ct.eq_ignore_ascii_case("text/event-stream") {
                    extract_jsonrpc_response(&resp.body, &id)?
                } else {
                    let parsed: Value = serde_json::from_slice(&resp.body).map_err(|err| {
                        McpError::protocol(format!("invalid JSON-RPC response body: {err}"))
                    })?;
                    extract_matching_json_response(parsed, &id)?
                }
            }
            SessionTransport::Stdio(s) => {
                let bytes = encode_ndjson_line(&msg)?;
                s.stdio.write_all(&bytes).await?;
                loop {
                    if let Some(line) = s.reader.next_line()? {
                        let parsed: Value = serde_json::from_str(&line).map_err(|err| {
                            McpError::protocol(format!("invalid stdio JSON-RPC line: {err}"))
                        })?;
                        if parsed.get("id") == Some(&id) {
                            break parsed;
                        }
                        continue;
                    }
                    let chunk_cap = s.max_response_bytes.min(65_536) as u32;
                    let Some(chunk) = s.stdio.read_stdout_chunk(chunk_cap).await? else {
                        let stderr = s.stdio.read_stderr_summary(1024).await;
                        let detail = if stderr.is_empty() {
                            "stdio MCP server closed stdout before responding".to_owned()
                        } else {
                            format!(
                                "stdio MCP server closed stdout before responding (stderr: {stderr})"
                            )
                        };
                        return Err(McpError::closed(detail));
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    s.reader.push_chunk(&chunk)?;
                }
            }
        };

        unwrap_jsonrpc_response(response)
    }
}

async fn send_http_with_auth<H: HttpTransport, C: Clock>(
    session: &mut HttpSession<H, C>,
    method: &str,
    body: Vec<u8>,
    extra_headers: Vec<(String, String)>,
) -> Result<HttpResponse, McpError> {
    let auth_headers = session
        .auth
        .prepare_headers(
            &session.http,
            &session.clock,
            &session.endpoint,
            session.timeout_ms,
            None,
            false,
        )
        .await?;

    let mut headers = extra_headers.clone();
    headers.extend(auth_headers);

    let resp = session
        .http
        .send(HttpRequest {
            method: method.to_owned(),
            url: session.endpoint.clone(),
            headers,
            body: body.clone(),
            timeout_ms: session.timeout_ms,
            max_response_bytes: session.max_response_bytes,
        })
        .await?;

    if resp.status == 401 && session.auth.supports_oauth_retry() {
        let challenge = www_authenticate(&resp.headers).map(str::to_owned);
        let refreshed_headers = session
            .auth
            .prepare_headers(
                &session.http,
                &session.clock,
                &session.endpoint,
                session.timeout_ms,
                challenge.as_deref(),
                true,
            )
            .await?;
        let mut retry_headers = extra_headers;
        retry_headers.extend(refreshed_headers);

        let retry_resp = session
            .http
            .send(HttpRequest {
                method: method.to_owned(),
                url: session.endpoint.clone(),
                headers: retry_headers,
                body,
                timeout_ms: session.timeout_ms,
                max_response_bytes: session.max_response_bytes,
            })
            .await?;

        if matches!(retry_resp.status, 401 | 403) {
            return Err(McpError::auth_failed(
                Some(retry_resp.status),
                format!(
                    "MCP server rejected OAuth credentials (HTTP {})",
                    retry_resp.status
                ),
            ));
        }
        return Ok(retry_resp);
    }

    if matches!(resp.status, 401 | 403) {
        let msg = if session.auth.is_none() {
            format!("MCP server requires authentication (HTTP {})", resp.status)
        } else {
            format!("MCP server rejected credentials (HTTP {})", resp.status)
        };
        return Err(McpError::auth_failed(Some(resp.status), msg));
    }

    Ok(resp)
}

fn extract_matching_json_response(parsed: Value, expected_id: &Value) -> Result<Value, McpError> {
    if parsed.get("id") == Some(expected_id) {
        return Ok(parsed);
    }
    if let Some(items) = parsed.as_array() {
        for item in items {
            if item.get("id") == Some(expected_id) {
                return Ok(item.clone());
            }
        }
    }
    Err(McpError::protocol(
        "JSON-RPC response did not contain matching request id",
    ))
}

fn unwrap_jsonrpc_response(response: Value) -> Result<Value, McpError> {
    if let Some(err_obj) = response.get("error") {
        let code = err_obj.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
        let msg = err_obj
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("unknown JSON-RPC error");
        return Err(McpError::protocol(format!("JSON-RPC error {code}: {msg}")));
    }
    response
        .get("result")
        .cloned()
        .ok_or_else(|| McpError::protocol("JSON-RPC response missing both result and error"))
}

fn parse_json_object(raw: &str, field: &str) -> Result<Value, McpError> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|err| McpError::invalid_request(format!("invalid {field}: {err}")))?;
    if !val.is_object() {
        return Err(McpError::invalid_request(format!(
            "{field} must be a JSON object"
        )));
    }
    Ok(val)
}

fn serialize_result(result: &Value) -> Result<String, McpError> {
    serde_json::to_string(result)
        .map_err(|err| McpError::protocol(format!("failed serializing MCP result: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{HeaderTokenAuth, OAuthClientConfig};
    use crate::error::ErrorCode;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::pin;
    use std::rc::Rc;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        unsafe fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut pinned = pin!(fut);
        loop {
            match pinned.as_mut().poll(&mut cx) {
                Poll::Ready(val) => return val,
                Poll::Pending => panic!("mock future returned Pending"),
            }
        }
    }

    #[derive(Clone)]
    struct MockClock(Rc<RefCell<u64>>);

    impl Clock for MockClock {
        fn now_unix_ms(&self) -> Result<u64, McpError> {
            Ok(*self.0.borrow())
        }
    }

    type HttpHandler = Box<dyn FnMut(&HttpRequest) -> Result<HttpResponse, McpError>>;

    #[derive(Clone)]
    struct MockHttp {
        handler: Rc<RefCell<HttpHandler>>,
        recorded: Rc<RefCell<Vec<HttpRequest>>>,
    }

    impl MockHttp {
        fn new(f: impl FnMut(&HttpRequest) -> Result<HttpResponse, McpError> + 'static) -> Self {
            Self {
                handler: Rc::new(RefCell::new(Box::new(f))),
                recorded: Rc::new(RefCell::new(Vec::new())),
            }
        }
    }

    impl HttpTransport for MockHttp {
        async fn send(&self, req: HttpRequest) -> Result<HttpResponse, McpError> {
            self.recorded.borrow_mut().push(req.clone());
            (self.handler.borrow_mut())(&req)
        }
    }

    struct MockStdio {
        written: Rc<RefCell<Vec<String>>>,
        incoming: VecDeque<Option<Vec<u8>>>,
        closed: Rc<RefCell<bool>>,
        pending_responses: Rc<RefCell<VecDeque<Vec<u8>>>>,
    }

    impl MockStdio {
        fn new_mcp() -> Self {
            Self {
                written: Rc::new(RefCell::new(Vec::new())),
                incoming: VecDeque::new(),
                closed: Rc::new(RefCell::new(false)),
                pending_responses: Rc::new(RefCell::new(VecDeque::new())),
            }
        }
    }

    impl StdioTransport for MockStdio {
        async fn write_all(&mut self, data: &[u8]) -> Result<(), McpError> {
            let line = std::str::from_utf8(data).unwrap().trim().to_owned();
            let val: Value = serde_json::from_str(&line).unwrap();
            self.written.borrow_mut().push(line);

            if let Some(id) = val.get("id").cloned() {
                let method = val["method"].as_str().unwrap();
                let resp = match method {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {}, "resources": {}, "prompts": {} },
                            "serverInfo": { "name": "mock-stdio", "version": "1.0" }
                        }
                    }),
                    "tools/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "tools": [{ "name": "echo" }] }
                    }),
                    "tools/call" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "content": [{ "type": "text", "text": val["params"]["arguments"]["msg"] }] }
                    }),
                    "resources/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "resources": [{ "uri": "file:///a.txt" }] }
                    }),
                    "resources/read" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "contents": [{ "uri": val["params"]["uri"], "text": "hello" }] }
                    }),
                    "prompts/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "prompts": [{ "name": "greet" }] }
                    }),
                    "prompts/get" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "messages": [{ "role": "user", "content": { "type": "text", "text": "hi" } }] }
                    }),
                    "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                    other => panic!("unexpected method {other}"),
                };
                let notif = b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n";
                let mut line_bytes = serde_json::to_vec(&resp).unwrap();
                line_bytes.push(b'\n');
                let mut combined = notif.to_vec();
                combined.extend_from_slice(&line_bytes);
                self.pending_responses.borrow_mut().push_back(combined);
            }
            Ok(())
        }

        async fn read_stdout_chunk(&mut self, _max: u32) -> Result<Option<Vec<u8>>, McpError> {
            if let Some(item) = self.incoming.pop_front() {
                return Ok(item);
            }
            Ok(self.pending_responses.borrow_mut().pop_front())
        }

        async fn read_stderr_summary(&mut self, _max_bytes: usize) -> String {
            String::new()
        }

        async fn close(&mut self) -> Result<(), McpError> {
            *self.closed.borrow_mut() = true;
            Ok(())
        }
    }

    #[test]
    fn oauth_discovery_401_retry_and_sse_streamable_http_lifecycle() {
        let clock = MockClock(Rc::new(RefCell::new(1_000_000)));
        let token_counter = Rc::new(RefCell::new(0u32));
        let token_counter_clone = token_counter.clone();
        let reject_next = Rc::new(RefCell::new(false));
        let reject_next_clone = reject_next.clone();

        let http = MockHttp::new(move |req| {
            if req.url == "https://mcp.example.com/mcp" && req.method == "POST" {
                let auth = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v.as_str());
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let method = body["method"].as_str().unwrap();

                if *reject_next_clone.borrow() && auth == Some("Bearer tok-1") {
                    return Ok(HttpResponse {
                        status: 401,
                        headers: vec![(
                            "WWW-Authenticate".into(),
                            "Bearer error=\"invalid_token\"".into(),
                        )],
                        body: Vec::new(),
                    });
                }

                if auth.is_none() {
                    return Ok(HttpResponse {
                        status: 401,
                        headers: vec![(
                            "WWW-Authenticate".into(),
                            "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\", scope=\"mcp:tools\"".into(),
                        )],
                        body: Vec::new(),
                    });
                }

                if method == "initialize" {
                    return Ok(HttpResponse {
                        status: 200,
                        headers: vec![
                            ("Content-Type".into(), "application/json".into()),
                            ("Mcp-Session-Id".into(), "sess-http-1".into()),
                        ],
                        body: serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": {
                                "protocolVersion": "2025-06-18",
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "remote-mcp", "version": "0.1" }
                            }
                        }))
                        .unwrap(),
                    });
                }
                if method == "notifications/initialized" {
                    return Ok(HttpResponse {
                        status: 202,
                        headers: vec![],
                        body: Vec::new(),
                    });
                }
                if method == "tools/call" {
                    let sse = format!(
                        "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/log\"}}\n\ndata: {}\n\n",
                        serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": body["id"],
                            "result": { "content": [{ "type": "text", "text": "ok" }] }
                        }))
                        .unwrap()
                    );
                    return Ok(HttpResponse {
                        status: 200,
                        headers: vec![("Content-Type".into(), "text/event-stream".into())],
                        body: sse.into_bytes(),
                    });
                }
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": { "tools": [{ "name": "search" }] }
                    }))
                    .unwrap(),
                });
            }

            if req.url == "https://mcp.example.com/mcp" && req.method == "DELETE" {
                return Ok(HttpResponse {
                    status: 204,
                    headers: vec![],
                    body: Vec::new(),
                });
            }

            if req.url == "https://mcp.example.com/.well-known/oauth-protected-resource" {
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: serde_json::to_vec(&json!({
                        "resource": "https://mcp.example.com/mcp",
                        "authorization_servers": ["https://auth.example.com"]
                    }))
                    .unwrap(),
                });
            }

            if req.url == "https://auth.example.com/.well-known/oauth-authorization-server" {
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: serde_json::to_vec(&json!({
                        "issuer": "https://auth.example.com",
                        "token_endpoint": "https://auth.example.com/oauth/token",
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"]
                    }))
                    .unwrap(),
                });
            }

            if req.url == "https://auth.example.com/oauth/token" {
                let mut n = token_counter_clone.borrow_mut();
                *n += 1;
                let form = std::str::from_utf8(&req.body).unwrap();
                assert!(form.contains("grant_type=client_credentials"));
                assert!(form.contains("resource=https%3A%2F%2Fmcp.example.com%2Fmcp"));
                assert!(
                    req.headers
                        .iter()
                        .any(|(k, v)| k == "Authorization" && v.starts_with("Basic "))
                );
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: serde_json::to_vec(&json!({
                        "access_token": format!("tok-{}", *n),
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                    .unwrap(),
                });
            }

            panic!("unexpected HTTP request: {} {}", req.method, req.url);
        });

        let cfg = HttpConfig {
            endpoint: "https://mcp.example.com/mcp".into(),
            protocol_version: None,
            timeout_ms: None,
            max_response_bytes: None,
        };
        let auth = AuthConfig::OAuthClientCredentials(OAuthClientConfig {
            client_id: "cid".into(),
            client_secret: "csecret".into(),
            token_endpoint: None,
            scopes: vec![],
            resource: None,
        });

        let (mut session, info) = block_on(McpSession::<_, _, MockStdio>::connect_http(
            cfg,
            auth,
            "microcrab",
            "0.5.0",
            http.clone(),
            clock.clone(),
        ))
        .unwrap();
        assert_eq!(info.mcp_session_id.as_deref(), Some("sess-http-1"));
        assert_eq!(*token_counter.borrow(), 1);

        let tools_json = block_on(session.list_tools(None)).unwrap();
        assert!(tools_json.contains("search"));
        assert_eq!(*token_counter.borrow(), 1);

        *reject_next.borrow_mut() = true;
        let call_json = block_on(session.call_tool("search", "{\"q\":\"rust\"}")).unwrap();
        assert!(call_json.contains("\"ok\""));
        assert_eq!(*token_counter.borrow(), 2);

        block_on(session.close()).unwrap();
        assert!(
            http.recorded
                .borrow()
                .iter()
                .any(|r| r.method == "DELETE"
                    && r.headers
                        .iter()
                        .any(|(k, v)| k == "Mcp-Session-Id" && v == "sess-http-1"))
        );
    }

    #[test]
    fn second_401_fails_with_auth_failed_and_no_secret_leak() {
        let clock = MockClock(Rc::new(RefCell::new(1_000_000)));
        let http = MockHttp::new(|req| {
            if req.url == "https://auth.example.com/token" {
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: serde_json::to_vec(&json!({
                        "access_token": "tok-leak-check",
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                    .unwrap(),
                });
            }
            Ok(HttpResponse {
                status: 401,
                headers: vec![(
                    "WWW-Authenticate".into(),
                    "Bearer error=\"invalid_token\"".into(),
                )],
                body: Vec::new(),
            })
        });

        let cfg = HttpConfig {
            endpoint: "https://mcp.example.com/mcp".into(),
            protocol_version: None,
            timeout_ms: None,
            max_response_bytes: None,
        };
        let auth = AuthConfig::OAuthClientCredentials(OAuthClientConfig {
            client_id: "cid".into(),
            client_secret: "secret-xyz-999".into(),
            token_endpoint: Some("https://auth.example.com/token".into()),
            scopes: vec![],
            resource: None,
        });

        let err = match block_on(McpSession::<_, _, MockStdio>::connect_http(
            cfg,
            auth,
            "microcrab",
            "0.5.0",
            http,
            clock,
        )) {
            Ok(_) => panic!("expected auth failure"),
            Err(e) => e,
        };
        assert_eq!(err.code, ErrorCode::AuthFailed);
        assert_eq!(err.status, Some(401));
        assert!(!err.message.contains("secret-xyz-999"));
        assert!(!err.message.contains("tok-leak-check"));
    }

    #[test]
    fn header_token_auth_sends_custom_header() {
        let clock = MockClock(Rc::new(RefCell::new(1_000_000)));
        let http = MockHttp::new(|req| {
            let api_key = req
                .headers
                .iter()
                .find(|(k, _)| k == "X-MCP-Token")
                .map(|(_, v)| v.as_str());
            assert_eq!(api_key, Some("Token my-key"));
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            if body["method"] == "notifications/initialized" {
                return Ok(HttpResponse {
                    status: 202,
                    headers: vec![],
                    body: Vec::new(),
                });
            }
            Ok(HttpResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "serverInfo": { "name": "header-mcp", "version": "1.0" }
                    }
                }))
                .unwrap(),
            })
        });

        let cfg = HttpConfig {
            endpoint: "https://mcp.example.com/mcp".into(),
            protocol_version: None,
            timeout_ms: None,
            max_response_bytes: None,
        };
        let auth = AuthConfig::HeaderToken(HeaderTokenAuth {
            header_name: "X-MCP-Token".into(),
            prefix: Some("Token".into()),
            token: "my-key".into(),
        });
        let (mut session, _) = block_on(McpSession::<_, _, MockStdio>::connect_http(
            cfg,
            auth,
            "microcrab",
            "0.5.0",
            http,
            clock,
        ))
        .unwrap();
        block_on(session.ping()).unwrap();
    }

    #[test]
    fn stdio_full_mcp_lifecycle() {
        let stdio = MockStdio::new_mcp();
        let closed_flag = stdio.closed.clone();
        let cfg = StdioConfig {
            program: "mock-mcp".into(),
            args: vec![],
            cwd: None,
            env: vec![],
            timeout_ms: None,
            max_response_bytes: None,
        };
        let (mut session, info) =
            block_on(McpSession::<MockHttp, MockClock, MockStdio>::connect_stdio(
                cfg,
                AuthConfig::None,
                "microcrab",
                "0.5.0",
                stdio,
            ))
            .unwrap();
        assert_eq!(info.protocol_version, "2025-06-18");
        assert!(block_on(session.list_tools(None)).unwrap().contains("echo"));
        assert!(
            block_on(session.call_tool("echo", "{\"msg\":\"pong\"}"))
                .unwrap()
                .contains("pong")
        );
        assert!(
            block_on(session.list_resources(None))
                .unwrap()
                .contains("file:///a.txt")
        );
        assert!(
            block_on(session.read_resource("file:///a.txt"))
                .unwrap()
                .contains("hello")
        );
        assert!(
            block_on(session.list_prompts(None))
                .unwrap()
                .contains("greet")
        );
        assert!(
            block_on(session.get_prompt("greet", None))
                .unwrap()
                .contains("hi")
        );
        block_on(session.ping()).unwrap();
        block_on(session.close()).unwrap();
        assert!(*closed_flag.borrow());
    }
}
