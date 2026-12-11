//! Agent-side Model Context Protocol (MCP) auxiliary Component for MicroCrab.
//! Supports Streamable HTTP and stdio transports with header-token and OAuth 2.1
//! client-credentials authentication. Targets `wasm32-unknown-unknown` with ZERO WASI imports.

mod auth;
mod error;
mod http;
mod protocol;
mod sse;
mod stdio;

#[cfg(target_arch = "wasm32")]
mod wasm_net;
#[cfg(target_arch = "wasm32")]
mod wasm_stdio;

#[cfg(target_arch = "wasm32")]
mod component {
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
        rc::Rc,
    };

    wit_bindgen::generate!({
        path: "wit",
        world: "mcp",
        generate_all,
    });

    use crate::auth::{AuthConfig, HeaderTokenAuth, OAuthClientConfig};
    use crate::error::{ErrorCode, McpError};
    use crate::protocol::{HttpConfig, McpSession, StdioConfig};
    use crate::wasm_net::{WasmClock, WasmHttpTransport};
    use crate::wasm_stdio::WasmStdioTransport;
    use exports::microcrab::mcp::client::{
        AuthConfig as WitAuthConfig, ConnectSpec, ErrorCode as WitErrorCode, Guest,
        McpError as WitMcpError, SessionInfo as WitSessionInfo,
        TransportConfig as WitTransportConfig,
    };

    const MAX_CONNECTIONS: usize = 32;

    type WasmSession = McpSession<WasmHttpTransport, WasmClock, WasmStdioTransport>;

    thread_local! {
        static CONNECTIONS: RefCell<BTreeMap<String, Rc<RefCell<Option<WasmSession>>>>> =
            const { RefCell::new(BTreeMap::new()) };
        static NEXT_CONN_ID: Cell<u64> = const { Cell::new(1) };
    }

    struct Component;

    fn map_error_code(code: ErrorCode) -> WitErrorCode {
        match code {
            ErrorCode::InvalidRequest => WitErrorCode::InvalidRequest,
            ErrorCode::Unsupported => WitErrorCode::Unsupported,
            ErrorCode::Denied => WitErrorCode::Denied,
            ErrorCode::AuthFailed => WitErrorCode::AuthFailed,
            ErrorCode::DiscoveryFailed => WitErrorCode::DiscoveryFailed,
            ErrorCode::HttpStatus => WitErrorCode::HttpStatus,
            ErrorCode::ProtocolError => WitErrorCode::ProtocolError,
            ErrorCode::Timeout => WitErrorCode::Timeout,
            ErrorCode::Cancelled => WitErrorCode::Cancelled,
            ErrorCode::Limit => WitErrorCode::Limit,
            ErrorCode::Closed => WitErrorCode::Closed,
            ErrorCode::Io => WitErrorCode::Io,
        }
    }

    fn to_wit_error(err: McpError) -> WitMcpError {
        WitMcpError {
            code: map_error_code(err.code),
            status: err.status,
            message: err.message,
            retryable: err.retryable,
        }
    }

    fn map_auth(auth: WitAuthConfig) -> AuthConfig {
        match auth {
            WitAuthConfig::None => AuthConfig::None,
            WitAuthConfig::HeaderToken(h) => AuthConfig::HeaderToken(HeaderTokenAuth {
                header_name: h.header_name,
                prefix: h.prefix,
                token: h.token,
            }),
            WitAuthConfig::OauthClientCredentials(o) => {
                AuthConfig::OAuthClientCredentials(OAuthClientConfig {
                    client_id: o.client_id,
                    client_secret: o.client_secret,
                    token_endpoint: o.token_endpoint,
                    scopes: o.scopes,
                    resource: o.resource,
                })
            }
        }
    }

    fn alloc_connection_id() -> String {
        NEXT_CONN_ID.with(|cell| {
            let id = cell.get();
            cell.set(id.saturating_add(1));
            format!("mcp-{id}")
        })
    }

    fn get_slot(connection_id: &str) -> Result<Rc<RefCell<Option<WasmSession>>>, WitMcpError> {
        CONNECTIONS.with(|map| {
            map.borrow().get(connection_id).cloned().ok_or_else(|| {
                to_wit_error(McpError::closed(format!(
                    "unknown or closed MCP connection {connection_id:?}"
                )))
            })
        })
    }

    async fn with_session<T, F>(connection_id: &str, op: F) -> Result<T, WitMcpError>
    where
        F: AsyncFnOnce(&mut WasmSession) -> Result<T, McpError>,
    {
        let slot = get_slot(connection_id)?;
        let mut session = slot.borrow_mut().take().ok_or_else(|| {
            to_wit_error(McpError::new(
                ErrorCode::InvalidRequest,
                None,
                "MCP connection is busy with an in-flight call",
                true,
            ))
        })?;
        let res = op(&mut session).await;
        *slot.borrow_mut() = Some(session);
        res.map_err(to_wit_error)
    }

    impl Guest for Component {
        async fn connect(spec: ConnectSpec) -> Result<WitSessionInfo, WitMcpError> {
            let count = CONNECTIONS.with(|map| map.borrow().len());
            if count >= MAX_CONNECTIONS {
                return Err(to_wit_error(McpError::limit(
                    "maximum concurrent MCP connections reached",
                )));
            }

            let auth = map_auth(spec.auth);
            let (session, info) = match spec.transport {
                WitTransportConfig::StreamableHttp(cfg) => {
                    let http_cfg = HttpConfig {
                        endpoint: cfg.endpoint,
                        protocol_version: cfg.protocol_version,
                        timeout_ms: cfg.timeout_ms,
                        max_response_bytes: cfg.max_response_bytes,
                    };
                    WasmSession::connect_http(
                        http_cfg,
                        auth,
                        &spec.client_name,
                        &spec.client_version,
                        WasmHttpTransport,
                        WasmClock,
                    )
                    .await
                    .map_err(to_wit_error)?
                }
                WitTransportConfig::Stdio(cfg) => {
                    let stdio_cfg = StdioConfig {
                        program: cfg.program,
                        args: cfg.args,
                        cwd: cfg.cwd,
                        env: cfg.env,
                        timeout_ms: cfg.timeout_ms,
                        max_response_bytes: cfg.max_response_bytes,
                    };
                    let stdio = WasmStdioTransport::spawn(&stdio_cfg)
                        .await
                        .map_err(to_wit_error)?;
                    match WasmSession::connect_stdio(
                        stdio_cfg,
                        auth,
                        &spec.client_name,
                        &spec.client_version,
                        stdio,
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(err) => return Err(to_wit_error(err)),
                    }
                }
            };

            let connection_id = alloc_connection_id();
            CONNECTIONS.with(|map| {
                map.borrow_mut()
                    .insert(connection_id.clone(), Rc::new(RefCell::new(Some(session))));
            });

            Ok(WitSessionInfo {
                connection_id,
                protocol_version: info.protocol_version,
                mcp_session_id: info.mcp_session_id,
                server_info_json: info.server_info_json,
                capabilities_json: info.capabilities_json,
            })
        }

        async fn list_tools(
            connection_id: String,
            cursor: Option<String>,
        ) -> Result<String, WitMcpError> {
            with_session(&connection_id, async |s| s.list_tools(cursor.as_deref()).await).await
        }

        async fn call_tool(
            connection_id: String,
            name: String,
            arguments_json: String,
        ) -> Result<String, WitMcpError> {
            with_session(&connection_id, async |s| {
                s.call_tool(&name, &arguments_json).await
            })
            .await
        }

        async fn list_resources(
            connection_id: String,
            cursor: Option<String>,
        ) -> Result<String, WitMcpError> {
            with_session(&connection_id, async |s| {
                s.list_resources(cursor.as_deref()).await
            })
            .await
        }

        async fn read_resource(
            connection_id: String,
            uri: String,
        ) -> Result<String, WitMcpError> {
            with_session(&connection_id, async |s| s.read_resource(&uri).await).await
        }

        async fn list_prompts(
            connection_id: String,
            cursor: Option<String>,
        ) -> Result<String, WitMcpError> {
            with_session(&connection_id, async |s| {
                s.list_prompts(cursor.as_deref()).await
            })
            .await
        }

        async fn get_prompt(
            connection_id: String,
            name: String,
            arguments_json: Option<String>,
        ) -> Result<String, WitMcpError> {
            with_session(&connection_id, async |s| {
                s.get_prompt(&name, arguments_json.as_deref()).await
            })
            .await
        }

        async fn ping(connection_id: String) -> Result<(), WitMcpError> {
            with_session(&connection_id, async |s| s.ping().await).await
        }

        async fn close(connection_id: String) -> Result<(), WitMcpError> {
            let slot = CONNECTIONS.with(|map| map.borrow_mut().remove(&connection_id));
            let Some(slot) = slot else {
                return Ok(());
            };
            let Some(mut session) = slot.borrow_mut().take() else {
                return Err(to_wit_error(McpError::new(
                    ErrorCode::InvalidRequest,
                    None,
                    "MCP connection is busy with an in-flight call",
                    true,
                )));
            };
            session.close().await.map_err(to_wit_error)
        }
    }

    export!(Component);
}
