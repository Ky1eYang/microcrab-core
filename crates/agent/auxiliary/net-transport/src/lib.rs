//! Rust HTTP/TLS/WebSocket auxiliary component for MicroCrab Agents.
//! Targets `wasm32-unknown-unknown` with ZERO WASI imports.

wit_bindgen::generate!({
    path: "wit",
    world: "net-transport",
    generate_all,
});

mod entropy;
mod http_client;
mod tls_stream;
mod ws_client;

use exports::microcrab::net_transport::transport::{
    BudgetSnapshot, Guest, HttpResponse, StreamHandles, TransportError, WsPullResult,
};

struct Component;

impl Guest for Component {
    async fn http_get(url: String, max_bytes: u32) -> Result<HttpResponse, TransportError> {
        http_client::http_get(&url, max_bytes).await
    }

    async fn ws_open(url: String) -> Result<String, TransportError> {
        ws_client::ws_open(&url).await
    }

    fn ws_status(id: String) -> Result<(), TransportError> {
        ws_client::ws_status(&id)
    }

    async fn ws_send(id: String, text: String) -> Result<(), TransportError> {
        ws_client::ws_send(&id, &text).await
    }

    async fn ws_pull(
        id: String,
        max_bytes: u32,
        soft_wait_ms: u32,
    ) -> Result<WsPullResult, TransportError> {
        ws_client::ws_pull(&id, max_bytes, soft_wait_ms).await
    }

    fn ws_budget(id: String) -> Result<BudgetSnapshot, TransportError> {
        ws_client::ws_budget(&id)
    }

    fn ws_try_pull(id: String, max_bytes: u32) -> Result<WsPullResult, TransportError> {
        ws_client::ws_try_pull(&id, max_bytes)
    }

    async fn ws_wait_ready(id: String) -> Result<(), TransportError> {
        ws_client::ws_wait_ready(&id).await
    }

    fn ws_pause_observer(id: String, paused: bool) {
        ws_client::ws_pause_observer(&id, paused);
    }

    fn ws_settle(id: String) -> Result<(), TransportError> {
        ws_client::ws_settle(&id)
    }

    async fn ws_close(id: String) -> Result<(), TransportError> {
        ws_client::ws_close(&id).await
    }

    async fn ws_start_stream(id: String) -> Result<StreamHandles, TransportError> {
        ws_client::ws_start_stream(&id).await
    }

    fn ws_publish_event(id: String, channel: String, content: String) -> Result<(), TransportError> {
        ws_client::ws_publish_event(&id, &channel, &content)
    }

    fn ws_finish_stream(
        id: String,
        error_code: Option<String>,
        error_message: Option<String>,
    ) -> Result<(), TransportError> {
        ws_client::ws_finish_stream(
            &id,
            error_code.as_deref(),
            error_message.as_deref(),
        )
    }
}

export!(Component);
