//! Shared HTTP/TLS client helpers delegated to `microcrab-transport-common`.

pub use microcrab_transport_common::client_builder;

pub(crate) fn build_provider_client(
    url: &reqwest::Url,
    allow_query: bool,
    model: &str,
    timeout_ms: u64,
    max_request_bytes: Option<u64>,
) -> Result<reqwest::Client, crate::Error> {
    microcrab_transport_common::build_provider_client(
        url,
        allow_query,
        model,
        timeout_ms,
        max_request_bytes,
    )
    .map_err(Into::into)
}
