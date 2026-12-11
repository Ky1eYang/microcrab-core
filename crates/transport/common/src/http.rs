//! Shared HTTP/TLS client construction with non-redirecting and SSRF-safe defaults.
use crate::endpoint::{validate_max_request_bytes, validate_provider_endpoint};
use crate::error::TransportCommonError;
use std::time::Duration;

#[cfg(test)]
mod tests;

/// Start an HTTP client using an explicit TLS feature if selected, otherwise
/// defaulting to Schannel on Windows and Rustls elsewhere.
/// Callers retain ownership of redirects, timeouts, proxies and connection pools.
pub fn client_builder() -> reqwest::ClientBuilder {
    #[cfg(all(feature = "tls-rustls", not(feature = "tls-native")))]
    {
        reqwest::Client::builder().use_rustls_tls()
    }
    #[cfg(all(feature = "tls-native", not(feature = "tls-rustls")))]
    {
        reqwest::Client::builder().use_native_tls()
    }
    #[cfg(not(any(
        all(feature = "tls-rustls", not(feature = "tls-native")),
        all(feature = "tls-native", not(feature = "tls-rustls"))
    )))]
    {
        #[cfg(windows)]
        {
            reqwest::Client::builder().use_native_tls()
        }
        #[cfg(not(windows))]
        {
            reqwest::Client::builder().use_rustls_tls()
        }
    }
}

/// Validate provider endpoint URL and request settings and construct the shared non-redirecting HTTP client.
pub fn build_provider_client(
    url: &reqwest::Url,
    allow_query: bool,
    model: &str,
    timeout_ms: u64,
    max_request_bytes: Option<u64>,
) -> Result<reqwest::Client, TransportCommonError> {
    let local = validate_provider_endpoint(url, allow_query)?;
    if model.trim().is_empty() {
        return Err(TransportCommonError::config(
            "provider model must be nonempty",
        ));
    }
    if timeout_ms == 0 {
        return Err(TransportCommonError::config(
            "provider inactivity timeout must be positive",
        ));
    }
    validate_max_request_bytes(max_request_bytes)?;
    let mut builder = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(timeout_ms.min(20_000)));
    if local {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|_| TransportCommonError::config("cannot construct provider HTTP client"))
}
