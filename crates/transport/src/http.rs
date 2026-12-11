//! HTTP clients use the platform's mature TLS backend without overriding a
//! process-wide Rustls provider. Normal certificate and hostname checks remain
//! enabled; callers own additional trust roots and other HTTP client settings.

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
pub(crate) fn build_provider_client(
    url: &reqwest::Url,
    allow_query: bool,
    model: &str,
    timeout_ms: u64,
    max_request_bytes: Option<u64>,
) -> Result<reqwest::Client, crate::Error> {
    use std::time::Duration;

    let local = matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    ) || url
        .host_str()
        .and_then(|h| h.parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| match ip {
            std::net::IpAddr::V4(ipv4) => ipv4.is_loopback() || ipv4.is_private(),
            std::net::IpAddr::V6(ipv6) => ipv6.is_loopback(),
        });
    if (!matches!(url.scheme(), "https") && !(url.scheme() == "http" && local))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (!allow_query && url.query().is_some())
        || url.host_str().is_none()
    {
        return Err(crate::Error::config(if allow_query {
            "provider endpoint requires HTTPS (or loopback HTTP), without credentials or fragment"
        } else {
            "provider endpoint requires HTTPS (or loopback HTTP), without credentials, query or fragment"
        }));
    }
    if model.trim().is_empty() {
        return Err(crate::Error::config("provider model must be nonempty"));
    }
    if timeout_ms == 0 {
        return Err(crate::Error::config(
            "provider inactivity timeout must be positive",
        ));
    }
    crate::config::validate_max_request_bytes(max_request_bytes)?;
    let mut builder = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(timeout_ms.min(20_000)));
    if local {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|_| crate::Error::config("cannot construct provider HTTP client"))
}
