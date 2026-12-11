//! Provider endpoint admission, SSRF guardrails, and resource path resolution.
use crate::error::TransportCommonError;

pub fn is_local_host(url: &reqwest::Url) -> bool {
    matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    ) || url
        .host_str()
        .and_then(|h| h.parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| match ip {
            std::net::IpAddr::V4(ipv4) => ipv4.is_loopback() || ipv4.is_private(),
            std::net::IpAddr::V6(ipv6) => ipv6.is_loopback(),
        })
}

/// Validate that a provider endpoint uses HTTPS (or loopback/private HTTP),
/// carries no credentials or fragment, and satisfies query-string policy.
/// Returns `true` when the resolved host is local/private.
pub fn validate_provider_endpoint(
    url: &reqwest::Url,
    allow_query: bool,
) -> Result<bool, TransportCommonError> {
    let local = is_local_host(url);
    if (!matches!(url.scheme(), "https") && !(url.scheme() == "http" && local))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || (!allow_query && url.query().is_some())
        || url.host_str().is_none()
    {
        return Err(TransportCommonError::config(if allow_query {
            "provider endpoint requires HTTPS (or loopback HTTP), without credentials or fragment"
        } else {
            "provider endpoint requires HTTPS (or loopback HTTP), without credentials, query or fragment"
        }));
    }
    Ok(local)
}

/// Append a native resource suffix to the URL path without changing route queries.
/// Endpoint admission remains with the calling configuration/adapter validator.
pub fn resolve_resource_endpoint(
    endpoint: &str,
    suffix: &str,
) -> Result<String, TransportCommonError> {
    let mut url = reqwest::Url::parse(endpoint.trim())
        .map_err(|_| TransportCommonError::config("invalid provider endpoint"))?;
    let path = url.path().trim_end_matches('/');
    let path = if path.ends_with(suffix) {
        path.to_owned()
    } else {
        format!("{path}{suffix}")
    };
    url.set_path(&path);
    Ok(url.into())
}

pub fn validate_max_request_bytes(
    max_request_bytes: Option<u64>,
) -> Result<(), TransportCommonError> {
    if max_request_bytes == Some(0) {
        return Err(TransportCommonError::config(
            "provider request byte budget must be positive",
        ));
    }
    Ok(())
}
