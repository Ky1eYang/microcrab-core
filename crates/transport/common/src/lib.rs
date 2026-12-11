//! Shared HTTP/TLS client construction, SSRF guardrails, custom headers, and auth primitives.

pub mod endpoint;
pub mod error;
pub mod headers;
pub mod http;

pub use endpoint::{
    is_local_host, resolve_resource_endpoint, validate_max_request_bytes,
    validate_provider_endpoint,
};
pub use error::TransportCommonError;
pub use headers::{
    AuthMode, MAX_CUSTOM_HEADER_VALUE_BYTES, MAX_CUSTOM_HEADERS, apply_custom_headers,
    parse_custom_headers, validate_api_key_header,
};
pub use http::{build_provider_client, client_builder};
