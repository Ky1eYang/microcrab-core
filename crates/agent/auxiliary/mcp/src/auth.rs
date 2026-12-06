//! Authentication engine: Header Token and OAuth 2.1 Client Credentials
//! (RFC 9728 Protected Resource Metadata, RFC 8414 AS Metadata, RFC 8707 Resource Indicators).
use std::fmt;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde_json::Value;
use url::form_urlencoded;

use crate::error::{ErrorCode, McpError};
use crate::http::{
    HttpRequest, HttpTransport, validate_endpoint_url, validate_header_name, validate_header_value,
};

const AUTH_REFRESH_SKEW_MS: u64 = 30_000;
const AUTH_DISCOVERY_MAX_BYTES: usize = 256 * 1024;

pub(crate) trait Clock {
    fn now_unix_ms(&self) -> Result<u64, McpError>;
}

#[derive(Clone)]
pub(crate) struct HeaderTokenAuth {
    pub(crate) header_name: String,
    pub(crate) prefix: Option<String>,
    pub(crate) token: String,
}

impl fmt::Debug for HeaderTokenAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderTokenAuth")
            .field("header_name", &self.header_name)
            .field("prefix", &self.prefix)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone)]
pub(crate) struct OAuthClientConfig {
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) token_endpoint: Option<String>,
    pub(crate) scopes: Vec<String>,
    pub(crate) resource: Option<String>,
}

impl fmt::Debug for OAuthClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClientConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("token_endpoint", &self.token_endpoint)
            .field("scopes", &self.scopes)
            .field("resource", &self.resource)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub(crate) enum AuthConfig {
    None,
    HeaderToken(HeaderTokenAuth),
    OAuthClientCredentials(OAuthClientConfig),
}

#[derive(Clone)]
struct CachedToken {
    access_token: String,
    expires_at_ms: Option<u64>,
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedToken")
            .field("access_token", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WwwAuthenticateBearer {
    pub(crate) resource_metadata: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) error_description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProtectedResourceMetadata {
    pub(crate) resource: Option<String>,
    pub(crate) authorization_servers: Vec<String>,
    pub(crate) scopes_supported: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorizationServerMetadata {
    pub(crate) token_endpoint: String,
    pub(crate) token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Debug)]
pub(crate) struct AuthManager {
    config: AuthConfig,
    cached_token: Option<CachedToken>,
    discovered_token_endpoint: Option<String>,
    discovered_auth_methods: Option<Vec<String>>,
    discovered_resource: Option<String>,
    discovered_scope: Option<String>,
}

impl AuthManager {
    pub(crate) fn new(config: AuthConfig) -> Result<Self, McpError> {
        match &config {
            AuthConfig::None => {}
            AuthConfig::HeaderToken(h) => {
                validate_header_name(&h.header_name)?;
                if h.token.trim().is_empty() {
                    return Err(McpError::invalid_request("header token must not be empty"));
                }
                let formatted = format_header_token(h)?;
                validate_header_value(&formatted)?;
            }
            AuthConfig::OAuthClientCredentials(oauth) => {
                if oauth.client_id.trim().is_empty() {
                    return Err(McpError::invalid_request("oauth client-id must not be empty"));
                }
                if oauth.client_secret.is_empty() {
                    return Err(McpError::invalid_request(
                        "oauth client-secret must not be empty",
                    ));
                }
                if let Some(ep) = &oauth.token_endpoint {
                    let _ = validate_endpoint_url(ep)?;
                }
                if let Some(res) = &oauth.resource {
                    let _ = validate_endpoint_url(res)?;
                }
            }
        }
        Ok(Self {
            config,
            cached_token: None,
            discovered_token_endpoint: None,
            discovered_auth_methods: None,
            discovered_resource: None,
            discovered_scope: None,
        })
    }

    pub(crate) fn is_none(&self) -> bool {
        matches!(self.config, AuthConfig::None)
    }

    pub(crate) fn supports_oauth_retry(&self) -> bool {
        matches!(self.config, AuthConfig::OAuthClientCredentials(_))
    }

    pub(crate) async fn prepare_headers<H: HttpTransport, C: Clock>(
        &mut self,
        http: &H,
        clock: &C,
        endpoint_url: &str,
        timeout_ms: Option<u32>,
        challenge: Option<&str>,
        force_refresh: bool,
    ) -> Result<Vec<(String, String)>, McpError> {
        match &self.config {
            AuthConfig::None => Ok(Vec::new()),
            AuthConfig::HeaderToken(h) => {
                let value = format_header_token(h)?;
                Ok(vec![(h.header_name.clone(), value)])
            }
            AuthConfig::OAuthClientCredentials(oauth) => {
                let oauth = oauth.clone();
                let now_ms = clock.now_unix_ms()?;
                if !force_refresh
                    && let Some(cached) = &self.cached_token
                    && is_token_fresh(cached, now_ms)
                {
                    return Ok(vec![(
                        "Authorization".to_owned(),
                        format!("Bearer {}", cached.access_token),
                    )]);
                }

                if force_refresh {
                    self.cached_token = None;
                }

                // When no token_endpoint is configured and none was discovered yet, allow the
                // unauthenticated probe first so the MCP server can reply with 401 WWW-Authenticate.
                if !force_refresh
                    && oauth.token_endpoint.is_none()
                    && self.discovered_token_endpoint.is_none()
                    && challenge.is_none()
                {
                    return Ok(Vec::new());
                }

                self.ensure_token_endpoint(
                    http,
                    endpoint_url,
                    timeout_ms,
                    &oauth,
                    challenge,
                    force_refresh,
                )
                .await?;

                let token_endpoint = oauth
                    .token_endpoint
                    .as_deref()
                    .or(self.discovered_token_endpoint.as_deref())
                    .ok_or_else(|| {
                        McpError::discovery_failed(
                            None,
                            "OAuth token_endpoint could not be determined",
                            false,
                        )
                    })?
                    .to_owned();

                let resource = canonical_resource(
                    endpoint_url,
                    oauth
                        .resource
                        .as_deref()
                        .or(self.discovered_resource.as_deref()),
                )?;

                let scope_string = if !oauth.scopes.is_empty() {
                    Some(oauth.scopes.join(" "))
                } else {
                    self.discovered_scope.clone()
                };

                let token = fetch_client_credentials_token(
                    http,
                    clock,
                    &token_endpoint,
                    &oauth,
                    &resource,
                    scope_string.as_deref(),
                    self.discovered_auth_methods.as_deref(),
                    timeout_ms,
                )
                .await?;

                let auth_header = format!("Bearer {}", token.access_token);
                self.cached_token = Some(token);
                Ok(vec![("Authorization".to_owned(), auth_header)])
            }
        }
    }

    async fn ensure_token_endpoint<H: HttpTransport>(
        &mut self,
        http: &H,
        endpoint_url: &str,
        timeout_ms: Option<u32>,
        oauth: &OAuthClientConfig,
        challenge: Option<&str>,
        force_refresh: bool,
    ) -> Result<(), McpError> {
        if oauth.token_endpoint.is_some() {
            return Ok(());
        }
        let parsed_challenge = challenge.and_then(parse_www_authenticate);
        if let Some(ch) = &parsed_challenge
            && let Some(scope) = &ch.scope
        {
            self.discovered_scope = Some(scope.clone());
        }
        let new_resource_metadata = parsed_challenge
            .as_ref()
            .and_then(|c| c.resource_metadata.as_deref());
        if self.discovered_token_endpoint.is_some() && new_resource_metadata.is_none() {
            return Ok(());
        }
        let _ = force_refresh;

        let prm_urls = prm_candidate_urls(
            endpoint_url,
            parsed_challenge
                .as_ref()
                .and_then(|c| c.resource_metadata.as_deref()),
        )?;

        let mut prm: Option<ProtectedResourceMetadata> = None;
        let mut last_err: Option<McpError> = None;
        for url in prm_urls {
            match fetch_json(http, &url, timeout_ms).await {
                Ok(val) => match parse_prm(&val) {
                    Ok(meta) => {
                        prm = Some(meta);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                },
                Err(e) => last_err = Some(e),
            }
        }

        let prm = prm.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                McpError::discovery_failed(
                    None,
                    "failed to discover OAuth Protected Resource Metadata (RFC 9728)",
                    false,
                )
            })
        })?;

        if let Some(res) = prm.resource {
            let _ = validate_endpoint_url(&res)?;
            self.discovered_resource = Some(res);
        }
        if self.discovered_scope.is_none()
            && let Some(scopes) = prm.scopes_supported
            && !scopes.is_empty()
        {
            self.discovered_scope = Some(scopes.join(" "));
        }

        let issuer = prm.authorization_servers.first().ok_or_else(|| {
            McpError::discovery_failed(
                None,
                "Protected Resource Metadata contains no authorization_servers",
                false,
            )
        })?;

        let as_urls = as_metadata_candidate_urls(issuer)?;
        let mut as_meta: Option<AuthorizationServerMetadata> = None;
        let mut as_err: Option<McpError> = None;
        for url in as_urls {
            match fetch_json(http, &url, timeout_ms).await {
                Ok(val) => match parse_as_metadata(&val) {
                    Ok(meta) => {
                        as_meta = Some(meta);
                        break;
                    }
                    Err(e) => as_err = Some(e),
                },
                Err(e) => as_err = Some(e),
            }
        }

        let as_meta = as_meta.ok_or_else(|| {
            as_err.unwrap_or_else(|| {
                McpError::discovery_failed(
                    None,
                    "failed to discover OAuth Authorization Server Metadata (RFC 8414)",
                    false,
                )
            })
        })?;

        self.discovered_token_endpoint = Some(as_meta.token_endpoint);
        self.discovered_auth_methods = as_meta.token_endpoint_auth_methods_supported;
        Ok(())
    }
}

fn format_header_token(h: &HeaderTokenAuth) -> Result<String, McpError> {
    let val = match h.prefix.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(prefix) => format!("{prefix} {}", h.token),
        None => h.token.clone(),
    };
    validate_header_value(&val)?;
    Ok(val)
}

fn is_token_fresh(cached: &CachedToken, now_ms: u64) -> bool {
    match cached.expires_at_ms {
        None => true,
        Some(exp) => now_ms.saturating_add(AUTH_REFRESH_SKEW_MS) < exp,
    }
}

async fn fetch_json<H: HttpTransport>(
    http: &H,
    url: &str,
    timeout_ms: Option<u32>,
) -> Result<Value, McpError> {
    let _ = validate_endpoint_url(url)?;
    let resp = http
        .send(HttpRequest {
            method: "GET".to_owned(),
            url: url.to_owned(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: Vec::new(),
            timeout_ms,
            max_response_bytes: AUTH_DISCOVERY_MAX_BYTES,
        })
        .await?;
    if !(200..300).contains(&resp.status) {
        return Err(McpError::discovery_failed(
            Some(resp.status),
            format!("metadata endpoint returned HTTP {}", resp.status),
            matches!(resp.status, 408 | 429 | 500..=599),
        ));
    }
    serde_json::from_slice(&resp.body).map_err(|err| {
        McpError::discovery_failed(
            Some(resp.status),
            format!("invalid JSON in OAuth metadata response: {err}"),
            false,
        )
    })
}

fn parse_prm(val: &Value) -> Result<ProtectedResourceMetadata, McpError> {
    let obj = val.as_object().ok_or_else(|| {
        McpError::discovery_failed(None, "PRM metadata must be a JSON object", false)
    })?;
    let servers = obj
        .get("authorization_servers")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            McpError::discovery_failed(None, "PRM metadata missing authorization_servers", false)
        })?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    if servers.is_empty() {
        return Err(McpError::discovery_failed(
            None,
            "PRM metadata authorization_servers is empty",
            false,
        ));
    }
    let resource = obj
        .get("resource")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let scopes_supported = obj
        .get("scopes_supported")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        });
    Ok(ProtectedResourceMetadata {
        resource,
        authorization_servers: servers,
        scopes_supported,
    })
}

fn parse_as_metadata(val: &Value) -> Result<AuthorizationServerMetadata, McpError> {
    let obj = val.as_object().ok_or_else(|| {
        McpError::discovery_failed(None, "AS metadata must be a JSON object", false)
    })?;
    let token_endpoint = obj
        .get("token_endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            McpError::discovery_failed(None, "AS metadata missing token_endpoint", false)
        })?
        .to_owned();
    let _ = validate_endpoint_url(&token_endpoint)?;
    let methods = obj
        .get("token_endpoint_auth_methods_supported")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        });
    Ok(AuthorizationServerMetadata {
        token_endpoint,
        token_endpoint_auth_methods_supported: methods,
    })
}

pub(crate) fn canonical_resource(
    endpoint_url: &str,
    override_resource: Option<&str>,
) -> Result<String, McpError> {
    let raw = override_resource.unwrap_or(endpoint_url);
    let mut url = validate_endpoint_url(raw)?;
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

pub(crate) fn prm_candidate_urls(
    endpoint_url: &str,
    www_auth_resource_metadata: Option<&str>,
) -> Result<Vec<String>, McpError> {
    let mut urls = Vec::new();
    if let Some(explicit) = www_auth_resource_metadata {
        let valid = validate_endpoint_url(explicit)?;
        urls.push(valid.to_string());
        return Ok(urls);
    }
    let endpoint = validate_endpoint_url(endpoint_url)?;
    let origin = endpoint.origin().ascii_serialization();
    let path = endpoint.path();
    if !path.is_empty() && path != "/" {
        let trimmed = path.trim_start_matches('/');
        urls.push(format!("{origin}/.well-known/oauth-protected-resource/{trimmed}"));
    }
    urls.push(format!("{origin}/.well-known/oauth-protected-resource"));
    Ok(urls)
}

pub(crate) fn as_metadata_candidate_urls(issuer_url: &str) -> Result<Vec<String>, McpError> {
    let issuer = validate_endpoint_url(issuer_url)?;
    let origin = issuer.origin().ascii_serialization();
    let path = issuer.path().trim_matches('/');
    let mut urls = Vec::new();
    if path.is_empty() {
        urls.push(format!("{origin}/.well-known/oauth-authorization-server"));
        urls.push(format!("{origin}/.well-known/openid-configuration"));
    } else {
        urls.push(format!(
            "{origin}/.well-known/oauth-authorization-server/{path}"
        ));
        urls.push(format!(
            "{origin}/.well-known/openid-configuration/{path}"
        ));
        urls.push(format!("{origin}/{path}/.well-known/openid-configuration"));
    }
    Ok(urls)
}

async fn fetch_client_credentials_token<H: HttpTransport, C: Clock>(
    http: &H,
    clock: &C,
    token_endpoint: &str,
    oauth: &OAuthClientConfig,
    resource: &str,
    scope: Option<&str>,
    auth_methods: Option<&[String]>,
    timeout_ms: Option<u32>,
) -> Result<CachedToken, McpError> {
    let _ = validate_endpoint_url(token_endpoint)?;

    let use_post_secret = match auth_methods {
        Some(methods) if !methods.iter().any(|m| m == "client_secret_basic") => {
            methods.iter().any(|m| m == "client_secret_post")
        }
        _ => false,
    };

    let mut headers = vec![
        (
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];

    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "client_credentials");
    form.append_pair("resource", resource);
    if let Some(s) = scope
        && !s.trim().is_empty()
    {
        form.append_pair("scope", s.trim());
    }

    if use_post_secret {
        form.append_pair("client_id", &oauth.client_id);
        form.append_pair("client_secret", &oauth.client_secret);
    } else {
        let enc_id: String = form_urlencoded::byte_serialize(oauth.client_id.as_bytes()).collect();
        let enc_secret: String =
            form_urlencoded::byte_serialize(oauth.client_secret.as_bytes()).collect();
        let credentials = format!("{enc_id}:{enc_secret}");
        let encoded = BASE64_STANDARD.encode(credentials.as_bytes());
        headers.push(("Authorization".to_owned(), format!("Basic {encoded}")));
    }

    let body = form.finish().into_bytes();
    let resp = http
        .send(HttpRequest {
            method: "POST".to_owned(),
            url: token_endpoint.to_owned(),
            headers,
            body,
            timeout_ms,
            max_response_bytes: AUTH_DISCOVERY_MAX_BYTES,
        })
        .await?;

    if !(200..300).contains(&resp.status) {
        let error_code = serde_json::from_slice::<Value>(&resp.body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(|e| e.as_str())
                    .map(str::to_owned)
            });
        let msg = match error_code {
            Some(code) => format!(
                "OAuth token endpoint returned HTTP {} ({code})",
                resp.status
            ),
            None => format!("OAuth token endpoint returned HTTP {}", resp.status),
        };
        return Err(McpError::auth_failed(Some(resp.status), msg));
    }

    let payload: Value = serde_json::from_slice(&resp.body).map_err(|err| {
        McpError::auth_failed(
            Some(resp.status),
            format!("invalid JSON in OAuth token response: {err}"),
        )
    })?;

    let access_token = payload
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            McpError::auth_failed(Some(resp.status), "OAuth token response missing access_token")
        })?
        .to_owned();
    validate_header_value(&access_token).map_err(|_| {
        McpError::auth_failed(
            Some(resp.status),
            "OAuth token response contained invalid token characters",
        )
    })?;

    if let Some(token_type) = payload.get("token_type").and_then(|v| v.as_str())
        && !token_type.eq_ignore_ascii_case("bearer")
    {
        return Err(McpError::auth_failed(
            Some(resp.status),
            format!("unsupported OAuth token_type {token_type:?}; expected Bearer"),
        ));
    }

    let now_ms = clock.now_unix_ms()?;
    let expires_at_ms = payload
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .and_then(|secs| now_ms.checked_add(secs.saturating_mul(1000)));

    Ok(CachedToken {
        access_token,
        expires_at_ms,
    })
}

/// Parses a `WWW-Authenticate` header for a `Bearer` challenge and its auth-params.
pub(crate) fn parse_www_authenticate(header: &str) -> Option<WwwAuthenticateBearer> {
    let bytes = header.as_bytes();
    let mut i = 0usize;
    let mut found_bearer = false;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if bytes[i..].len() >= 6
            && header[i..i + 6].eq_ignore_ascii_case("bearer")
            && (i + 6 == bytes.len() || matches!(bytes[i + 6], b' ' | b'\t' | b','))
        {
            i += 6;
            found_bearer = true;
            break;
        }
        let mut in_quotes = false;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
            } else if b == b'"' {
                in_quotes = true;
            } else if b == b',' {
                break;
            }
        }
    }
    if !found_bearer {
        return None;
    }

    let mut out = WwwAuthenticateBearer {
        resource_metadata: None,
        scope: None,
        error: None,
        error_description: None,
    };

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b' ' | b'\t' | b',') {
            i += 1;
        }
        let key = &header[key_start..i];
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        i += 1;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut buf = String::new();
            let mut escaped = false;
            while i < bytes.len() {
                let ch = header[i..].chars().next()?;
                i += ch.len_utf8();
                if escaped {
                    buf.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                } else {
                    buf.push(ch);
                }
            }
            buf
        } else {
            let val_start = i;
            while i < bytes.len() && !matches!(bytes[i], b',' | b' ' | b'\t') {
                i += 1;
            }
            header[val_start..i].to_owned()
        };

        if key.eq_ignore_ascii_case("resource_metadata") {
            out.resource_metadata = Some(value);
        } else if key.eq_ignore_ascii_case("scope") {
            out.scope = Some(value);
        } else if key.eq_ignore_ascii_case("error") {
            out.error = Some(value);
        } else if key.eq_ignore_ascii_case("error_description") {
            out.error_description = Some(value);
        }
    }

    Some(out)
}

#[allow(dead_code)]
fn _keep_error_code_used() -> ErrorCode {
    ErrorCode::AuthFailed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_www_authenticate_bearer_parameters() {
        let hdr = r#"Bearer realm="mcp", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="mcp:tools mcp:read", error="invalid_token""#;
        let parsed = parse_www_authenticate(hdr).unwrap();
        assert_eq!(
            parsed.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource")
        );
        assert_eq!(parsed.scope.as_deref(), Some("mcp:tools mcp:read"));
        assert_eq!(parsed.error.as_deref(), Some("invalid_token"));
    }

    #[test]
    fn derives_rfc9728_and_rfc8414_urls() {
        assert_eq!(
            prm_candidate_urls("https://api.example.com/v1/mcp", None).unwrap(),
            vec![
                "https://api.example.com/.well-known/oauth-protected-resource/v1/mcp",
                "https://api.example.com/.well-known/oauth-protected-resource",
            ]
        );
        assert_eq!(
            as_metadata_candidate_urls("https://auth.example.com/tenant1").unwrap(),
            vec![
                "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
                "https://auth.example.com/.well-known/openid-configuration/tenant1",
                "https://auth.example.com/tenant1/.well-known/openid-configuration",
            ]
        );
        assert_eq!(
            canonical_resource("https://api.example.com/mcp?foo=bar", None).unwrap(),
            "https://api.example.com/mcp"
        );
    }

    #[test]
    fn debug_output_redacts_all_secrets() {
        let header_auth = HeaderTokenAuth {
            header_name: "X-API-Key".into(),
            prefix: Some("Bearer".into()),
            token: "super-secret-header-token".into(),
        };
        let oauth = OAuthClientConfig {
            client_id: "client-1".into(),
            client_secret: "super-secret-oauth-client-secret".into(),
            token_endpoint: None,
            scopes: vec!["mcp:tools".into()],
            resource: None,
        };
        let cached = CachedToken {
            access_token: "super-secret-access-token".into(),
            expires_at_ms: Some(999999),
        };
        let combined = format!("{header_auth:?} {oauth:?} {cached:?}");
        assert!(!combined.contains("super-secret-header-token"));
        assert!(!combined.contains("super-secret-oauth-client-secret"));
        assert!(!combined.contains("super-secret-access-token"));
        assert!(combined.contains("[REDACTED]"));
    }
}
