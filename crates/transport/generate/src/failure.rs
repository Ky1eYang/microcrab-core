//! In-band provider failures keep typed retry policy without retaining private bodies.
use crate::{Error, ProviderStatusDetail};
use microcrab_protocol::diagnostic::sanitize;
use serde_json::Value;

pub(crate) const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
pub(crate) const MAX_REJECTION_BYTES: usize = 64 * 1024;
pub(crate) const MAX_CODE_BYTES: usize = 128;
pub(crate) const MAX_MESSAGE_BYTES: usize = 512;
const MAX_PLAIN_BODY_BYTES: usize = 4096;

/// A failed error-body drain must not replace an already known HTTP rejection.
/// Successful responses retain their network error and retry classification.
/// Timeout stays distinct from other transport failures. Protocol adapters log
/// through this one classifier instead of copying the branch.
pub(crate) fn transport_error(
    error: reqwest::Error,
    protocol: &'static str,
    context: &'static str,
) -> Error {
    if error.is_timeout() {
        Error::ProviderTimeout
    } else {
        tracing::warn!(
            protocol,
            context,
            connect = error.is_connect(),
            request = error.is_request(),
            body = error.is_body(),
            decode = error.is_decode(),
            redirect = error.is_redirect(),
            status = error.status().map(|status| status.as_u16()),
            "provider transport failure"
        );
        let error = error.without_url();
        let mut message = format!(
            "{protocol} {context}: {}",
            microcrab_protocol::diagnostic::describe(&error, 2048)
        );
        let mut source = std::error::Error::source(&error);
        for _ in 0..4 {
            let Some(cause) = source else {
                break;
            };
            if message.len() >= 4096 {
                break;
            }
            message.push_str(": ");
            message.push_str(&microcrab_protocol::diagnostic::describe(cause, 1024));
            source = cause.source();
        }
        Error::TransportFailure(message.into())
    }
}

pub(crate) fn body_error(status: reqwest::StatusCode, error: Error) -> Error {
    if status.is_success() {
        error
    } else {
        Error::provider_status(status.as_u16())
    }
}

fn looks_like_html(trimmed: &str) -> bool {
    let prefix = trimmed
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    prefix.starts_with("<!doctype")
        || prefix.starts_with("<html")
        || prefix.starts_with("<head")
        || prefix.starts_with("<body")
        || prefix.starts_with("<?xml")
        || (prefix.starts_with('<')
            && [
                "<html", "<head", "<body", "<title", "<script", "<div", "<p>", "<h1",
            ]
            .iter()
            .any(|tag| prefix.contains(tag)))
}

pub(crate) fn clean_detail_field(raw: &str, max_bytes: usize) -> Option<String> {
    if raw.len() > MAX_ERROR_BODY_BYTES || raw.contains('\0') {
        return None;
    }
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() || looks_like_html(&collapsed) {
        return None;
    }
    let cleaned = sanitize(&collapsed, max_bytes);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "[redacted]" {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn extract_code(object: &Value) -> Option<String> {
    for key in ["code", "status"] {
        if let Some(value) = object.get(key).and_then(Value::as_str) {
            return Some(value.to_owned());
        }
    }
    for key in ["code", "status"] {
        if let Some(number) = object.get(key).and_then(|value| value.as_i64()) {
            return Some(number.to_string());
        }
    }
    None
}

fn extract_json_detail(value: &Value) -> Option<ProviderStatusDetail> {
    let object = value
        .get("error")
        .filter(|entry| entry.is_object())
        .or_else(|| {
            value
                .pointer("/response/error")
                .filter(|entry| entry.is_object())
        })
        .or_else(|| {
            value
                .as_array()
                .and_then(|items| items.first())
                .and_then(|first| first.get("error"))
                .filter(|entry| entry.is_object())
        })
        .or_else(|| value.is_object().then_some(value))?;

    let provider_code = extract_code(object);
    let provider_type = object
        .get("type")
        .and_then(Value::as_str)
        .filter(|kind| !(std::ptr::eq(object, value) && *kind == "error"));
    let message = object
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| {
            object.get("detail").and_then(|detail| {
                detail
                    .as_str()
                    .or_else(|| detail.get("message").and_then(Value::as_str))
            })
        })
        .or_else(|| value.get("error").and_then(Value::as_str));

    ProviderStatusDetail::new(provider_code.as_deref(), provider_type, message)
}

fn extract_plain_detail(trimmed: &[u8]) -> Option<ProviderStatusDetail> {
    let text = std::str::from_utf8(trimmed).ok()?;
    if text.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return None;
    }
    let line = text.lines().next()?.trim();
    let description = &line[..line.floor_char_boundary(MAX_PLAIN_BODY_BYTES)];
    ProviderStatusDetail::new(None, None, Some(description))
}

/// Extract bounded, sanitized provider status details after slicing raw input.
/// Preserves a clean status-only fallback for redirects, binary/HTML pages, or malformed bodies.
pub(crate) fn provider_status(status: reqwest::StatusCode, media_type: &str, body: &[u8]) -> Error {
    let code = status.as_u16();
    if !(status.is_client_error() || status.is_server_error()) {
        return Error::provider_status(code);
    }
    if body.len() > MAX_ERROR_BODY_BYTES {
        return Error::provider_status(code);
    }
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() {
        return Error::provider_status(code);
    }
    let is_json_media_type = media_type == "application/json" || media_type.ends_with("+json");
    let plain = matches!(media_type, "" | "text/plain");
    let array = trimmed
        .strip_prefix(b"[")
        .is_some_and(|tail| tail.trim_ascii_start().starts_with(b"{") || trimmed.ends_with(b"]"));
    let detail = if is_json_media_type || (plain && (trimmed.starts_with(b"{") || array)) {
        serde_json::from_slice::<Value>(trimmed)
            .ok()
            .and_then(|value| extract_json_detail(&value))
    } else if plain {
        extract_plain_detail(trimmed)
    } else {
        None
    };
    Error::provider_status_with_detail(code, detail)
}

pub(crate) fn response_error(error: Error) -> Error {
    match error {
        Error::Json(error) => Error::decode(error),
        Error::Protocol(cause) => Error::Provider(crate::ProviderError::protocol(cause)),
        error => error,
    }
}

pub(crate) fn provider_failure(value: &Value) -> Error {
    let error = value
        .get("error")
        .filter(|error| !error.is_null())
        .or_else(|| {
            value
                .pointer("/response/error")
                .filter(|error| !error.is_null())
        })
        .unwrap_or(value);
    let transient = ["code", "status", "type"].iter().any(|field| {
        let Some(value) = error.get(*field) else {
            return false;
        };
        if let Some(status) = value.as_u64().or_else(|| value.as_str()?.parse().ok()) {
            return matches!(status, 408 | 429 | 500..=599);
        }
        value.as_str().is_some_and(|kind| {
            matches!(
                kind.to_ascii_lowercase().as_str(),
                "server_error"
                    | "internal_error"
                    | "internal_server_error"
                    | "overloaded_error"
                    | "rate_limit_error"
                    | "rate_limit_exceeded"
                    | "unavailable"
                    | "internal"
                    | "resource_exhausted"
                    | "deadline_exceeded"
            )
        })
    });
    let facts = crate::ProviderFailure::from_value(error);
    if transient {
        Error::ProviderUnavailable(facts)
    } else {
        Error::Provider(crate::ProviderError::failure(facts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn in_band_failure_policy_uses_codes_not_private_messages() {
        for value in [
            json!({"error":{"code":503}}),
            json!({"error":{"type":"overloaded_error"}}),
            json!({"response":{"error":{"code":"server_error"}}}),
            json!({"error":{"status":"RESOURCE_EXHAUSTED"}}),
        ] {
            assert!(matches!(
                provider_failure(&value),
                Error::ProviderUnavailable(_)
            ));
        }
        for value in [
            json!({"error":{"code":401,"message":"private"}}),
            json!({"error":{"type":"invalid_request_error"}}),
            json!({"error":{"message":"server_error private text"}}),
            json!({"type":"response.incomplete"}),
        ] {
            let error = provider_failure(&value);
            assert!(matches!(error, Error::Provider(_)));
            assert!(!error.to_string().contains("private"));
        }
    }

    #[test]
    fn provider_status_requires_complete_supported_content() {
        for (media, body) in [
            ("text/plain", b"partial \xc3".as_slice()),
            ("application/octet-stream", b"binary header"),
            ("text/html", br#"{"message":"wrong content type"}"#),
            ("text/plain", b"[{\"error\":"),
        ] {
            assert!(
                matches!(
                    provider_status(reqwest::StatusCode::BAD_GATEWAY, media, body),
                    Error::ProviderStatus { detail: None, .. }
                ),
                "{media} {body:?}"
            );
        }
    }

    #[test]
    fn provider_status_rejects_oversized_retry_evidence() {
        let mut body = br#"{"error":{"code":"failed_to_download_image"}}"#.to_vec();
        body.resize(64 * 1024 + 1, b' ');
        assert!(
            crate::media::remote_image_fetch_rejection(reqwest::StatusCode::BAD_REQUEST, &body)
                .is_none()
        );
    }

    #[test]
    fn provider_status_extracts_sanitized_details_and_bounds_reads() {
        let err = provider_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            "application/json",
            br#"{"error":{"code":"rate_limit_exceeded","type":"tokens","message":"Too many tokens with Bearer sk-secret12345678901234567890"}}"#,
        );
        match err {
            Error::ProviderStatus {
                status: 429,
                detail: Some(detail),
            } => {
                assert_eq!(detail.provider_code(), Some("rate_limit_exceeded"));
                assert_eq!(detail.provider_type(), Some("tokens"));
                let msg = detail.message().unwrap();
                assert!(msg.contains("Too many tokens"));
                assert!(!msg.contains("sk-secret"));
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let anthropic = provider_status(
            reqwest::StatusCode::BAD_REQUEST,
            "application/json",
            br#"{"type":"error","error":{"type":"invalid_request_error","message":"messages: too long"}}"#,
        );
        assert!(matches!(
            anthropic,
            Error::ProviderStatus {
                status: 400,
                detail: Some(ref d)
            } if d.provider_type() == Some("invalid_request_error")
                && d.message() == Some("messages: too long")
        ));

        let google = provider_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            "application/json",
            br#"[{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Quota exceeded"}}]"#,
        );
        assert!(matches!(
            google,
            Error::ProviderStatus {
                status: 429,
                detail: Some(ref d)
            } if d.provider_code() == Some("RESOURCE_EXHAUSTED")
                && d.message() == Some("Quota exceeded")
        ));

        let html = provider_status(
            reqwest::StatusCode::BAD_GATEWAY,
            "text/html",
            b"<html><body><h1>502 Bad Gateway</h1></body></html>",
        );
        assert!(matches!(
            html,
            Error::ProviderStatus {
                status: 502,
                detail: None
            }
        ));

        let invalid_utf8 = provider_status(
            reqwest::StatusCode::BAD_GATEWAY,
            "text/plain",
            &[0xff, 0xfe, b'b', b'a', b'd'],
        );
        assert!(matches!(
            invalid_utf8,
            Error::ProviderStatus {
                status: 502,
                detail: None
            }
        ));

        let redirect = provider_status(
            reqwest::StatusCode::FOUND,
            "text/plain",
            b"secret-credential",
        );
        assert!(matches!(
            redirect,
            Error::ProviderStatus {
                status: 302,
                detail: None
            }
        ));

        let malformed_json = provider_status(
            reqwest::StatusCode::BAD_GATEWAY,
            "application/json",
            b"{invalid json",
        );
        assert!(matches!(
            malformed_json,
            Error::ProviderStatus {
                status: 502,
                detail: None
            }
        ));

        let mut oversized = br#"{"error":{"message":""#.to_vec();
        oversized.extend(std::iter::repeat_n(b'a', MAX_ERROR_BODY_BYTES * 2));
        oversized.extend_from_slice(br#""}}"#);
        let bounded = provider_status(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "application/json",
            &oversized,
        );
        assert!(matches!(
            bounded,
            Error::ProviderStatus {
                status: 500,
                detail: None
            }
        ));

        let mut split_utf8 = b"ok ".repeat((MAX_PLAIN_BODY_BYTES - 1) / 3);
        split_utf8.resize(MAX_PLAIN_BODY_BYTES - 1, b'a');
        split_utf8.extend_from_slice("é".as_bytes());
        let plain_utf8 =
            provider_status(reqwest::StatusCode::BAD_GATEWAY, "text/plain", &split_utf8);
        assert!(matches!(
            plain_utf8,
            Error::ProviderStatus {
                status: 502,
                detail: Some(ref d)
            } if d.message().is_some_and(|m| m.starts_with("ok ok"))
        ));

        let bracketed_plain = provider_status(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            "text/plain",
            b"[WARN] rate limited by edge",
        );
        assert!(matches!(
            bracketed_plain,
            Error::ProviderStatus {
                status: 429,
                detail: Some(ref d)
            } if d.message() == Some("[redacted] rate limited by edge")
        ));

        let html_as_plain = provider_status(
            reqwest::StatusCode::BAD_GATEWAY,
            "text/plain",
            b"<html><body>502 Bad Gateway</body></html>",
        );
        assert!(matches!(
            html_as_plain,
            Error::ProviderStatus {
                status: 502,
                detail: None
            }
        ));

        let redacted_only = provider_status(
            reqwest::StatusCode::UNAUTHORIZED,
            "application/json",
            br#"{"error":{"message":"sk-secret12345678901234567890"}}"#,
        );
        assert!(matches!(
            redacted_only,
            Error::ProviderStatus {
                status: 401,
                detail: None
            }
        ));

        let bracketed_html = provider_status(
            reqwest::StatusCode::BAD_GATEWAY,
            "text/html",
            b"[html]<html><body>502</body></html>",
        );
        assert!(matches!(
            bracketed_html,
            Error::ProviderStatus {
                status: 502,
                detail: None
            }
        ));

        let bracketed_nul = provider_status(
            reqwest::StatusCode::BAD_GATEWAY,
            "text/plain",
            b"[bad\0payload]",
        );
        assert!(matches!(
            bracketed_nul,
            Error::ProviderStatus {
                status: 502,
                detail: None
            }
        ));
    }
}
