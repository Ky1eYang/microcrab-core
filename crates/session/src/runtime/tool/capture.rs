//! Runtime `_into` directive parsing, schema injection, extraction, and detached flushing.
use crate::Error;
use crate::admission::variables::{
    MAX_AGENT_VARIABLE_BYTES, MAX_SECRET_VARIABLE_BYTES, truncate_utf8_tail, validate_custom_key,
};
use crate::runtime::execution::capture::{
    CaptureFlushOutcome, CaptureFormat, CaptureLifecycleState, CaptureMetadata, CapturePayloadKind,
    CaptureTarget, DetachedCaptureFlush, OutputCaptureSpec,
};
use crate::runtime::execution::{ExecutionId, ExecutionRegistry};
use microcrab_protocol::{ToolDefinition, VariableVisibility};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

pub(crate) const INTO_FIELD: &str = "_into";
const MAX_INTO_BYTES: usize = 640;
const MAX_POINTER_BYTES: usize = 512;

/// Concise optional parameter schema injected on WASM/External tools at registration time.
/// Full documentation lives once in `SYSTEM.tmpl` (`variable-capture` hint).
pub(crate) fn into_schema_property() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": MAX_INTO_BYTES,
        "description": "Redirect tool output into a variable or secret (see variable-capture)."
    })
}

/// Returns `true` when `frozen` is the pre-`261229-13` exact counterpart of `installed`
/// (identical except lacking the runtime-injected `_into` property).
fn matches_pre_into_definition(frozen: &ToolDefinition, installed: &ToolDefinition) -> bool {
    if frozen.name != installed.name
        || frozen.description != installed.description
        || frozen.attachment_types != installed.attachment_types
    {
        return false;
    }
    let Some(installed_props) = installed
        .parameters
        .get("properties")
        .and_then(Value::as_object)
    else {
        return false;
    };
    if installed_props.get(INTO_FIELD) != Some(&into_schema_property()) {
        return false;
    }
    let mut stripped = installed.parameters.clone();
    if let Some(props) = stripped
        .get_mut("properties")
        .and_then(Value::as_object_mut)
    {
        props.remove(INTO_FIELD);
    }
    frozen.parameters == stripped
}

/// Returns `true` when a raw declared tool definition (`declared`, prior to
/// runtime `_into` injection) matches an installed or frozen model-facing
/// `ToolDefinition` (`runtime_or_frozen`), whether `runtime_or_frozen` has
/// `_into` injected or not (native-`_into` tools, non-object/propertyless
/// schemas, or pre-`261229-13` historical checkpoints).
pub fn matches_declared_definition(
    declared: &ToolDefinition,
    runtime_or_frozen: &ToolDefinition,
) -> bool {
    declared == runtime_or_frozen || matches_pre_into_definition(declared, runtime_or_frozen)
}

use super::invalid_tool_argument as invalid_into;

/// Parse `{{var:[text|trim|json:]KEY[:/pointer]}}` or `{{secret:[text|trim:]KEY[:/pointer]}}`.
pub(crate) fn parse_into_directive(raw: &str) -> Result<OutputCaptureSpec, Error> {
    if raw.is_empty() || raw.len() > MAX_INTO_BYTES || raw.contains('\0') {
        return Err(invalid_into(
            "_into directive must be 1..=640 bytes without NUL",
        ));
    }
    let inner = raw
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
        .ok_or_else(|| {
            invalid_into("_into must use {{var:[fmt:]KEY[:/ptr]}} or {{secret:[fmt:]KEY[:/ptr]}}")
        })?;
    let (target, rest) = if let Some(rest) = inner.strip_prefix("var:") {
        (CaptureTarget::Ordinary, rest)
    } else if let Some(rest) = inner.strip_prefix("secret:") {
        (CaptureTarget::Secret, rest)
    } else {
        return Err(invalid_into(
            "_into target must start with `var:` or `secret:`",
        ));
    };

    let (format, key_and_ptr) = match rest.split_once(':') {
        Some((_head, tail)) if tail.starts_with('/') => (CaptureFormat::Text, rest),
        Some(("text", tail)) => (CaptureFormat::Text, tail),
        Some(("trim", tail)) => (CaptureFormat::Trim, tail),
        Some(("json", tail)) => {
            if target == CaptureTarget::Secret {
                return Err(invalid_into(
                    "_into secret target does not support `json` format; use `text` or `trim`",
                ));
            }
            (CaptureFormat::Json, tail)
        }
        Some(_) => {
            return Err(invalid_into(
                "invalid _into format or separator; use `text`, `trim`, `json` (var only), or a `/json/pointer` suffix",
            ));
        }
        None => (CaptureFormat::Text, rest),
    };

    let (key, source_pointer) = match key_and_ptr.split_once(':') {
        Some((k, ptr)) => {
            if ptr.is_empty() || !ptr.starts_with('/') || ptr.len() > MAX_POINTER_BYTES {
                return Err(invalid_into(
                    "_into source pointer must start with '/' and be <= 512 bytes",
                ));
            }
            if ptr.contains("{{") || ptr.contains("}}") || ptr.contains('\0') {
                return Err(invalid_into("invalid characters in _into source pointer"));
            }
            validate_rfc6901(ptr)?;
            (k, Some(ptr.to_owned()))
        }
        None => (key_and_ptr, None),
    };

    if key.is_empty() || key.len() > 128 || key.contains([':', '/', ' ', '\t', '\r', '\n']) {
        return Err(invalid_into(
            "_into variable key must be 1..=128 bytes without whitespace, colon, or slash",
        ));
    }
    validate_custom_key(key)
        .map_err(|_| invalid_into("_into variable key is empty, invalid, or reserved"))?;
    if target == CaptureTarget::Secret && !microcrab_protocol::valid_secret_key(key) {
        return Err(invalid_into(
            "_into secret key must match [A-Za-z0-9_.-]{1,128}",
        ));
    }
    Ok(OutputCaptureSpec {
        target,
        format,
        key: key.to_owned(),
        source_pointer,
    })
}

fn validate_rfc6901(pointer: &str) -> Result<(), Error> {
    let bytes = pointer.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'~' {
            match bytes.get(i + 1) {
                Some(b'0' | b'1') => i += 2,
                _ => return Err(invalid_into("invalid RFC 6901 escape sequence in _into")),
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

pub(crate) enum ExtractedValue {
    Ordinary {
        value: Value,
        degraded_to_text: bool,
        truncated: bool,
    },
    Secret {
        raw_utf8: String,
    },
    SoftFailed {
        reason: &'static str,
    },
    PendingNoBytes,
}

pub(crate) fn extract_flush_value(flush: &DetachedCaptureFlush) -> ExtractedValue {
    if flush.spec.is_secret() && flush.secret_overflowed {
        return ExtractedValue::SoftFailed {
            reason: "secret_exceeds_8192_bytes",
        };
    }

    let (text, structured, pre_truncated) = match flush.kind {
        CapturePayloadKind::FinalText => match flush.spec.source_pointer.as_deref() {
            Some(ptr) => match select_json_pointer(&flush.text, ptr, flush.spec.format) {
                Ok(selected) => selected,
                Err(reason) => return ExtractedValue::SoftFailed { reason },
            },
            None => (flush.text.clone(), None, false),
        },
        CapturePayloadKind::StreamText => {
            if flush.spec.uses_deep_pointer_on_stream() {
                if !flush.is_terminal {
                    return ExtractedValue::PendingNoBytes;
                }
                if flush.truncated {
                    return ExtractedValue::SoftFailed {
                        reason: "source_stream_truncated_before_pointer",
                    };
                }
                let Some(ptr) = flush.spec.source_pointer.as_deref() else {
                    return ExtractedValue::SoftFailed {
                        reason: "source_pointer_not_found",
                    };
                };
                match select_json_pointer(&flush.text, ptr, flush.spec.format) {
                    Ok(selected) => selected,
                    Err(reason) => return ExtractedValue::SoftFailed { reason },
                }
            } else {
                (flush.text.clone(), None, flush.truncated)
            }
        }
    };

    if flush.spec.is_secret() {
        let candidate = match flush.spec.format {
            CaptureFormat::Trim => text.trim(),
            CaptureFormat::Text | CaptureFormat::Json => text.as_str(),
        };
        if candidate.is_empty() {
            return if !flush.is_terminal {
                ExtractedValue::PendingNoBytes
            } else {
                ExtractedValue::SoftFailed {
                    reason: "empty_secret_output",
                }
            };
        }
        if pre_truncated || candidate.len() > MAX_SECRET_VARIABLE_BYTES {
            return ExtractedValue::SoftFailed {
                reason: "secret_exceeds_8192_bytes",
            };
        }
        return ExtractedValue::Secret {
            raw_utf8: candidate.to_owned(),
        };
    }

    if let Some(value) = structured {
        let size = serde_json::to_vec(&value).map_or(usize::MAX, |b| b.len());
        if size <= MAX_AGENT_VARIABLE_BYTES {
            return ExtractedValue::Ordinary {
                value,
                degraded_to_text: false,
                truncated: pre_truncated,
            };
        }
        let serialized = serde_json::to_string(&value).unwrap_or_default();
        let (tail, cut) = truncate_utf8_tail(&serialized, MAX_AGENT_VARIABLE_BYTES);
        return ExtractedValue::Ordinary {
            value: Value::String(tail.to_owned()),
            degraded_to_text: true,
            truncated: pre_truncated || cut,
        };
    }

    let text = match flush.spec.format {
        CaptureFormat::Trim => text.trim(),
        CaptureFormat::Text | CaptureFormat::Json => text.as_str(),
    };
    if !flush.is_terminal && text.is_empty() {
        return ExtractedValue::PendingNoBytes;
    }

    match flush.spec.format {
        CaptureFormat::Json => {
            if !pre_truncated
                && text.len() <= MAX_AGENT_VARIABLE_BYTES
                && let Ok(parsed) = serde_json::from_str::<Value>(text)
            {
                let size = serde_json::to_vec(&parsed).map_or(usize::MAX, |b| b.len());
                if size <= MAX_AGENT_VARIABLE_BYTES {
                    return ExtractedValue::Ordinary {
                        value: parsed,
                        degraded_to_text: false,
                        truncated: false,
                    };
                }
            }
            let (tail, cut) = truncate_utf8_tail(text, MAX_AGENT_VARIABLE_BYTES);
            ExtractedValue::Ordinary {
                value: Value::String(tail.to_owned()),
                degraded_to_text: true,
                truncated: pre_truncated || cut,
            }
        }
        CaptureFormat::Text | CaptureFormat::Trim => {
            let (tail, cut) = truncate_utf8_tail(text, MAX_AGENT_VARIABLE_BYTES);
            ExtractedValue::Ordinary {
                value: Value::String(tail.to_owned()),
                degraded_to_text: false,
                truncated: pre_truncated || cut,
            }
        }
    }
}

/// Flush all dirty or newly-terminal `_into` captures without holding `ExecutionRegistry`
/// and `State` locks simultaneously (strictly detached flush).
/// Returns `Ok(true)` if at least one capture was flushed.
pub(crate) async fn flush_captures(
    state: &crate::State,
    executions: &ExecutionRegistry,
    filter_ids: Option<&[ExecutionId]>,
    cancel: &CancellationToken,
) -> Result<bool, Error> {
    let pending = executions.prepare_capture_flushes(filter_ids);
    if pending.is_empty() {
        return Ok(false);
    }
    for flush in pending {
        let outcome = if flush.cancelled && !flush.succeeded {
            if !flush.spec.is_secret()
                && !flush.text.is_empty()
                && flush.kind == CapturePayloadKind::StreamText
            {
                // Keep any valid ordinary progressive prefix on cancel; never commit partial secrets.
                commit_extracted(state, &flush, cancel).await?
            } else {
                CaptureFlushOutcome::Cancelled
            }
        } else if flush.is_terminal && !flush.succeeded {
            CaptureFlushOutcome::SoftFailed {
                reason: "tool_failed".to_owned(),
            }
        } else {
            // Propagate observer `Error::Cancelled` without marking `terminal_flushed`
            // or wiping secret bytes of an already-`Succeeded` execution.
            commit_extracted(state, &flush, cancel).await?
        };
        executions.record_capture_outcome(
            flush.execution_id,
            flush.generation,
            flush.is_terminal,
            outcome,
        );
    }
    Ok(true)
}

fn select_json_pointer(
    raw: &str,
    ptr: &str,
    format: CaptureFormat,
) -> Result<(String, Option<Value>, bool), &'static str> {
    let parsed = serde_json::from_str::<Value>(raw).map_err(|_| "source_output_not_json")?;
    let selected = parsed.pointer(ptr).ok_or("source_pointer_not_found")?;
    Ok(match selected {
        Value::String(s) => (s.clone(), None, false),
        other if format == CaptureFormat::Json => (String::new(), Some(other.clone()), false),
        other => (other.to_string(), None, false),
    })
}

async fn commit_extracted(
    state: &crate::State,
    flush: &DetachedCaptureFlush,
    cancel: &CancellationToken,
) -> Result<CaptureFlushOutcome, Error> {
    Ok(match extract_flush_value(flush) {
        ExtractedValue::PendingNoBytes => CaptureFlushOutcome::PendingNoBytes,
        ExtractedValue::SoftFailed { reason } => CaptureFlushOutcome::SoftFailed {
            reason: reason.to_owned(),
        },
        ExtractedValue::Ordinary {
            value,
            degraded_to_text,
            truncated,
        } => match state
            .commit_agent_ordinary_write(
                &flush.spec.key,
                value,
                VariableVisibility::Visible,
                true,
                cancel,
            )
            .await
        {
            Ok(outcome) => CaptureFlushOutcome::Committed {
                bytes: outcome.bytes,
                truncated: truncated || outcome.truncated,
                degraded_to_text: degraded_to_text || outcome.degraded_to_text,
                surrogate: None,
                evicted_keys: outcome.evicted_keys,
            },
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(error) => CaptureFlushOutcome::SoftFailed {
                reason: error
                    .public_reason()
                    .unwrap_or("capture_write_failed")
                    .to_owned(),
            },
        },
        ExtractedValue::Secret { mut raw_utf8 } => {
            let res = state
                .commit_agent_secret_capture(&flush.spec.key, &raw_utf8, cancel)
                .await;
            let mut bytes = std::mem::take(&mut raw_utf8).into_bytes();
            bytes.fill(0);
            match res {
                Ok(outcome) => CaptureFlushOutcome::Committed {
                    bytes: outcome.bytes,
                    truncated: false,
                    degraded_to_text: false,
                    surrogate: Some(outcome.surrogate),
                    evicted_keys: Vec::new(),
                },
                Err(Error::Cancelled) => return Err(Error::Cancelled),
                Err(error) => CaptureFlushOutcome::SoftFailed {
                    reason: error
                        .public_reason()
                        .unwrap_or("capture_write_failed")
                        .to_owned(),
                },
            }
        }
    })
}

pub(crate) fn format_capture_receipt(metadata: &CaptureMetadata) -> String {
    let captured = matches!(
        metadata.state,
        CaptureLifecycleState::Committed | CaptureLifecycleState::Streaming
    );
    let mut payload = json!({
        "captured": captured,
        "capture": metadata,
    });
    if captured {
        payload["placeholder"] = json!(metadata.placeholder);
    }
    payload.to_string()
}

pub(crate) fn format_failed_capture_receipt(spec: &OutputCaptureSpec, reason: &str) -> String {
    json!({
        "captured": false,
        "capture": {
            "state": "failed",
            "key": spec.key,
            "visibility": spec.visibility_str(),
            "placeholder": spec.placeholder(),
            "buffered_bytes": 0,
            "committed_bytes": 0,
            "total_bytes": 0,
            "reason": reason,
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_into_directive_supports_formats_pointers_and_format_named_keys() {
        let s = parse_into_directive("{{secret:trim:SECRET_TXT:/stdout}}").unwrap();
        assert_eq!(s.target, CaptureTarget::Secret);
        assert_eq!(s.format, CaptureFormat::Trim);
        assert_eq!(s.key, "SECRET_TXT");
        assert_eq!(s.source_pointer.as_deref(), Some("/stdout"));

        let s2 = parse_into_directive("{{var:json:APP_CFG:/stdout}}").unwrap();
        assert_eq!(s2.target, CaptureTarget::Ordinary);
        assert_eq!(s2.format, CaptureFormat::Json);
        assert_eq!(s2.key, "APP_CFG");
        assert_eq!(s2.source_pointer.as_deref(), Some("/stdout"));

        // Keys literally named `text`, `trim`, or `json` with a pointer suffix stay valid keys.
        let k_text = parse_into_directive("{{var:text:/stdout}}").unwrap();
        assert_eq!(k_text.format, CaptureFormat::Text);
        assert_eq!(k_text.key, "text");
        assert_eq!(k_text.source_pointer.as_deref(), Some("/stdout"));

        let k_json = parse_into_directive("{{var:json:/stdout}}").unwrap();
        assert_eq!(k_json.format, CaptureFormat::Text);
        assert_eq!(k_json.key, "json");
        assert_eq!(k_json.source_pointer.as_deref(), Some("/stdout"));

        // Secret does not permit `json` format.
        assert!(parse_into_directive("{{secret:json:TOK}}").is_err());
        // Reserved keys and invalid syntax rejected.
        assert!(parse_into_directive("{{var:vault_surrogates}}").is_err());
        assert!(parse_into_directive("var:FOO").is_err());
        assert!(parse_into_directive("{{ref:FOO}}").is_err());
        assert!(parse_into_directive("{{secret:bad key}}").is_err());
        assert!(parse_into_directive("{{var:FOO:/bad~2esc}}").is_err());
    }

    #[test]
    fn matches_pre_into_definition_accepts_only_missing_runtime_into_property() {
        let pre = ToolDefinition {
            attachment_types: Vec::new(),
            name: "wasmsh".into(),
            description: "Run shell".into(),
            parameters: json!({
                "type": "object",
                "properties": { "command": { "type": "string" } },
                "required": ["command"],
                "additionalProperties": false
            }),
        };
        let mut post = pre.clone();
        post.parameters["properties"][INTO_FIELD] = into_schema_property();
        assert!(matches_pre_into_definition(&pre, &post));
        assert!(!matches_pre_into_definition(&post, &pre));

        let mut modified = post.clone();
        modified.description = "Changed".into();
        assert!(!matches_pre_into_definition(&pre, &modified));
    }
}
