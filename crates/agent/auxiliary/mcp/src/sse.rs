//! Streamable HTTP `text/event-stream` response-body parser for MCP JSON-RPC.
use serde_json::Value;

use crate::error::McpError;

/// Parses an SSE payload into individual `data` event strings.
pub(crate) fn parse_sse_events(input: &[u8]) -> Result<Vec<String>, McpError> {
    let text = std::str::from_utf8(input)
        .map_err(|_| McpError::protocol("SSE response body is not valid UTF-8"))?;

    let mut events = Vec::new();
    let mut data_lines: Vec<String> = Vec::new();

    // Split supporting CRLF, LF, or bare CR line endings per WHATWG SSE.
    let mut idx = 0;
    let bytes = text.as_bytes();
    while idx <= bytes.len() {
        let line_start = idx;
        while idx < bytes.len() && bytes[idx] != b'\n' && bytes[idx] != b'\r' {
            idx += 1;
        }
        let line = &text[line_start..idx];
        if idx < bytes.len() {
            if bytes[idx] == b'\r' && idx + 1 < bytes.len() && bytes[idx + 1] == b'\n' {
                idx += 2;
            } else {
                idx += 1;
            }
        } else {
            // End of buffer.
            if !line.is_empty() {
                process_sse_line(line, &mut data_lines);
            }
            if !data_lines.is_empty() {
                events.push(data_lines.join("\n"));
                data_lines.clear();
            }
            break;
        }

        if line.is_empty() {
            if !data_lines.is_empty() {
                events.push(data_lines.join("\n"));
                data_lines.clear();
            }
        } else {
            process_sse_line(line, &mut data_lines);
        }
    }

    Ok(events)
}

fn process_sse_line(line: &str, data_lines: &mut Vec<String>) {
    if line.starts_with(':') {
        return;
    }
    let (field, value) = match line.split_once(':') {
        Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
        None => (line, ""),
    };
    if field == "data" {
        data_lines.push(value.to_owned());
    }
}

/// Extracts the JSON-RPC 2.0 response matching `expected_id` from an SSE body.
pub(crate) fn extract_jsonrpc_response(
    sse_bytes: &[u8],
    expected_id: &Value,
) -> Result<Value, McpError> {
    let events = parse_sse_events(sse_bytes)?;
    for event in events {
        let trimmed = event.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|err| McpError::protocol(format!("invalid JSON in SSE event: {err}")))?;
        if let Some(id) = val.get("id")
            && id == expected_id
        {
            return Ok(val);
        }
        if let Some(items) = val.as_array() {
            for item in items {
                if let Some(id) = item.get("id")
                    && id == expected_id
                {
                    return Ok(item.clone());
                }
            }
        }
    }
    Err(McpError::protocol(
        "SSE response stream ended without a matching JSON-RPC response",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn parses_multiline_sse_and_skips_notifications() {
        let payload = concat!(
            ": keepalive\n",
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
            "event: message\n",
            "id: 9\n",
            "data: {\"jsonrpc\":\"2.0\",\n",
            "data: \"id\":2,\"result\":{\"ok\":true}}\n\n",
        );
        let resp = extract_jsonrpc_response(payload.as_bytes(), &serde_json::json!(2)).unwrap();
        assert_eq!(resp["result"]["ok"], serde_json::json!(true));
    }

    #[test]
    fn errors_when_matching_id_is_absent() {
        let payload = b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/log\"}\n\n";
        let err = extract_jsonrpc_response(payload, &serde_json::json!(1)).unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolError);
    }
}
