//! Pure NDJSON framing and async transport abstraction for stdio MCP servers.
use std::future::Future;
use serde_json::Value;

use crate::error::McpError;

pub(crate) trait StdioTransport {
    fn write_all(&mut self, data: &[u8]) -> impl Future<Output = Result<(), McpError>>;
    fn read_stdout_chunk(&mut self, max: u32) -> impl Future<Output = Result<Option<Vec<u8>>, McpError>>;
    fn read_stderr_summary(&mut self, max_bytes: usize) -> impl Future<Output = String>;
    fn close(&mut self) -> impl Future<Output = Result<(), McpError>>;
}

pub(crate) fn encode_ndjson_line(value: &Value) -> Result<Vec<u8>, McpError> {
    let mut line = serde_json::to_vec(value)
        .map_err(|err| McpError::protocol(format!("failed encoding JSON-RPC message: {err}")))?;
    line.push(b'\n');
    Ok(line)
}

#[derive(Debug)]
pub(crate) struct NdjsonBuffer {
    buf: Vec<u8>,
    max_line_bytes: usize,
}

impl NdjsonBuffer {
    pub(crate) fn new(max_line_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_line_bytes,
        }
    }

    pub(crate) fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), McpError> {
        if self.buf.len().saturating_add(chunk.len()) > self.max_line_bytes {
            return Err(McpError::limit(
                "stdio JSON-RPC line exceeded max-response-bytes",
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    pub(crate) fn next_line(&mut self) -> Result<Option<String>, McpError> {
        loop {
            let Some(pos) = self.buf.iter().position(|&b| b == b'\n') else {
                return Ok(None);
            };
            let mut line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            line_bytes.pop(); // remove '\n'
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            if line_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            let text = String::from_utf8(line_bytes)
                .map_err(|_| McpError::protocol("stdio line is not valid UTF-8"))?;
            return Ok(Some(text));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn frames_partial_ndjson_chunks_and_crlf() {
        let mut reader = NdjsonBuffer::new(4096);
        reader.push_chunk(b"{\"jsonrpc\":\"2.0\",").unwrap();
        assert_eq!(reader.next_line().unwrap(), None);

        reader
            .push_chunk(b"\"id\":1}\r\n  \n{\"jsonrpc\":\"2.0\",\"id\":2}\n")
            .unwrap();
        assert_eq!(
            reader.next_line().unwrap().as_deref(),
            Some("{\"jsonrpc\":\"2.0\",\"id\":1}")
        );
        assert_eq!(
            reader.next_line().unwrap().as_deref(),
            Some("{\"jsonrpc\":\"2.0\",\"id\":2}")
        );
        assert_eq!(reader.next_line().unwrap(), None);
    }

    #[test]
    fn enforces_max_line_bytes() {
        let mut reader = NdjsonBuffer::new(16);
        let err = reader.push_chunk(b"0123456789abcdef0").unwrap_err();
        assert_eq!(err.code, ErrorCode::Limit);
    }
}
