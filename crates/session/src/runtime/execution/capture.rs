//! Bounded runtime-owned accumulator for `_into` tool-output captures.
use super::ExecutionId;
use crate::admission::variables::{MAX_AGENT_VARIABLE_BYTES, MAX_SECRET_VARIABLE_BYTES};
use serde::{Deserialize, Serialize};

/// Extra raw byte headroom for `Secret` capture buffers so trailing whitespace/newlines
/// on an exact `8192 B` secret do not falsely trigger overflow when `trim` is selected.
pub(crate) const SECRET_RAW_BUFFER_CAP: usize = MAX_SECRET_VARIABLE_BYTES + 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaptureTarget {
    Ordinary,
    Secret,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaptureFormat {
    Text,
    Trim,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureLifecycleState {
    Pending,
    Streaming,
    Committed,
    Failed,
    Cancelled,
}

/// Parsed `_into` directive attached to an execution before dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OutputCaptureSpec {
    pub(crate) target: CaptureTarget,
    pub(crate) format: CaptureFormat,
    pub(crate) key: String,
    pub(crate) source_pointer: Option<String>,
}

impl OutputCaptureSpec {
    pub(crate) fn is_secret(&self) -> bool {
        self.target == CaptureTarget::Secret
    }

    pub(crate) fn placeholder(&self) -> String {
        match self.target {
            CaptureTarget::Ordinary => format!("{{{{var:{}}}}}", self.key),
            CaptureTarget::Secret => format!("{{{{secret:{}}}}}", self.key),
        }
    }

    pub(crate) fn visibility_str(&self) -> &'static str {
        match self.target {
            CaptureTarget::Ordinary => "visible",
            CaptureTarget::Secret => "secret",
        }
    }

    pub(crate) fn stream_channel(&self) -> Option<&'static str> {
        match self.source_pointer.as_deref() {
            Some("/stderr") => Some("stderr"),
            _ => None,
        }
    }

    pub(crate) fn uses_deep_pointer_on_stream(&self) -> bool {
        matches!(
            self.source_pointer.as_deref(),
            Some(ptr) if ptr != "/stdout" && ptr != "/stderr"
        )
    }
}

/// Public non-sensitive capture progress and outcome metadata included in receipts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureMetadata {
    pub state: CaptureLifecycleState,
    pub key: String,
    pub visibility: String,
    pub placeholder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surrogate: Option<String>,
    pub buffered_bytes: usize,
    pub committed_bytes: usize,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub degraded_to_text: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evicted_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Compact capture projection safe for batch `job` `CompactRow` envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct CompactCaptureMetadata {
    pub(crate) state: CaptureLifecycleState,
    pub(crate) committed_bytes: usize,
    pub(crate) buffered_bytes: usize,
    pub(crate) total_bytes: u64,
    #[serde(skip_serializing_if = "is_false")]
    pub(crate) truncated: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub(crate) has_surrogate: bool,
}

impl From<&CaptureMetadata> for CompactCaptureMetadata {
    fn from(full: &CaptureMetadata) -> Self {
        Self {
            state: full.state,
            committed_bytes: full.committed_bytes,
            buffered_bytes: full.buffered_bytes,
            total_bytes: full.total_bytes,
            truncated: full.truncated,
            has_surrogate: full.surrogate.is_some(),
        }
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CapturePayloadKind {
    FinalText,
    StreamText,
}

/// Detached payload cloned out of `ExecutionRegistry` after releasing its mutex.
#[derive(Clone, Debug)]
pub(crate) struct DetachedCaptureFlush {
    pub(crate) execution_id: ExecutionId,
    pub(crate) generation: u64,
    pub(crate) spec: OutputCaptureSpec,
    pub(crate) kind: CapturePayloadKind,
    pub(crate) text: String,
    pub(crate) truncated: bool,
    pub(crate) secret_overflowed: bool,
    pub(crate) is_terminal: bool,
    pub(crate) succeeded: bool,
    pub(crate) cancelled: bool,
}

impl Drop for DetachedCaptureFlush {
    fn drop(&mut self) {
        if self.spec.is_secret() {
            let mut bytes = std::mem::take(&mut self.text).into_bytes();
            bytes.fill(0);
        }
    }
}

/// Outcome recorded back onto `ExecutionRegistry` after `State` commit completes.
#[derive(Clone, Debug)]
pub(crate) enum CaptureFlushOutcome {
    Committed {
        bytes: usize,
        truncated: bool,
        degraded_to_text: bool,
        surrogate: Option<String>,
        evicted_keys: Vec<String>,
    },
    SoftFailed {
        reason: String,
    },
    Cancelled,
    PendingNoBytes,
}

/// Runtime-owned bounded accumulator living inside `ExecutionRegistry::Entry`.
pub(crate) struct ExecutionCaptureState {
    pub(crate) spec: OutputCaptureSpec,
    buf: Vec<u8>,
    pub(crate) kind: CapturePayloadKind,
    pub(crate) total_bytes: u64,
    pub(crate) truncated: bool,
    pub(crate) secret_overflowed: bool,
    pub(crate) dirty_generation: u64,
    pub(crate) committed_generation: u64,
    pub(crate) terminal_flushed: bool,
    pub(crate) committed_bytes: usize,
    pub(crate) degraded_to_text: bool,
    pub(crate) surrogate: Option<String>,
    pub(crate) evicted_keys: Vec<String>,
    pub(crate) state: CaptureLifecycleState,
    pub(crate) reason: Option<String>,
}

impl ExecutionCaptureState {
    pub(crate) fn new(spec: OutputCaptureSpec) -> Self {
        Self {
            spec,
            buf: Vec::new(),
            kind: CapturePayloadKind::StreamText,
            total_bytes: 0,
            truncated: false,
            secret_overflowed: false,
            dirty_generation: 0,
            committed_generation: 0,
            terminal_flushed: false,
            committed_bytes: 0,
            degraded_to_text: false,
            surrogate: None,
            evicted_keys: Vec::new(),
            state: CaptureLifecycleState::Pending,
            reason: None,
        }
    }

    pub(crate) fn append_stream_chunk(&mut self, channel: Option<&str>, content: &str) {
        if content.is_empty() {
            return;
        }
        let target_channel = self.spec.stream_channel();
        let matches = matches!(
            (target_channel, channel),
            (None, None | Some("stdout")) | (Some("stderr"), Some("stderr"))
        );
        if !matches {
            return;
        }
        self.kind = CapturePayloadKind::StreamText;
        let bytes = content.as_bytes();
        self.total_bytes = self.total_bytes.saturating_add(bytes.len() as u64);
        if self.spec.is_secret() {
            if self.secret_overflowed {
                self.dirty_generation = self.dirty_generation.saturating_add(1);
                return;
            }
            if self.buf.len().saturating_add(bytes.len()) > SECRET_RAW_BUFFER_CAP {
                self.secret_overflowed = true;
                self.truncated = true;
                self.wipe_buf();
            } else {
                self.buf.extend_from_slice(bytes);
            }
        } else {
            let cap = MAX_AGENT_VARIABLE_BYTES;
            if bytes.len() > cap {
                let start = advance_to_utf8_start(bytes, bytes.len() - cap);
                self.buf.clear();
                self.buf.extend_from_slice(&bytes[start..]);
                self.truncated = true;
            } else {
                self.buf.extend_from_slice(bytes);
                if self.buf.len() > cap {
                    let drop_len = advance_to_utf8_start(&self.buf, self.buf.len() - cap);
                    self.buf.drain(..drop_len);
                    self.truncated = true;
                }
            }
        }
        self.dirty_generation = self.dirty_generation.saturating_add(1);
    }

    pub(crate) fn set_final_content(&mut self, content: &str) {
        self.kind = CapturePayloadKind::FinalText;
        self.buf.clear();
        self.buf.extend_from_slice(content.as_bytes());
        self.total_bytes = content.len() as u64;
        self.truncated = false;
        self.secret_overflowed = false;
        self.dirty_generation = self.dirty_generation.saturating_add(1);
    }

    pub(crate) fn wipe_buf(&mut self) {
        self.buf.fill(0);
        self.buf.clear();
    }

    pub(crate) fn snapshot_for_flush(
        &self,
        execution_id: ExecutionId,
        is_terminal: bool,
        succeeded: bool,
        cancelled: bool,
    ) -> Option<DetachedCaptureFlush> {
        let needs_terminal = is_terminal && !self.terminal_flushed;
        let needs_stream = self.dirty_generation > self.committed_generation;
        if !needs_terminal && !needs_stream {
            return None;
        }
        let text = if !is_terminal {
            // Avoid splitting a multi-byte UTF-8 scalar during mid-stream flushes.
            let valid_len = utf8_valid_prefix_len(&self.buf);
            String::from_utf8_lossy(&self.buf[..valid_len]).into_owned()
        } else {
            String::from_utf8_lossy(&self.buf).into_owned()
        };
        Some(DetachedCaptureFlush {
            execution_id,
            generation: self.dirty_generation,
            spec: self.spec.clone(),
            kind: self.kind,
            text,
            truncated: self.truncated,
            secret_overflowed: self.secret_overflowed,
            is_terminal,
            succeeded,
            cancelled,
        })
    }

    pub(crate) fn apply_outcome(
        &mut self,
        generation: u64,
        is_terminal: bool,
        outcome: CaptureFlushOutcome,
    ) {
        // Ignore stale or non-terminal outcomes arriving after a newer/terminal flush.
        if self.terminal_flushed || generation < self.committed_generation {
            return;
        }
        self.committed_generation = generation;
        if is_terminal {
            self.terminal_flushed = true;
        }
        match outcome {
            CaptureFlushOutcome::Committed {
                bytes,
                truncated,
                degraded_to_text,
                surrogate,
                evicted_keys,
            } => {
                self.committed_bytes = bytes;
                self.truncated |= truncated;
                self.degraded_to_text = degraded_to_text;
                if let Some(surrogate) = surrogate {
                    self.surrogate = Some(surrogate);
                }
                self.evicted_keys = evicted_keys;
                self.reason = None;
                self.state = if is_terminal {
                    CaptureLifecycleState::Committed
                } else {
                    CaptureLifecycleState::Streaming
                };
            }
            CaptureFlushOutcome::SoftFailed { reason } => {
                self.reason = Some(reason);
                if is_terminal {
                    self.state = CaptureLifecycleState::Failed;
                }
            }
            CaptureFlushOutcome::Cancelled => {
                if is_terminal {
                    self.state = CaptureLifecycleState::Cancelled;
                }
            }
            CaptureFlushOutcome::PendingNoBytes => {
                if !is_terminal && self.committed_bytes == 0 {
                    self.state = CaptureLifecycleState::Pending;
                }
            }
        }
        if is_terminal && self.spec.is_secret() {
            self.wipe_buf();
        }
    }

    pub(crate) fn metadata(&self) -> CaptureMetadata {
        CaptureMetadata {
            state: self.state,
            key: self.spec.key.clone(),
            visibility: self.spec.visibility_str().to_owned(),
            placeholder: self.spec.placeholder(),
            surrogate: self.surrogate.clone(),
            buffered_bytes: self.buf.len(),
            committed_bytes: self.committed_bytes,
            total_bytes: self.total_bytes,
            truncated: self.truncated,
            degraded_to_text: self.degraded_to_text,
            evicted_keys: self.evicted_keys.clone(),
            reason: self.reason.clone(),
        }
    }
}

impl Drop for ExecutionCaptureState {
    fn drop(&mut self) {
        if self.spec.is_secret() {
            self.wipe_buf();
        }
    }
}

fn advance_to_utf8_start(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && (bytes[idx] & 0b1100_0000) == 0b1000_0000 {
        idx += 1;
    }
    idx
}

fn utf8_valid_prefix_len(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(err) => err.valid_up_to(),
    }
}
