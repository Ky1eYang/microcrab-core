//! Bounded per-channel streaming repetition detector for early loop abort.
use crate::error::{DegenerateLoopFacts, Error, ProviderError};

const WINDOW_BYTES: usize = 8192;
const MIN_PATTERN_BYTES: usize = 24;
const MAX_PATTERN_BYTES: usize = 512;
const MIN_REPEATS: u32 = 4;
const MIN_ALNUM_CHARS: usize = 8;

#[derive(Default)]
struct ChannelTail {
    buf: String,
    total_bytes: usize,
}

impl ChannelTail {
    fn push(&mut self, channel: &'static str, chunk: &str) -> Result<(), Error> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        self.buf.push_str(chunk);
        if self.buf.len() > WINDOW_BYTES {
            let excess = self.buf.len() - WINDOW_BYTES;
            let mut cut = excess;
            while cut < self.buf.len() && !self.buf.is_char_boundary(cut) {
                cut += 1;
            }
            self.buf.drain(..cut);
        }
        if let Some((pattern_bytes, repeats)) = detect_repetition(&self.buf) {
            return Err(Error::Provider(ProviderError::degenerate_loop(
                DegenerateLoopFacts {
                    channel,
                    pattern_bytes,
                    repeats,
                    aborted_bytes: self.total_bytes,
                },
            )));
        }
        Ok(())
    }
}

/// Monitors streamed reasoning and assistant text independently with zero
/// unbounded allocation.
#[derive(Default)]
pub(super) struct StreamLoopDetector {
    reasoning: ChannelTail,
    text: ChannelTail,
}

impl StreamLoopDetector {
    pub(super) fn push_reasoning(&mut self, chunk: &str) -> Result<(), Error> {
        self.reasoning.push("reasoning", chunk)
    }

    pub(super) fn push_text(&mut self, chunk: &str) -> Result<(), Error> {
        self.text.push("text", chunk)
    }
}

fn detect_repetition(buf: &str) -> Option<(usize, u32)> {
    detect_repeated_lines(buf).or_else(|| detect_periodic_tail(buf))
}

fn is_meaningful_unit(unit: &str) -> bool {
    let trimmed = unit.trim();
    if trimmed.len() < MIN_PATTERN_BYTES || trimmed.len() > MAX_PATTERN_BYTES {
        return false;
    }
    if trimmed.starts_with("```") {
        return false;
    }
    // Reject pure border/table separator rules (e.g. markdown table rows or dashes).
    let alnum = trimmed.chars().filter(|ch| ch.is_alphanumeric()).count();
    alnum >= MIN_ALNUM_CHARS
}

fn detect_repeated_lines(buf: &str) -> Option<(usize, u32)> {
    let mut lines = buf
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .rev();
    let first = lines.next()?;
    if !is_meaningful_unit(first) {
        return None;
    }
    let mut repeats: u32 = 1;
    for next in lines {
        if next == first {
            repeats = repeats.saturating_add(1);
        } else {
            break;
        }
    }
    (repeats >= MIN_REPEATS).then_some((first.len(), repeats))
}

fn detect_periodic_tail(buf: &str) -> Option<(usize, u32)> {
    let bytes = buf.as_bytes();
    let len = bytes.len();
    let min_total = MIN_PATTERN_BYTES * (MIN_REPEATS as usize);
    if len < min_total {
        return None;
    }
    // Anchor on the final 16 bytes so only matching candidate offsets are checked.
    const ANCHOR: usize = 16;
    let anchor = &bytes[len - ANCHOR..];
    let earliest_period_start = len.saturating_sub(MAX_PATTERN_BYTES).max(ANCHOR);
    let latest_period_start = len - MIN_PATTERN_BYTES;
    if earliest_period_start > latest_period_start {
        return None;
    }

    for pos in (earliest_period_start..=latest_period_start).rev() {
        let period = len - pos;
        if bytes[pos - ANCHOR..pos] != *anchor {
            continue;
        }
        if len < period * (MIN_REPEATS as usize) {
            continue;
        }
        let unit_bytes = &bytes[len - period..];
        let Ok(unit_str) = std::str::from_utf8(unit_bytes) else {
            continue;
        };
        if !is_meaningful_unit(unit_str) {
            continue;
        }
        let mut repeats: u32 = 1;
        let mut offset = len - period;
        while offset >= period && &bytes[offset - period..offset] == unit_bytes {
            repeats = repeats.saturating_add(1);
            offset -= period;
        }
        if repeats >= MIN_REPEATS {
            return Some((period, repeats));
        }
    }
    None
}
