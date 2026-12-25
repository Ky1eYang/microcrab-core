//! Bounded incremental regex scanner preserving cross-chunk match parity and protected tails.
use super::{RoundSnapshotLimits, SnapshotOpError};
use regex::{Regex, RegexBuilder};
use regex_syntax::Parser;
use regex_syntax::hir::{Hir, HirKind, Look};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamingMatch {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct StreamingPattern {
    regex: Regex,
    max_match_bytes: usize,
}

impl StreamingPattern {
    /// Compile a bounded streaming pattern. Rejects unbounded repetitions, unsafe end anchors
    /// (except line/text look-checks guarded by the lookahead margin), or patterns whose worst-case
    /// UTF-8 match length exceeds `limits.max_streaming_tail_bytes`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn compile(
        pattern: &str,
        limits: &RoundSnapshotLimits,
    ) -> Result<Self, SnapshotOpError> {
        if pattern.is_empty() {
            return Err(SnapshotOpError::InvalidArgument(
                "streaming check requires a nonempty pattern".into(),
            ));
        }
        if pattern.len() > limits.max_pattern_bytes {
            return Err(SnapshotOpError::Limit(format!(
                "streaming pattern exceeds {} bytes",
                limits.max_pattern_bytes
            )));
        }
        let hir = Parser::new()
            .parse(pattern)
            .map_err(|err| SnapshotOpError::InvalidArgument(format!("invalid regex: {err}")))?;
        let max_match_bytes = hir_max_utf8_bytes(&hir, limits.max_streaming_tail_bytes)?;
        if max_match_bytes > limits.max_streaming_tail_bytes {
            return Err(SnapshotOpError::Limit(format!(
                "streaming pattern max match {max_match_bytes} exceeds tail limit {}",
                limits.max_streaming_tail_bytes
            )));
        }
        let regex = RegexBuilder::new(pattern)
            .size_limit(limits.max_regex_size_bytes)
            .dfa_size_limit(limits.max_regex_size_bytes)
            .nest_limit(32)
            .build()
            .map_err(|err| SnapshotOpError::InvalidArgument(format!("invalid regex: {err}")))?;
        Ok(Self {
            regex,
            max_match_bytes,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct StreamingFieldScanner {
    scan_cursor: usize,
    releasable_prefix: usize,
    matches: Vec<StreamingMatch>,
    finalized: bool,
}

impl StreamingFieldScanner {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn matches(&self) -> &[StreamingMatch] {
        &self.matches
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn releasable_prefix(&self) -> usize {
        self.releasable_prefix
    }

    /// Rewind scan state after an edit at `edit_start` and rescan up to the current safe boundary.
    pub(crate) fn invalidate_from_and_rescan(
        &mut self,
        pattern: &StreamingPattern,
        edit_start: usize,
        text: &str,
    ) {
        let margin = pattern.max_match_bytes.saturating_add(4);
        let rewind_raw = edit_start.saturating_sub(margin).min(text.len());
        let rewind = floor_char_boundary(text, rewind_raw);
        let first_dropped_start = self
            .matches
            .iter()
            .find(|m| m.end > rewind)
            .map(|m| m.start);
        let rewind_floor = first_dropped_start.map_or(rewind, |start| rewind.min(start));
        self.matches.retain(|m| m.end <= rewind);
        self.scan_cursor = self
            .matches
            .last()
            .map_or(rewind_floor, |m| m.end.min(rewind_floor));
        self.releasable_prefix = self.releasable_prefix.min(self.scan_cursor);
        let was_finalized = self.finalized;
        self.finalized = false;
        self.scan_available(pattern, text, was_finalized);
    }

    /// Advance scan progress on `text`. Before `is_eof`, holds back a safe lookahead margin
    /// (`max_match_bytes + 4`) so greedy alternations, UTF-8 boundaries, `\r\n`, and EOF/word
    /// assertions never settle prematurely or mis-match across chunks.
    pub(crate) fn scan_available(&mut self, pattern: &StreamingPattern, text: &str, is_eof: bool) {
        if !is_eof && self.finalized {
            self.finalized = false;
        }
        // Hold back max_match_bytes + 4 (worst-case 1 UTF-8 char or CRLF lookahead)
        // when not at EOF so any match starting <= eval_limit sees all bytes it can consume.
        let lookahead_margin = pattern.max_match_bytes.saturating_add(4);
        let eval_limit = if is_eof {
            text.len()
        } else {
            let Some(raw) = text.len().checked_sub(lookahead_margin) else {
                return;
            };
            floor_char_boundary(text, raw)
        };

        while self.scan_cursor <= text.len() {
            if !is_eof && self.scan_cursor > eval_limit {
                break;
            }
            let Some(found) = pattern.regex.find_at(text, self.scan_cursor) else {
                if is_eof {
                    self.scan_cursor = text.len();
                    self.releasable_prefix = text.len();
                } else if eval_limit >= self.scan_cursor {
                    // Advance past eval_limit + 1 char boundary so we don't re-scan failed starts.
                    let next = next_char_boundary(text, eval_limit);
                    self.scan_cursor = next;
                    self.releasable_prefix = self.scan_cursor.min(eval_limit);
                }
                break;
            };

            if !is_eof && found.start() > eval_limit {
                let next = next_char_boundary(text, eval_limit);
                self.scan_cursor = next;
                self.releasable_prefix = self.scan_cursor.min(eval_limit);
                break;
            }

            self.matches.push(StreamingMatch {
                start: found.start(),
                end: found.end(),
            });

            if found.is_empty() {
                if found.end() >= text.len() {
                    if is_eof {
                        self.scan_cursor = text.len();
                        self.releasable_prefix = text.len();
                    }
                    break;
                }
                self.scan_cursor = next_char_boundary(text, found.end());
            } else {
                self.scan_cursor = found.end();
            }
            self.releasable_prefix = if is_eof {
                self.scan_cursor
            } else {
                self.scan_cursor.min(eval_limit)
            };

            if is_eof && found.end() == text.len() {
                break;
            }
        }

        if is_eof {
            self.scan_cursor = text.len();
            self.releasable_prefix = text.len();
            self.finalized = true;
        }
    }
}

fn floor_char_boundary(text: &str, mut idx: usize) -> usize {
    idx = idx.min(text.len());
    while idx > 0 && !text.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn next_char_boundary(text: &str, idx: usize) -> usize {
    if idx >= text.len() {
        return text.len();
    }
    let ch = text[idx..]
        .chars()
        .next()
        .expect("idx strictly inside valid UTF-8 slice");
    idx + ch.len_utf8()
}

#[cfg_attr(not(test), allow(dead_code))]
fn hir_max_utf8_bytes(hir: &Hir, tail_limit: usize) -> Result<usize, SnapshotOpError> {
    match hir.kind() {
        HirKind::Empty => Ok(0),
        HirKind::Look(look) => match look {
            Look::Start
            | Look::StartLF
            | Look::StartCRLF
            | Look::WordUnicode
            | Look::WordUnicodeNegate
            | Look::WordAscii
            | Look::WordAsciiNegate
            | Look::WordStartUnicode
            | Look::WordEndUnicode
            | Look::WordStartAscii
            | Look::WordEndAscii
            | Look::WordStartHalfUnicode
            | Look::WordEndHalfUnicode
            | Look::WordStartHalfAscii
            | Look::WordEndHalfAscii => Ok(0),
            Look::End | Look::EndLF | Look::EndCRLF => Ok(0),
        },
        HirKind::Literal(lit) => Ok(lit.0.len()),
        HirKind::Class(cls) => match cls {
            regex_syntax::hir::Class::Unicode(unicode) => Ok(unicode
                .iter()
                .map(|range| range.end().len_utf8())
                .max()
                .unwrap_or(0)),
            regex_syntax::hir::Class::Bytes(_) => Ok(1),
        },
        HirKind::Repetition(rep) => {
            let max = rep.max.ok_or_else(|| {
                SnapshotOpError::InvalidArgument(
                    "unbounded streaming regex repetition is rejected".into(),
                )
            })?;
            let sub = hir_max_utf8_bytes(&rep.sub, tail_limit)?;
            let total = sub
                .checked_mul(max as usize)
                .ok_or_else(|| SnapshotOpError::Limit("streaming regex bound overflow".into()))?;
            if total > tail_limit {
                return Err(SnapshotOpError::Limit(format!(
                    "streaming pattern max match {total} exceeds tail limit {tail_limit}"
                )));
            }
            Ok(total)
        }
        HirKind::Capture(cap) => hir_max_utf8_bytes(&cap.sub, tail_limit),
        HirKind::Concat(parts) => {
            let mut sum = 0usize;
            for part in parts {
                sum = sum
                    .checked_add(hir_max_utf8_bytes(part, tail_limit)?)
                    .ok_or_else(|| {
                        SnapshotOpError::Limit("streaming regex bound overflow".into())
                    })?;
                if sum > tail_limit {
                    return Err(SnapshotOpError::Limit(format!(
                        "streaming pattern max match {sum} exceeds tail limit {tail_limit}"
                    )));
                }
            }
            Ok(sum)
        }
        HirKind::Alternation(alts) => {
            let mut max_alt = 0usize;
            for alt in alts {
                max_alt = max_alt.max(hir_max_utf8_bytes(alt, tail_limit)?);
            }
            Ok(max_alt)
        }
    }
}
