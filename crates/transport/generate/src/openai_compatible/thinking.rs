//! Streaming/non-streaming splitter isolating inline `<thinking>` and `<think>` tags.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ThinkingSegment {
    Text(String),
    Reasoning(String),
    /// Internal boundary emitted when a `</thinking>` / `</think>` closing tag finishes.
    ThinkingClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SplitterMode {
    Normal,
    InsideThinking { close_tag: &'static str },
}

pub(super) struct ThinkingTagSplitter {
    mode: SplitterMode,
    pending: String,
}

impl Default for ThinkingTagSplitter {
    fn default() -> Self {
        Self {
            mode: SplitterMode::Normal,
            pending: String::new(),
        }
    }
}

const OPEN_TAGS: &[(&str, &str)] = &[
    ("<thinking>", "</thinking>"),
    ("<think>", "</think>"),
];

impl ThinkingTagSplitter {
    pub(super) fn push(&mut self, input: &str, eof: bool) -> Vec<ThinkingSegment> {
        let mut combined = std::mem::take(&mut self.pending);
        combined.push_str(input);
        let mut out = Vec::new();
        let mut cursor = 0usize;

        while cursor < combined.len() {
            let rest = &combined[cursor..];
            match self.mode {
                SplitterMode::Normal => {
                    let Some(lt_offset) = rest.find('<') else {
                        Self::push_segment(&mut out, SplitterMode::Normal, rest);
                        break;
                    };
                    if lt_offset > 0 {
                        Self::push_segment(&mut out, SplitterMode::Normal, &rest[..lt_offset]);
                        cursor += lt_offset;
                        continue;
                    }
                    if let Some((open, close)) = match_prefix_ci(rest, OPEN_TAGS) {
                        self.mode = SplitterMode::InsideThinking { close_tag: close };
                        cursor += open.len();
                    } else if !eof && is_partial_tag_prefix(rest, &["<thinking>", "<think>"]) {
                        self.pending.push_str(rest);
                        break;
                    } else {
                        // Emit just '<' so scanning resumes at the next character.
                        Self::push_segment(&mut out, SplitterMode::Normal, "<");
                        cursor += 1;
                    }
                }
                SplitterMode::InsideThinking { close_tag } => {
                    let Some(lt_offset) = rest.find('<') else {
                        Self::push_segment(&mut out, self.mode, rest);
                        break;
                    };
                    if lt_offset > 0 {
                        Self::push_segment(&mut out, self.mode, &rest[..lt_offset]);
                        cursor += lt_offset;
                        continue;
                    }
                    if rest.len() >= close_tag.len()
                        && rest[..close_tag.len()].eq_ignore_ascii_case(close_tag)
                    {
                        self.mode = SplitterMode::Normal;
                        out.push(ThinkingSegment::ThinkingClosed);
                        cursor += close_tag.len();
                    } else if !eof && is_partial_tag_prefix(rest, &[close_tag]) {
                        self.pending.push_str(rest);
                        break;
                    } else {
                        Self::push_segment(&mut out, self.mode, "<");
                        cursor += 1;
                    }
                }
            }
        }

        if eof && !self.pending.is_empty() {
            let leftover = std::mem::take(&mut self.pending);
            Self::push_segment(&mut out, self.mode, &leftover);
        }
        out
    }

    fn push_segment(out: &mut Vec<ThinkingSegment>, mode: SplitterMode, slice: &str) {
        if slice.is_empty() {
            return;
        }
        match mode {
            SplitterMode::Normal => match out.last_mut() {
                Some(ThinkingSegment::Text(existing)) => existing.push_str(slice),
                _ => out.push(ThinkingSegment::Text(slice.to_owned())),
            },
            SplitterMode::InsideThinking { .. } => match out.last_mut() {
                Some(ThinkingSegment::Reasoning(existing)) => existing.push_str(slice),
                _ => out.push(ThinkingSegment::Reasoning(slice.to_owned())),
            },
        }
    }
}

fn match_prefix_ci(input: &str, candidates: &[(&'static str, &'static str)]) -> Option<(&'static str, &'static str)> {
    for &(open, close) in candidates {
        if input.len() >= open.len() && input[..open.len()].eq_ignore_ascii_case(open) {
            return Some((open, close));
        }
    }
    None
}

fn is_partial_tag_prefix(input: &str, tags: &[&str]) -> bool {
    tags.iter().any(|tag| {
        input.len() < tag.len()
            && input.is_ascii()
            && tag[..input.len()].eq_ignore_ascii_case(input)
    })
}
