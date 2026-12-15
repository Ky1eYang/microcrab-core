//! Capture settled parent User/Assistant dialogue for delegated start context seeding.
//! Excludes in-flight tool batches, uncommitted drafts, State frames, secrets, and
//! parent communication identity. Never calls `Session::fork`.
use crate::Error;
use crate::context::ContentItem;
use crate::runtime::tool::ToolContext;
use crate::runtime::tool::delegate::{CapturedContextSeed, DelegateContextMode};
use microcrab_protocol::InputPart;

#[derive(Debug, Clone)]
struct SettledRound {
    user: String,
    assistant: String,
}

fn extract_user_text(parts: &[InputPart]) -> String {
    parts
        .iter()
        .filter_map(|part| match part {
            InputPart::Text { text } if !text.trim().is_empty() => Some(text.trim()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_settled_rounds(items: &[ContentItem]) -> Vec<SettledRound> {
    let mut rounds = Vec::new();
    let mut current_user: Option<String> = None;
    let mut assistant_parts: Vec<String> = Vec::new();
    let mut settled = false;

    let flush = |rounds: &mut Vec<SettledRound>,
                 user: &mut Option<String>,
                 assistant: &mut Vec<String>,
                 is_settled: &mut bool| {
        if *is_settled
            && let Some(u) = user.take()
            && !assistant.is_empty()
        {
            rounds.push(SettledRound {
                user: u,
                assistant: assistant.join("\n\n"),
            });
        } else {
            user.take();
        }
        assistant.clear();
        *is_settled = false;
    };

    for item in items {
        match item {
            ContentItem::User { parts, .. } => {
                flush(
                    &mut rounds,
                    &mut current_user,
                    &mut assistant_parts,
                    &mut settled,
                );
                let text = extract_user_text(parts);
                if !text.is_empty() {
                    current_user = Some(text);
                }
            }
            ContentItem::Assistant {
                content,
                tool_calls,
                ..
            } => {
                if current_user.is_none() {
                    continue;
                }
                if !content.trim().is_empty() {
                    assistant_parts.push(content.trim().to_owned());
                }
                // A round is settled only when the assistant finishes without pending tool calls.
                settled = tool_calls.is_empty() && !assistant_parts.is_empty();
            }
            ContentItem::State(_) | ContentItem::Tool { .. } => {}
        }
    }
    flush(
        &mut rounds,
        &mut current_user,
        &mut assistant_parts,
        &mut settled,
    );
    rounds
}

fn render_rounds_markdown(heading: &str, rounds: &[SettledRound]) -> String {
    let mut out = String::from(heading);
    for (idx, round) in rounds.iter().enumerate() {
        out.push_str(&format!(
            "\n\n### Turn {}\n\n**User:**\n{}\n\n**Assistant:**\n{}",
            idx + 1,
            round.user,
            round.assistant
        ));
    }
    out
}

impl crate::inner::SessionInner {
    pub(in crate::inner) fn capture_delegation_context_seed(
        &self,
        mode: DelegateContextMode,
        invocation: &ToolContext,
    ) -> Result<CapturedContextSeed, Error> {
        self.ensure_open()?;
        if self.kind == crate::SessionKind::OneShot {
            return Err(Error::denied(
                "functional Sessions cannot seed delegated context",
            ));
        }
        invocation
            .ensure_admitted(None)
            .map_err(|error| error.into_runtime_error())?;
        if invocation.session_id != self.state.processes().session_id() {
            return Err(Error::denied(
                "context seed capture belongs to another Session",
            ));
        }
        if mode == DelegateContextMode::Clean {
            return Ok(CapturedContextSeed::default());
        }
        let settled_rounds = {
            let context = self.context.lock().unwrap_or_else(|e| e.into_inner());
            let (_, items) = context.admitted_items();
            extract_settled_rounds(items)
        };
        if settled_rounds.is_empty() {
            return Err(Error::tool(
                "delegate context seeding requires at least one settled parent User/Assistant round",
            ));
        }
        let budget = self.state().limits.max_context_bytes;
        match mode {
            DelegateContextMode::Clean => Ok(CapturedContextSeed::default()),
            DelegateContextMode::History => {
                let rendered =
                    render_rounds_markdown("## Parent Conversation History", &settled_rounds);
                if rendered.len() > budget {
                    return Err(Error::tool(
                        "parent conversation history exceeds child context budget",
                    ));
                }
                Ok(CapturedContextSeed {
                    mode,
                    markdown: Some(rendered),
                    copied_rounds: settled_rounds.len(),
                    omitted_rounds: 0,
                })
            }
            DelegateContextMode::LatestK(k) => {
                let start = settled_rounds.len().saturating_sub(k);
                let mut selected = settled_rounds[start..].to_vec();
                let mut omitted_rounds = 0usize;
                loop {
                    if selected.is_empty() {
                        return Err(Error::tool(
                            "latest settled parent round exceeds child context budget",
                        ));
                    }
                    let rendered = render_rounds_markdown(
                        "## Parent Conversation Context (Latest Rounds)",
                        &selected,
                    );
                    if rendered.len() <= budget {
                        return Ok(CapturedContextSeed {
                            mode,
                            markdown: Some(rendered),
                            copied_rounds: selected.len(),
                            omitted_rounds,
                        });
                    }
                    selected.remove(0);
                    omitted_rounds += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microcrab_generate_transport::StateFrame;
    use microcrab_protocol::ToolCall;

    fn user(text: &str) -> ContentItem {
        ContentItem::User {
            parts: vec![InputPart::Text { text: text.into() }],
            source: None,
            envelope: Default::default(),
        }
    }

    fn assistant(text: &str, calls: Vec<ToolCall>) -> ContentItem {
        ContentItem::Assistant {
            content: text.into(),
            tool_calls: calls,
            provider_metadata: None,
        }
    }

    fn dummy_call(id: &str, name: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: serde_json::json!({}),
            provider_metadata: None,
        }
    }

    #[test]
    fn extract_settled_rounds_strips_tools_and_excludes_inflight_turn() {
        let items = vec![
            ContentItem::State(StateFrame::StateSnapshot {
                state: serde_json::json!({"secret": "hidden"}),
            }),
            user("First question"),
            assistant("Checking...", vec![dummy_call("c1", "read")]),
            ContentItem::Tool {
                call_id: "c1".into(),
                content: "file body".into(),
                parts: vec![],
            },
            assistant("First answer", vec![]),
            user("Second question"),
            assistant("Second answer", vec![]),
            // In-flight turn calling delegate
            user("Third question"),
            assistant("Delegating...", vec![dummy_call("c2", "delegate")]),
        ];
        let rounds = extract_settled_rounds(&items);
        assert_eq!(rounds.len(), 2);
        assert_eq!(rounds[0].user, "First question");
        assert_eq!(rounds[0].assistant, "Checking...\n\nFirst answer");
        assert_eq!(rounds[1].user, "Second question");
        assert_eq!(rounds[1].assistant, "Second answer");
        let md = render_rounds_markdown("## Parent Conversation History", &rounds);
        assert!(md.contains("First question"));
        assert!(md.contains("Second answer"));
        assert!(!md.contains("file body"));
        assert!(!md.contains("Third question"));
        assert!(!md.contains("hidden"));
    }
}
