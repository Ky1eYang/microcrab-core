//! Control-plane Slash command and lightweight Turn settlement contracts.

use microcrab_protocol::{InputPart, SessionInput};
use serde::{Deserialize, Serialize};

pub const MAX_SLASH_ARG_FACT_BYTES: usize = 2048;
pub const MAX_DIRECT_INPUT_FACT_TEXT_BYTES: usize = 4096;

pub(crate) fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> (String, usize, bool) {
    let byte_len = raw.len();
    if byte_len <= max_bytes {
        return (raw.to_owned(), byte_len, false);
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    (raw[..end].to_owned(), byte_len, true)
}

pub(crate) fn summarize_input_parts(parts: &[InputPart]) -> (String, usize, bool, u32, u32) {
    let mut text_parts = Vec::new();
    let mut image_count = 0u32;
    let mut non_text_parts = 0u32;
    for part in parts {
        match part {
            InputPart::Text { text } => text_parts.push(text.as_str()),
            InputPart::Image { .. } => image_count = image_count.saturating_add(1),
            _ => non_text_parts = non_text_parts.saturating_add(1),
        }
    }
    let joined = text_parts.join("\n");
    let (text, text_byte_len, truncated) =
        truncate_utf8_bytes(&joined, MAX_DIRECT_INPUT_FACT_TEXT_BYTES);
    (text, text_byte_len, truncated, image_count, non_text_parts)
}

/// Bounded read-only command metadata exposed to `slash::batch_facts()` during preparation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSlashCommandFact {
    pub index: u32,
    pub command: String,
    pub raw_args: String,
    pub args_byte_len: usize,
    pub truncated: bool,
}

/// Bounded read-only trailing user body summary exposed to `slash::batch_facts()` during preparation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSlashBodyFact {
    pub present: bool,
    pub text: String,
    pub text_byte_len: usize,
    pub truncated: bool,
    pub image_count: u32,
    pub non_text_parts: u32,
}

/// Bounded read-only Slash preparation facts exposed to `ScriptProfile::Slash` via `slash::batch_facts()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashBatchFacts {
    pub session_busy: bool,
    pub epoch_id: u64,
    pub turn_id: u64,
    pub batch_index: u32,
    pub batch_len: u32,
    pub submission_operation_id: Option<String>,
    pub prior_direct_input_watermark: Option<crate::runtime::lifecycle::InputWatermarkFact>,
    pub commands: Vec<PendingSlashCommandFact>,
    pub body: PendingSlashBodyFact,
}

impl SlashBatchFacts {
    #[expect(
        clippy::too_many_arguments,
        reason = "Captures pending batch metadata, command summary, trailing user body, and pre-admission watermark"
    )]
    pub(crate) fn from_pending(
        session_busy: bool,
        epoch_id: u64,
        turn_id: u64,
        batch_index: u32,
        batch_len: u32,
        submission_operation_id: Option<String>,
        prior_direct_input_watermark: Option<crate::runtime::lifecycle::InputWatermarkFact>,
        commands: &[SlashInvocation],
        user_input: Option<&SessionInput>,
    ) -> Self {
        let command_facts = commands
            .iter()
            .enumerate()
            .map(|(index, cmd)| {
                let (raw_args, args_byte_len, truncated) =
                    truncate_utf8_bytes(&cmd.raw_args, MAX_SLASH_ARG_FACT_BYTES);
                PendingSlashCommandFact {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                    command: cmd.command.clone(),
                    raw_args,
                    args_byte_len,
                    truncated,
                }
            })
            .collect();
        let body = match user_input {
            Some(input) => {
                let (text, text_byte_len, truncated, image_count, non_text_parts) =
                    summarize_input_parts(&input.parts);
                PendingSlashBodyFact {
                    present: true,
                    text,
                    text_byte_len,
                    truncated,
                    image_count,
                    non_text_parts,
                }
            }
            None => PendingSlashBodyFact {
                present: false,
                text: String::new(),
                text_byte_len: 0,
                truncated: false,
                image_count: 0,
                non_text_parts: 0,
            },
        };
        Self {
            session_busy,
            epoch_id,
            turn_id,
            batch_index,
            batch_len,
            submission_operation_id,
            prior_direct_input_watermark,
            commands: command_facts,
            body,
        }
    }
}

/// Argument specification advertised by an Agent Guest slash command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashArgSpec {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub required: bool,
}

/// Dynamic slash command descriptor discovered from a bound WASM Agent component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashCommandSpec {
    pub name: String,
    pub description: String,
    pub usage: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<SlashArgSpec>,
    #[serde(default)]
    pub allow_while_busy: bool,
}

/// Execution context passed to Guest `microcrab:agent/slash.execute-slash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashRequest {
    pub name: String,
    pub raw_args: String,
    pub epoch_id: u64,
    pub turn_id: u64,
    pub session_busy: bool,
    pub has_user_input: bool,
    pub batch_index: u32,
    pub batch_len: u32,
}

/// Controls whether a direct slash settlement enters future LLM model `Context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnContextVisibility {
    /// Visible to UI/streams and durable session state, never injected into future LLM messages.
    Ephemeral,
    /// Admitted deterministically to `Context` with `0` LLM calls so later turns see it.
    Recorded,
}

/// Single parsed or UI-selected slash command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashInvocation {
    pub command: String,
    #[serde(default)]
    pub raw_args: String,
}

impl SlashInvocation {
    fn command_line(&self) -> String {
        let args = self.raw_args.trim();
        if args.is_empty() {
            format!("/{}", self.command)
        } else {
            format!("/{} {args}", self.command)
        }
    }
}

/// Capture only the invocations represented by the synthetic prefix. Once
/// composed, neither the generated text nor an ephemeral preamble is user intent.
pub(crate) fn review_commands(resolved: &[ResolvedSlashDirective]) -> String {
    resolved
        .iter()
        .filter(|entry| {
            !matches!(
                entry.directive,
                SlashTurnDirective::SettleDirect {
                    visibility: TurnContextVisibility::Ephemeral,
                    ..
                }
            )
        })
        .map(|entry| entry.invocation.command_line())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Pair of a slash invocation and its resolved execution directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSlashDirective {
    pub invocation: SlashInvocation,
    pub directive: SlashTurnDirective,
}

/// Per-command control-plane output emitted outside normal LLM assistant prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashControlOutput {
    pub command: String,
    #[serde(default)]
    pub raw_args: String,
    pub output: String,
    pub visibility: TurnContextVisibility,
    #[serde(default)]
    pub rejected: bool,
}

/// Orchestration directive produced by a Slash handler or Rhai `slash` phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SlashTurnDirective {
    /// Settle immediately as a lightweight Turn with zero LLM requests.
    SettleDirect {
        output: String,
        visibility: TurnContextVisibility,
        #[serde(default)]
        rejected: bool,
    },
    /// Inject state and continue into a standard System 2 LLM Turn.
    ContinueWithLlm {
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preamble: Option<String>,
    },
}

/// Settlement facts attached to `TurnOutcome` for slash-initiated turns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashTurnSettlement {
    pub epoch_id: u64,
    pub turn_id: u64,
    pub command: String,
    pub raw_args: String,
    pub output: String,
    pub visibility: TurnContextVisibility,
    pub rejected: bool,
    pub llm_calls: u32,
    pub tokens_used: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocations: Vec<SlashInvocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_outputs: Vec<SlashControlOutput>,
}

/// Atomic single-turn composition plan produced from one or more slash directives
/// plus an optional user input (text, images, or attachments).
#[derive(Debug, Clone, PartialEq)]
pub enum ComposedSlashBatch {
    /// Entire batch settles with zero LLM calls (either direct outputs or rejected).
    SettleDirect {
        invocations: Vec<SlashInvocation>,
        output: String,
        control_outputs: Vec<SlashControlOutput>,
        visibility: TurnContextVisibility,
        rejected: bool,
    },
    /// Commit slash state changes and execute one combined System 2 LLM turn.
    ContinueWithLlm {
        input: SessionInput,
        invocations: Vec<SlashInvocation>,
        control_outputs: Vec<SlashControlOutput>,
        generated_part_count: usize,
    },
}

/// Internal pending slash metadata attached to an admitted composite LLM turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSlashSettlement {
    pub invocations: Vec<SlashInvocation>,
    pub control_outputs: Vec<SlashControlOutput>,
    #[serde(default)]
    pub generated_part_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_operation_id: Option<String>,
}

impl ComposedSlashBatch {
    /// Whether admitting this batch enters the LLM model turn pipeline.
    pub(crate) fn needs_model(&self) -> bool {
        matches!(self, Self::ContinueWithLlm { .. })
    }
}

pub(crate) fn build_direct_slash_outcome(
    epoch_id: u64,
    turn_id: u64,
    invocations: Vec<SlashInvocation>,
    output: String,
    control_outputs: Vec<SlashControlOutput>,
    visibility: TurnContextVisibility,
    rejected: bool,
) -> crate::runtime::TurnOutcome {
    let (command, raw_args) = summarize_invocations(&invocations);
    crate::runtime::TurnOutcome {
        content: output.clone(),
        rounds: 0,
        usage: microcrab_protocol::Usage::default(),
        stop_reason: if rejected {
            crate::runtime::TurnStopReason::DirectSlashRejected
        } else {
            crate::runtime::TurnStopReason::DirectSlash
        },
        slash: Some(SlashTurnSettlement {
            epoch_id,
            turn_id,
            command,
            raw_args,
            output,
            visibility,
            rejected,
            llm_calls: 0,
            tokens_used: 0,
            invocations,
            control_outputs,
        }),
    }
}

pub(crate) fn validate_slash_inputs(
    commands: &[SlashInvocation],
    user_input: Option<&SessionInput>,
) -> Result<(), crate::Error> {
    if commands.is_empty() {
        return Err(crate::Error::config(
            "slash batch requires at least one command",
        ));
    }
    for cmd in commands {
        if cmd.command.trim().is_empty() || cmd.command.contains('\0') {
            return Err(crate::Error::config(
                "slash command name must be nonempty without NUL",
            ));
        }
        if cmd.raw_args.contains('\0') {
            return Err(crate::Error::config(
                "slash command arguments cannot contain NUL",
            ));
        }
    }
    if let Some(input) = user_input
        && input.parts.is_empty()
    {
        return Err(crate::Error::config(
            "slash composite user_input cannot have empty parts",
        ));
    }
    Ok(())
}

impl PendingSlashSettlement {
    pub(crate) fn into_settlement(
        self,
        epoch_id: u64,
        turn_id: u64,
        outcome: &crate::runtime::TurnOutcome,
    ) -> SlashTurnSettlement {
        let (command, raw_args) = summarize_invocations(&self.invocations);
        let output = self
            .control_outputs
            .iter()
            .filter(|entry| !entry.output.is_empty())
            .map(|entry| entry.output.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        let llm_calls = u32::try_from(outcome.usage.samples.max(outcome.rounds.max(1) as u64))
            .unwrap_or(u32::MAX);
        SlashTurnSettlement {
            epoch_id,
            turn_id,
            command,
            raw_args,
            output,
            visibility: TurnContextVisibility::Recorded,
            rejected: false,
            llm_calls,
            tokens_used: outcome.usage.total_tokens.unwrap_or(0),
            invocations: self.invocations,
            control_outputs: self.control_outputs,
        }
    }
}

pub(crate) fn summarize_invocations(invocations: &[SlashInvocation]) -> (String, String) {
    if invocations.len() == 1 {
        let only = &invocations[0];
        return (only.command.clone(), only.raw_args.clone());
    }
    let summary = invocations
        .iter()
        .map(|entry| format!("/{}", entry.command))
        .collect::<Vec<_>>()
        .join(" ");
    (summary, String::new())
}

/// Compose a sequence of resolved slash directives and an optional user input into
/// one atomic turn plan.
///
/// Any rejected directive aborts the batch before entering the LLM (discarding
/// `user_input` so the caller can roll back staged variables).
pub fn compose_slash_batch(
    resolved: Vec<ResolvedSlashDirective>,
    user_input: Option<SessionInput>,
) -> Result<ComposedSlashBatch, crate::Error> {
    let all_invocations: Vec<SlashInvocation> =
        resolved.iter().map(|r| r.invocation.clone()).collect();
    validate_slash_inputs(&all_invocations, user_input.as_ref())?;
    for entry in &resolved {
        match &entry.directive {
            SlashTurnDirective::SettleDirect {
                output, rejected, ..
            } => {
                if output.contains('\0') {
                    return Err(crate::Error::config("slash output cannot contain NUL"));
                }
                if *rejected {
                    break;
                }
            }
            SlashTurnDirective::ContinueWithLlm { prompt, preamble } => {
                if prompt.trim().is_empty() || prompt.contains('\0') {
                    return Err(crate::Error::config(
                        "slash continue_turn prompt must be nonempty without NUL",
                    ));
                }
                if preamble.as_deref().is_some_and(|p| p.contains('\0')) {
                    return Err(crate::Error::config(
                        "slash continue_turn preamble cannot contain NUL",
                    ));
                }
            }
        }
    }

    let mut collected_outputs = Vec::with_capacity(resolved.len());
    for entry in &resolved {
        if let SlashTurnDirective::SettleDirect {
            output,
            visibility,
            rejected,
        } = &entry.directive
        {
            if *rejected {
                collected_outputs.clear();
                collected_outputs.push(SlashControlOutput {
                    command: entry.invocation.command.clone(),
                    raw_args: entry.invocation.raw_args.clone(),
                    output: output.clone(),
                    visibility: TurnContextVisibility::Ephemeral,
                    rejected: true,
                });
                return Ok(ComposedSlashBatch::SettleDirect {
                    invocations: all_invocations,
                    output: output.clone(),
                    control_outputs: collected_outputs,
                    visibility: TurnContextVisibility::Ephemeral,
                    rejected: true,
                });
            }
            collected_outputs.push(SlashControlOutput {
                command: entry.invocation.command.clone(),
                raw_args: entry.invocation.raw_args.clone(),
                output: output.clone(),
                visibility: *visibility,
                rejected: false,
            });
        }
    }

    let has_continue = resolved
        .iter()
        .any(|entry| matches!(entry.directive, SlashTurnDirective::ContinueWithLlm { .. }));

    if !has_continue && user_input.is_none() {
        let visibility = if resolved.iter().any(|entry| {
            matches!(
                entry.directive,
                SlashTurnDirective::SettleDirect {
                    visibility: TurnContextVisibility::Recorded,
                    ..
                }
            )
        }) {
            TurnContextVisibility::Recorded
        } else {
            TurnContextVisibility::Ephemeral
        };
        if visibility == TurnContextVisibility::Recorded
            && !collected_outputs.iter().any(|entry| {
                entry.visibility == TurnContextVisibility::Recorded && !entry.output.is_empty()
            })
        {
            return Err(crate::Error::config(
                "recorded slash output must be nonempty",
            ));
        }
        let combined_output = collected_outputs
            .iter()
            .filter(|entry| !entry.output.is_empty())
            .map(|entry| entry.output.as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        return Ok(ComposedSlashBatch::SettleDirect {
            invocations: all_invocations,
            output: combined_output,
            control_outputs: collected_outputs,
            visibility,
            rejected: false,
        });
    }

    let mut composite_outputs = Vec::new();
    let mut parts = Vec::new();
    for entry in resolved {
        match entry.directive {
            SlashTurnDirective::SettleDirect {
                output, visibility, ..
            } => {
                if !output.is_empty() {
                    composite_outputs.push(SlashControlOutput {
                        command: entry.invocation.command.clone(),
                        raw_args: entry.invocation.raw_args.clone(),
                        output: output.clone(),
                        visibility,
                        rejected: false,
                    });
                }
                if visibility == TurnContextVisibility::Recorded {
                    let header = entry.invocation.command_line();
                    let recorded_text = if output.trim().is_empty() {
                        header
                    } else {
                        format!("{header}\n{output}")
                    };
                    parts.push(InputPart::Text {
                        text: recorded_text,
                    });
                }
            }
            SlashTurnDirective::ContinueWithLlm { prompt, preamble } => {
                if let Some(preamble_text) = preamble
                    && !preamble_text.is_empty()
                {
                    composite_outputs.push(SlashControlOutput {
                        command: entry.invocation.command,
                        raw_args: entry.invocation.raw_args,
                        output: preamble_text,
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: false,
                    });
                }
                if !prompt.trim().is_empty() {
                    parts.push(InputPart::Text { text: prompt });
                }
            }
        }
    }
    let generated_part_count = parts.len();
    let variables = if let Some(input) = user_input {
        parts.extend(input.parts);
        input.variables
    } else {
        Default::default()
    };
    if parts.is_empty() {
        return Err(crate::Error::config(
            "slash continue_turn requires a non-empty directive prompt or user_input",
        ));
    }

    Ok(ComposedSlashBatch::ContinueWithLlm {
        input: SessionInput { parts, variables },
        invocations: all_invocations,
        control_outputs: composite_outputs,
        generated_part_count,
    })
}
