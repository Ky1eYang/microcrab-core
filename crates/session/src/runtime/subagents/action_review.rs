//! Internal clean-context permission review via Functional Decision; never mutates Context.
use super::prompt;
use super::{Builtin, ContextMode, Source};
use crate::context::{Content, ContentItem};
use crate::policy::{
    ACTION_REVIEW_CODES, InvocationSubject, PermissionError, PermissionRequest, ReviewResult,
    action_review_choice, validate_review_result,
};
use crate::{Error, State};
use microcrab_decision_transport::{
    ChoiceOption, DecisionAnswer, DecisionInput, DecisionQuestion, DecisionRequest,
    DecisionResponse,
};
use microcrab_protocol::InputPart;
use microcrab_protocol::diagnostic::sanitize;
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

#[async_trait::async_trait]
pub(crate) trait ActionReviewEvaluator: Send + Sync {
    async fn evaluate(
        &self,
        request: &DecisionRequest,
        cancellation: &CancellationToken,
    ) -> Result<DecisionResponse, Error>;
}

pub(super) const BUILTIN: Builtin = Builtin {
    name: "action_review",
    source: Source::System,
    context_mode: ContextMode::Clean,
    prompt: include_str!("../../../templates/subagents/ACTION_REVIEW.tmpl"),
};

pub(crate) const BINDINGS: &[&str] = &[
    "user_input",
    "tool",
    "tool_name",
    "tool_description",
    "tool_args",
    "operation_kind",
    "mode",
    "mode_prompt",
];

// Exact previously shipped legacy prompts must be rejected alongside explicit
// legacy JSON-output/grant instructions instead of running against Decision.
const LEGACY_DEFAULT_SHA256: [&str; 3] = [
    "29d89e6b445812fdbbc43ce6a5fecc53238c1d6ff26987108cfab7f5b05a0abc",
    "8d11b97ef87ff2db01f622ba5504b72903be0af97cc909514067c72c5df11cd3",
    "360ab615c5daf31468adb9537151d16c400cb8a7a5b5a285705e698b5466082a",
];

const INCOMPATIBLE_MARKERS: &[&str] = &[
    "future_grant",
    "return only one strict json object",
    "fields outside action/reason",
    "retired conditional action encodings",
    "- action: allow",
    "\"selected\":",
    "\"answers\":",
];

fn is_legacy_default(markdown: &str) -> bool {
    use sha2::{Digest, Sha256};
    LEGACY_DEFAULT_SHA256.contains(&format!("{:x}", Sha256::digest(markdown)).as_str())
}

pub(crate) fn validate_criteria_template(template: &str) -> Result<(), Error> {
    if is_legacy_default(template) {
        return Err(Error::config(
            "legacy action_review template output/grant instructions are incompatible with Functional Decision",
        ));
    }
    let lowered = template.to_ascii_lowercase();
    if INCOMPATIBLE_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
    {
        return Err(Error::config(
            "action_review criteria template cannot specify JSON output schemas or future grants",
        ));
    }
    Ok(())
}

pub(super) fn latest_user_text(issuer: &Content) -> String {
    let Some(ContentItem::User { parts, .. }) = crate::context::latest_direct_user(&issuer.items)
    else {
        return String::new();
    };
    parts
        .iter()
        .filter_map(|part| match part {
            InputPart::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn criteria_lines(rendered: &str) -> Result<Vec<String>, Error> {
    let lines = rendered
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if lines.is_empty() {
        return Err(Error::config("action_review criteria must be nonempty"));
    }
    Ok(lines)
}

pub(crate) fn render_criteria(
    template: &str,
    bindings: &[(&str, &str)],
    maximum: usize,
) -> Result<Vec<String>, Error> {
    if template.is_empty() || template == BUILTIN.prompt {
        return criteria_lines(BUILTIN.prompt);
    }
    validate_criteria_template(template)?;
    let rendered = prompt::interpolate(template, bindings, maximum)?;
    criteria_lines(&rendered)
}

#[derive(serde::Serialize)]
struct InitReviewArguments<'a> {
    component: String,
    imports: &'a serde_json::Value,
    trust: &'a str,
}

fn review_arguments_value(
    permission: &PermissionRequest,
    preview: Option<&serde_json::Value>,
    short_model: bool,
) -> Result<serde_json::Value, PermissionError> {
    match &permission.subject {
        InvocationSubject::AgentInit { component, .. } if short_model => {
            // Read scope from the exact typed initialization request, not an unrelated preview field.
            let arguments = &permission.arguments;
            let imports = arguments
                .get("imports")
                .filter(|value| {
                    value
                        .as_array()
                        .is_some_and(|imports| imports.iter().all(serde_json::Value::is_string))
                })
                .ok_or(PermissionError::Review)?;
            let trust = arguments
                .get("trust")
                .and_then(serde_json::Value::as_str)
                .ok_or(PermissionError::Review)?;
            if arguments
                .get("component")
                .and_then(serde_json::Value::as_str)
                != Some(component)
            {
                return Err(PermissionError::Review);
            }
            let component = if component.len() == 64
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                format!("{}…", &component[..16])
            } else {
                component.clone()
            };
            serde_json::to_value(&InitReviewArguments {
                component,
                imports,
                trust,
            })
            .map_err(|_| PermissionError::Review)
        }
        _ => Ok(preview.unwrap_or(&permission.arguments).clone()),
    }
}

pub(crate) const QUESTION_ID: &str = "action_review";

pub(crate) fn build_decision_request(
    prompt_config: &crate::context::system::PromptConfig,
    state: &State,
    issuer: &Content,
    permission: &PermissionRequest,
    tool_description: Option<&str>,
    preview: Option<&serde_json::Value>,
) -> Result<DecisionRequest, PermissionError> {
    let tool_arguments = review_arguments_value(permission, preview, state.short_model_refs())?;
    let tool_args_json =
        serde_json::to_string(&tool_arguments).map_err(|_| PermissionError::Review)?;
    let user_input = latest_user_text(issuer);
    let (mode, mode_prompt) = state.selected_mode_instructions();
    let operation_kind = match &permission.subject {
        InvocationSubject::Tool => "tool",
        InvocationSubject::AgentInit { .. } => "agent_init",
        InvocationSubject::AgentLifecycle { .. } => "agent_lifecycle",
    };
    let description = tool_description.unwrap_or(match &permission.subject {
        InvocationSubject::Tool => "",
        InvocationSubject::AgentInit { .. } => {
            "Initialize the registered WASM agent component within its declared host import scope."
        }
        InvocationSubject::AgentLifecycle { .. } => {
            "Run the registered WASM agent component lifecycle hook within its declared host import scope."
        }
    });
    let criteria = render_criteria(
        &prompt_config.action_review_template,
        &[
            ("user_input", &user_input),
            ("tool", &permission.tool),
            ("tool_name", &permission.tool),
            ("tool_description", description),
            ("tool_args", &tool_args_json),
            ("operation_kind", operation_kind),
            ("mode", &mode),
            ("mode_prompt", &mode_prompt),
        ],
        crate::context::system::MAX_PROMPT_CONFIG_BYTES,
    )
    .map_err(|error| PermissionError::InvalidConfiguration(error.diagnostic_reason()))?;
    let subject_label = if permission.tool.is_empty() {
        operation_kind
    } else {
        permission.tool.as_str()
    };
    let options = ACTION_REVIEW_CODES
        .iter()
        .map(|(label, _, desc)| ChoiceOption {
            label: (*label).to_owned(),
            description: Some((*desc).to_owned()),
        })
        .collect();
    let questions = BTreeMap::from([(
        QUESTION_ID.to_owned(),
        DecisionQuestion::Choice {
            prompt: format!(
                "Review this single {operation_kind} permission request ({subject_label}) and select one closed disposition code."
            ),
            options,
            criteria: Some(criteria),
        },
    )]);
    let input = DecisionInput::Json(serde_json::json!({
        "operation_kind": operation_kind,
        "mode": mode,
        "mode_prompt": mode_prompt,
        "tool_name": permission.tool,
        "tool_description": description,
        "tool_arguments": tool_arguments,
        "latest_direct_user_text": user_input,
    }));
    Ok(DecisionRequest {
        input,
        questions,
        safety_identifier: None,
        metadata: None,
    })
}

pub(crate) fn interpret_decision_response(
    response: DecisionResponse,
    permission: &PermissionRequest,
) -> Result<ReviewResult, PermissionError> {
    if response.answers.len() != 1 {
        return Err(PermissionError::InvalidConfiguration(
            "action review decision response must contain only action_review".into(),
        ));
    }
    let answer = response.answers.get(QUESTION_ID).ok_or_else(|| {
        PermissionError::InvalidConfiguration(
            "action review decision response omitted action_review".into(),
        )
    })?;
    let selected = match answer {
        DecisionAnswer::Choice { selected, .. } => selected,
        DecisionAnswer::Refused { reason } => {
            return Err(PermissionError::InvalidConfiguration(format!(
                "action review refused: {}",
                sanitize(reason, 256)
            )));
        }
        DecisionAnswer::Error { code, message } => {
            let tag = code
                .as_deref()
                .map(|code| format!(" ({})", sanitize(code, 64)))
                .unwrap_or_default();
            return Err(PermissionError::InvalidConfiguration(format!(
                "action review provider error{tag}: {}",
                sanitize(message, 256)
            )));
        }
        DecisionAnswer::Predicate { .. } | DecisionAnswer::Score { .. } => {
            return Err(PermissionError::InvalidConfiguration(
                "action review expected a choice answer".into(),
            ));
        }
    };
    let Some((action, summary)) = action_review_choice(selected) else {
        return Err(PermissionError::InvalidConfiguration(format!(
            "invalid action review choice label: {}",
            sanitize(selected, 128)
        )));
    };
    let result = ReviewResult {
        action,
        code: Some(selected.clone()),
        reason: summary.to_owned(),
    };
    validate_review_result(&result, permission)
        .map_err(|error| PermissionError::InvalidConfiguration(error.to_string()))?;
    Ok(result)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Decision evaluator, prompt criteria, preview, and cancellation are separate"
)]
pub(crate) async fn run(
    evaluator: &dyn ActionReviewEvaluator,
    prompt_config: &crate::context::system::PromptConfig,
    state: &State,
    issuer: &Content,
    permission: &PermissionRequest,
    tool_description: Option<&str>,
    preview: Option<&serde_json::Value>,
    cancellation: &CancellationToken,
) -> Result<ReviewResult, PermissionError> {
    let request = build_decision_request(
        prompt_config,
        state,
        issuer,
        permission,
        tool_description,
        preview,
    )?;
    let response =
        evaluator
            .evaluate(&request, cancellation)
            .await
            .map_err(|error| match error {
                Error::Cancelled => PermissionError::Cancelled,
                Error::ProviderTimeout => PermissionError::Deadline,
                Error::Config(_) => PermissionError::InvalidConfiguration(format!(
                    "action review configuration failed: {}",
                    error.diagnostic_reason()
                )),
                other => {
                    tracing::warn!(
                        reason = %other.diagnostic_reason(),
                        "action review evaluation failed"
                    );
                    PermissionError::Review
                }
            })?;
    if cancellation.is_cancelled() {
        return Err(PermissionError::Cancelled);
    }
    interpret_decision_response(response, permission)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ChoiceEvaluator(DecisionAnswer);

    #[async_trait::async_trait]
    impl ActionReviewEvaluator for ChoiceEvaluator {
        async fn evaluate(
            &self,
            request: &DecisionRequest,
            _: &CancellationToken,
        ) -> Result<DecisionResponse, Error> {
            request.validate().map_err(|e| {
                Error::config_with_private("invalid decision request", e.to_string())
            })?;
            let encoded = serde_json::to_string(request).unwrap();
            assert!(!encoded.contains("private invocation identity"));
            assert!(!encoded.contains("original-call"));
            let DecisionInput::Json(input) = &request.input else {
                panic!("expected structured JSON input");
            };
            assert!(input.get("latest_direct_user_text").is_some());
            assert!(input.get("tool_arguments").is_some());
            Ok(DecisionResponse {
                model: Some("decision-fixture".into()),
                backend: Some(microcrab_decision_transport::DecisionBackendKind::Generated),
                answers: BTreeMap::from([(QUESTION_ID.into(), self.0.clone())]),
                usage: None,
            })
        }
    }

    #[tokio::test]
    async fn review_maps_all_closed_codes_and_rejects_unknown_or_refusal() {
        let mut context = crate::context::Context::new("parent".into(), vec![], 4096).unwrap();
        context
            .admit_user("Update main.rs cleanly", &serde_json::json!({}))
            .unwrap();
        let issuer = context.review_issuer(128, &[]);
        let permission = PermissionRequest {
            subject: InvocationSubject::Tool,
            session_id: "private invocation identity".into(),
            call_id: "original-call".into(),
            agent: "coding".into(),
            mode: "build".into(),
            tool: "write".into(),
            arguments: serde_json::json!({"path": "src/main.rs"}),
            revision: 7,
            confirmation: None,
        };
        let state = State::new(Default::default());
        let prompts = crate::context::system::PromptConfig::default();

        for &(code, expected_action, expected_reason) in ACTION_REVIEW_CODES {
            let evaluator = ChoiceEvaluator(DecisionAnswer::Choice {
                selected: code.into(),
                probabilities: BTreeMap::new(),
                confidence: Some(0.9),
            });
            let result = run(
                &evaluator,
                &prompts,
                &state,
                &issuer,
                &permission,
                Some("Write source file"),
                None,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            assert_eq!(result.action, expected_action);
            assert_eq!(result.code.as_deref(), Some(code));
            assert_eq!(result.reason, expected_reason);
        }

        let unknown = ChoiceEvaluator(DecisionAnswer::Choice {
            selected: "always_allow_all".into(),
            probabilities: BTreeMap::new(),
            confidence: None,
        });
        assert!(
            run(
                &unknown,
                &prompts,
                &state,
                &issuer,
                &permission,
                None,
                None,
                &CancellationToken::new(),
            )
            .await
            .is_err()
        );

        let refused = ChoiceEvaluator(DecisionAnswer::Refused {
            reason: "insufficient context".into(),
        });
        let err = run(
            &refused,
            &prompts,
            &state,
            &issuer,
            &permission,
            None,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("action review refused"));
    }

    #[test]
    fn compact_review_uses_typed_init_identity_without_rewriting_scope_or_tool_arguments() {
        use serde_json::json;
        let digest = "a1".repeat(32);
        let exact = json!({"component": digest, "imports": ["write-text", "custom<scope>"], "trust": "exact trust statement"});
        let mut request = PermissionRequest {
            subject: InvocationSubject::AgentInit {
                component: digest.clone(),
                generation: 4,
                attempt: 2,
            },
            session_id: "private session".into(),
            call_id: format!("agent-init:4:2:{digest}"),
            agent: "coding".into(),
            mode: "normal".into(),
            tool: String::new(),
            arguments: exact.clone(),
            revision: 7,
            confirmation: None,
        };
        let short = review_arguments_value(&request, None, true).unwrap();
        let encoded = serde_json::to_string(&short).unwrap();
        assert!(!encoded.contains(&digest));
        assert_eq!(
            short,
            json!({"component": "a1a1a1a1a1a1a1a1…", "imports": exact["imports"], "trust": exact["trust"]})
        );
        assert_eq!(request.arguments, exact);
        assert_eq!(
            review_arguments_value(&request, None, false).unwrap(),
            exact
        );
        request.subject = InvocationSubject::Tool;
        assert_eq!(review_arguments_value(&request, None, true).unwrap(), exact);
    }

    #[test]
    fn real_user_selection_ignores_framework_carriers_and_does_not_skip_an_empty_latest_input() {
        let mut issuer = crate::context::Context::new("parent".into(), vec![], 65_536)
            .unwrap()
            .content(128)
            .unwrap();
        let input = |source, text: &str| ContentItem::User {
            envelope: None,
            source,
            parts: vec![InputPart::Text { text: text.into() }],
        };
        assert_eq!(latest_user_text(&issuer), "");
        issuer.items = vec![
            input(None, "old"),
            input(None, "latest"),
            input(
                Some(microcrab_generate_transport::UserSource::Framework),
                "framework",
            ),
            ContentItem::Tool {
                call_id: "fixture".into(),
                content: "not intent".into(),
                parts: vec![],
            },
        ];
        assert_eq!(latest_user_text(&issuer), "latest");
        issuer.items.push(input(None, ""));
        assert_eq!(latest_user_text(&issuer), "");
    }

    #[test]
    fn tool_review_excludes_compaction_summary_and_framework_carriers() {
        let mut context = crate::context::Context::new("parent".into(), vec![], 65_536).unwrap();
        let state = serde_json::json!({});
        context.compact("summary".into(), &state).unwrap();
        assert_eq!(latest_user_text(&context.review_issuer(128, &[])), "");
        context.admit_user("direct intent", &state).unwrap();
        context
            .admit_framework("framework notice".into(), &state)
            .unwrap();
        assert_eq!(
            latest_user_text(&context.review_issuer(128, &[])),
            "direct intent"
        );
    }

    #[test]
    fn review_restores_only_admitted_slash_intent_without_mutating_the_issuer() {
        use crate::runtime::slash::{
            ResolvedSlashDirective, SlashInvocation, SlashTurnDirective, TurnContextVisibility,
            review_commands,
        };
        let command = |name: &str, directive| ResolvedSlashDirective {
            invocation: SlashInvocation {
                command: name.into(),
                raw_args: "item".into(),
            },
            directive,
        };
        let direct = |visibility| SlashTurnDirective::SettleDirect {
            output: "Guest output".into(),
            visibility,
            rejected: false,
        };
        let resolved = vec![
            command("private", direct(TurnContextVisibility::Ephemeral)),
            command("record", direct(TurnContextVisibility::Recorded)),
            command(
                "run",
                SlashTurnDirective::ContinueWithLlm {
                    prompt: "Guest instructions".into(),
                    preamble: Some("Guest preamble".into()),
                },
            ),
        ];
        let commands = review_commands(&resolved);
        let crate::ComposedSlashBatch::ContinueWithLlm {
            input,
            generated_part_count,
            ..
        } = crate::compose_slash_batch(resolved, None).unwrap()
        else {
            panic!("expected model turn")
        };
        let mut context = crate::context::Context::new("parent".into(), vec![], 65536).unwrap();
        let state = serde_json::json!({});
        context.compact_baseline("summary".into(), &state).unwrap();
        context.admit_user("older user request", &state).unwrap();
        context.admit_user(input, &state).unwrap();
        let prefix = crate::state::SlashItemPrefix {
            epoch_id: context.epoch(),
            baseline_generation: context.baseline_generation(),
            item_index: context.items().len() as u64 - 1,
            generated_part_count,
            review_commands: commands,
            turn_id: Some(2),
        };
        let saved = serde_json::to_value(&prefix).unwrap();
        let mut restored = [serde_json::from_value(saved).unwrap()];
        context.admit_framework("framework".into(), &state).unwrap();
        let frozen = context.items().to_vec();
        assert_eq!(
            latest_user_text(&context.review_issuer(128, &restored)),
            "/record item\n/run item"
        );
        assert_eq!(context.items(), frozen.as_slice());
        restored[0].review_commands.clear();
        assert_eq!(latest_user_text(&context.review_issuer(128, &restored)), "");
        context.admit_user("newer user request", &state).unwrap();
        assert_eq!(
            latest_user_text(&context.review_issuer(128, &restored)),
            "newer user request"
        );
    }

    #[test]
    fn criteria_validation_rejects_legacy_output_and_future_grant_instructions() {
        let mut issuer = crate::context::Context::new("parent".into(), vec![], 65_536)
            .unwrap()
            .content(128)
            .unwrap();
        issuer.items.clear();
        let state = State::new(Default::default());
        let permission = PermissionRequest {
            subject: InvocationSubject::Tool,
            session_id: "s".into(),
            call_id: "c".into(),
            agent: "coding".into(),
            mode: "plan".into(),
            tool: "write".into(),
            arguments: serde_json::json!({"path": "a.txt"}),
            revision: 1,
            confirmation: None,
        };
        let default_req = build_decision_request(
            &Default::default(),
            &state,
            &issuer,
            &permission,
            Some("Write file"),
            None,
        )
        .unwrap();
        default_req.validate().unwrap();
        let prompts = crate::context::system::PromptConfig {
            action_review_template: "Prefer allow_once only for {{ tool }} edits.".into(),
            ..Default::default()
        };
        prompts.validate().unwrap();
        for bad in [
            "Return only one strict JSON object for {{ tool }}.",
            "Propose a future_grant when safe.",
            "Return {\"selected\": \"allow_once\"}",
        ] {
            assert!(validate_criteria_template(bad).is_err(), "{bad}");
        }
    }
}
