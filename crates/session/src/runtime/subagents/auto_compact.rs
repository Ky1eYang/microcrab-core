//! System helper retains the issuer prefix and never dispatches inherited tools.
use super::{Builtin, ContextMode, Source};
use crate::context::Content;
use crate::{Client, Error};
use microcrab_auditor::{Auditor, VariableView};
use microcrab_protocol::Response;
use tokio_util::sync::CancellationToken;

pub(super) const BUILTIN: Builtin = Builtin {
    name: "auto_compact",
    source: Source::System,
    context_mode: ContextMode::Inherit,
    prompt: include_str!("../../../templates/subagents/AUTO_COMPACT.tmpl"),
};
pub(crate) async fn run(
    executor: &dyn super::OneShotExecutor,
    client: std::sync::Arc<dyn Client>,
    auditor: std::sync::Arc<dyn Auditor>,
    variables: std::sync::Arc<dyn VariableView>,
    issuer: &Content,
    cancellation: &CancellationToken,
) -> Result<Response, Error> {
    let response = super::compact::run_builtin(
        executor,
        client,
        auditor,
        variables,
        issuer,
        &[],
        cancellation,
        BUILTIN.name,
        BUILTIN.source,
    )
    .await?;
    let using_default_template = executor.prompt_config().auto_compact_template
        == crate::context::system::DEFAULT_AUTO_COMPACT;
    if using_default_template {
        let headings = [
            "## Request and Intent",
            "## Technical Concepts",
            "## Files and Code",
            "## Errors and Fixes",
            "## Pending Jobs",
            "## Current Work",
            "## Next Step",
            "## Critical Context",
        ];
        let mut section = 0usize;
        let mut body = false;
        for line in response.content.lines().map(str::trim) {
            if line.starts_with("## ") {
                if section > 0 && !body {
                    return Err(Error::protocol(
                        "automatic compaction summary has an empty section",
                    ));
                }
                if headings.get(section).copied() != Some(line) {
                    return Err(Error::protocol(
                        "automatic compaction summary has invalid section order",
                    ));
                }
                section += 1;
                body = false;
            } else if !line.is_empty() {
                if section == 0 {
                    return Err(Error::protocol(
                        "automatic compaction summary has text before its first section",
                    ));
                }
                body = true;
            }
        }
        if section != headings.len() || !body {
            return Err(Error::protocol(
                "automatic compaction summary is incomplete or output-limited",
            ));
        }
    }
    let truncated = response.usage.provider_details.iter().any(|value| {
        value.get("stop_reason").and_then(serde_json::Value::as_str) == Some("max_tokens")
            || value
                .get("finishReason")
                .and_then(serde_json::Value::as_str)
                == Some("MAX_TOKENS")
    });
    if truncated
        || response
            .usage
            .output_tokens
            .is_some_and(|tokens| tokens >= u64::from(issuer.max_output_tokens))
    {
        return Err(Error::protocol(
            "automatic compaction summary is incomplete or output-limited",
        ));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::system::PromptConfig;
    use crate::runtime::subagents::OneShotExecutor;
    use microcrab_auditor::{Auditor, EmptyVariableView, NoopAuditor, VariableView};
    use microcrab_protocol::{Response, Usage};
    use std::sync::Arc;

    struct StubExecutor {
        prompt_config: PromptConfig,
        response: Response,
    }

    #[async_trait::async_trait]
    impl OneShotExecutor for StubExecutor {
        fn prompt_config(&self) -> PromptConfig {
            self.prompt_config.clone()
        }
        async fn execute(
            &self,
            _: Arc<dyn Client>,
            _: Arc<dyn Auditor>,
            _: Arc<dyn VariableView>,
            _: &Content,
            _: &CancellationToken,
        ) -> Result<Response, Error> {
            Ok(self.response.clone())
        }
    }

    struct DummyClient;
    #[async_trait::async_trait]
    impl Client for DummyClient {
        async fn complete(
            &self,
            _: &Content,
            _: &dyn Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            unreachable!("stub executor intercepts execute")
        }
    }

    #[tokio::test]
    async fn custom_auto_compact_template_relaxes_heading_check_but_keeps_truncation_guards() {
        let issuer = crate::context::Context::new("SYS".into(), vec![], 65536)
            .unwrap()
            .content(512)
            .unwrap();
        let client: Arc<dyn Client> = Arc::new(DummyClient);
        let auditor: Arc<dyn Auditor> = Arc::new(NoopAuditor);
        let vars: Arc<dyn VariableView> = Arc::new(EmptyVariableView);
        let cancel = CancellationToken::new();

        // Default template rejects custom headings.
        let default_exec = StubExecutor {
            prompt_config: PromptConfig::default(),
            response: Response {
                content: "## Custom Heading\n- kept".into(),
                tool_calls: vec![],
                usage: Usage::default(),
                provider_metadata: None,
            },
        };
        assert!(
            run(
                &default_exec,
                client.clone(),
                auditor.clone(),
                vars.clone(),
                &issuer,
                &cancel
            )
            .await
            .is_err()
        );

        // Custom template accepts custom headings.
        let custom_cfg = PromptConfig {
            auto_compact_template: "Summarize with ## Memory and ## Tasks.".into(),
            ..Default::default()
        };
        let custom_exec = StubExecutor {
            prompt_config: custom_cfg.clone(),
            response: Response {
                content: "## Memory\n- decision A\n## Tasks\n- step 2".into(),
                tool_calls: vec![],
                usage: Usage::default(),
                provider_metadata: None,
            },
        };
        let ok = run(
            &custom_exec,
            client.clone(),
            auditor.clone(),
            vars.clone(),
            &issuer,
            &cancel,
        )
        .await
        .unwrap();
        assert!(ok.content.contains("## Memory"));

        // Custom template still rejects MAX_TOKENS truncation, output token limit, empty text, and tool calls.
        let truncated_exec = StubExecutor {
            prompt_config: custom_cfg.clone(),
            response: Response {
                content: "## Memory\n- partial".into(),
                tool_calls: vec![],
                usage: Usage {
                    provider_details: vec![serde_json::json!({"stop_reason": "max_tokens"})],
                    ..Default::default()
                },
                provider_metadata: None,
            },
        };
        assert!(
            run(
                &truncated_exec,
                client.clone(),
                auditor.clone(),
                vars.clone(),
                &issuer,
                &cancel
            )
            .await
            .is_err()
        );

        let finish_reason_exec = StubExecutor {
            prompt_config: custom_cfg.clone(),
            response: Response {
                content: "## Memory\n- partial".into(),
                tool_calls: vec![],
                usage: Usage {
                    provider_details: vec![serde_json::json!({"finishReason": "MAX_TOKENS"})],
                    ..Default::default()
                },
                provider_metadata: None,
            },
        };
        assert!(
            run(
                &finish_reason_exec,
                client.clone(),
                auditor.clone(),
                vars.clone(),
                &issuer,
                &cancel
            )
            .await
            .is_err()
        );

        let token_cap_exec = StubExecutor {
            prompt_config: custom_cfg.clone(),
            response: Response {
                content: "## Memory\n- capped".into(),
                tool_calls: vec![],
                usage: Usage {
                    output_tokens: Some(u64::from(issuer.max_output_tokens)),
                    ..Default::default()
                },
                provider_metadata: None,
            },
        };
        assert!(
            run(
                &token_cap_exec,
                client.clone(),
                auditor.clone(),
                vars.clone(),
                &issuer,
                &cancel
            )
            .await
            .is_err()
        );

        let empty_exec = StubExecutor {
            prompt_config: custom_cfg.clone(),
            response: Response {
                content: "   \n ".into(),
                tool_calls: vec![],
                usage: Usage::default(),
                provider_metadata: None,
            },
        };
        assert!(
            run(
                &empty_exec,
                client.clone(),
                auditor.clone(),
                vars.clone(),
                &issuer,
                &cancel
            )
            .await
            .is_err()
        );

        let tool_call_exec = StubExecutor {
            prompt_config: custom_cfg,
            response: Response {
                content: "## Memory\n- ok".into(),
                tool_calls: vec![microcrab_protocol::ToolCall {
                    id: "tc1".into(),
                    name: "read".into(),
                    arguments: serde_json::json!({}),
                    provider_metadata: None,
                }],
                usage: Usage::default(),
                provider_metadata: None,
            },
        };
        assert!(
            run(&tool_call_exec, client, auditor, vars, &issuer, &cancel)
                .await
                .is_err()
        );
    }
}
