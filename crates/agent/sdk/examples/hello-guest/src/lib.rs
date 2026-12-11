//! Minimal standalone Rust WASM Agent starter using `microcrab-agent-sdk`.

use microcrab_agent_sdk::{
    Action, AgentInfo, AgentMode, AgentRole, AgentToolError, AgentToolOutput, HostInfo, Matcher,
    MicroCrabAgent, Permission, ToolCallContext, ToolDefinition, Variable, json,
};
use serde::Deserialize;

#[derive(Default)]
pub struct HelloAgent;

#[derive(Deserialize)]
struct GreetArgs {
    name: String,
}

impl MicroCrabAgent for HelloAgent {
    fn describe(&self, _host: &HostInfo) -> Result<Vec<AgentInfo>, String> {
        Ok(vec![AgentInfo {
            name: "hello-guest".into(),
            modes: vec![AgentMode {
                name: "default".into(),
                description: "Starter greeting agent".into(),
                prompt: "Use the `greet` tool when asked to greet someone.".into(),
                role: AgentRole::MainAgent,
                permissions: vec![Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("greet".into())),
                    args: Vec::new(),
                    action: Action::Allow,
                }],
            }],
            tools: vec![ToolDefinition {
                name: "greet".into(),
                description: "Greet a named user.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "minLength": 1 }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }),
                attachment_types: Vec::new(),
            }],
            variables: Variable::default(),
            prompt_overrides: None,
            lifecycle_events: Vec::new(),
        }])
    }

    async fn invoke(&self, call: ToolCallContext) -> Result<AgentToolOutput, AgentToolError> {
        match call.name() {
            "greet" => {
                let args: GreetArgs = call.parse_args()?;
                if args.name.trim().is_empty() {
                    return Err(AgentToolError::invalid_argument("name must be nonempty"));
                }
                Ok(AgentToolOutput::text(format!("Hello, {}!", args.name)))
            }
            other => Err(AgentToolError::invalid_argument(format!(
                "unsupported tool {other}"
            ))),
        }
    }
}

microcrab_agent_sdk::export_agent!(HelloAgent);

#[cfg(test)]
mod tests {
    use super::*;
    use microcrab_agent_sdk::dispatch_invoke;
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn greet_tool_returns_greeting() {
        let mut fut = pin!(dispatch_invoke(
            &HelloAgent,
            "greet",
            r#"{"name":"MicroCrab"}"#
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let out = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(res) => res.unwrap(),
            Poll::Pending => panic!("unexpected Pending"),
        };
        assert_eq!(out.content, "Hello, MicroCrab!");
    }
}
