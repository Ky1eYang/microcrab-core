//! Minimal standalone Rust WASM Agent starter using `microcrab-agent-sdk`.

use microcrab_agent_sdk::MicroCrabAgent;
#[cfg(feature = "tools")]
use microcrab_agent_sdk::{
    Action, AgentInfo, AgentToolError, AgentToolOutput, AgentTools, HostInfo, Matcher, Permission,
    Resolution, ToolCallContext, ToolDefinition, json,
};
#[cfg(feature = "tools")]
use serde::Deserialize;

#[derive(Default)]
pub struct HelloAgent;

#[cfg(feature = "tools")]
#[derive(Deserialize)]
struct GreetArgs {
    name: String,
}

impl MicroCrabAgent for HelloAgent {
    #[cfg(not(feature = "tools"))]
    const CATALOG: &'static [u8] = include_bytes!("../chat.json");
    #[cfg(all(feature = "tools", not(any(feature = "multi-mode", feature = "multi-agent"))))]
    const CATALOG: &'static [u8] = include_bytes!("../catalog.json");
    #[cfg(all(feature = "multi-mode", not(feature = "multi-agent")))]
    const CATALOG: &'static [u8] = include_bytes!("../multi.json");
    #[cfg(feature = "multi-agent")]
    const CATALOG: &'static [u8] = include_bytes!("../delegation.json");

    #[cfg(feature = "tools")]
    fn resolve(
        &self,
        _host: &HostInfo,
        _mode: &str,
        _bootstrap: &microcrab_agent_sdk::Variable,
        mut agent: AgentInfo,
    ) -> Resolution {
        if agent.name == "coordinator" {
            return Resolution::Ready(agent);
        }
        for mode in &mut agent.modes {
            let action = match mode.name.as_str() {
                "default" | "welcome" => Action::Allow,
                "talk" => Action::Deny,
                _ => return Resolution::Incompatible("Unknown greeting mode".into()),
            };
            mode.permissions = vec![Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact("greet".into())),
                args: Vec::new(),
                action,
            }];
        }
        agent.tools = vec![ToolDefinition {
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
        }];
        Resolution::Ready(agent)
    }
}

#[cfg(feature = "tools")]
impl AgentTools for HelloAgent {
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

#[cfg(all(test, feature = "tools"))]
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
