use crate::{
    Action, AgentInfo, AgentMode, AgentRole, AgentToolError, AgentToolOutput, HostInfo, Matcher,
    MicroCrabAgent, OsFamily, Permission, ToolCallContext, ToolDefinition, Variable,
    dispatch_describe, dispatch_invoke, json,
};
use serde::Deserialize;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

#[derive(Default)]
struct EchoAgent;

#[derive(Deserialize)]
struct EchoArgs {
    message: String,
}

impl MicroCrabAgent for EchoAgent {
    fn describe(&self, _host: &HostInfo) -> Result<Vec<AgentInfo>, String> {
        Ok(vec![AgentInfo {
            name: "echo".into(),
            modes: vec![AgentMode {
                name: "default".into(),
                description: "Echo tool".into(),
                prompt: "Return the message verbatim.".into(),
                role: AgentRole::Both,
                permissions: vec![Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("echo".into())),
                    args: Vec::new(),
                    action: Action::Allow,
                }],
            }],
            tools: vec![ToolDefinition {
                name: "echo".into(),
                description: "Echo input text.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": { "message": { "type": "string" } },
                    "required": ["message"]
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
            "echo" => {
                let args: EchoArgs = call.parse_args()?;
                Ok(AgentToolOutput::text(args.message))
            }
            other => Err(AgentToolError::invalid_argument(format!(
                "unknown tool {other}"
            ))),
        }
    }
}

fn block_ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("sync SDK test future unexpectedly pended"),
    }
}

fn sample_host_json() -> String {
    serde_json::to_string(&HostInfo {
        os_family: OsFamily::Unix,
        os: "linux".into(),
        arch: "x86_64".into(),
        shell: "bash".into(),
        path_separator: "/".into(),
        newline: "\n".into(),
        capabilities: Vec::new(),
        resources: None,
        virtual_shell: None,
        description: None,
    })
    .unwrap()
}

#[test]
fn dispatch_describe_round_trips_agent_catalog() {
    let agent = EchoAgent;
    let encoded = dispatch_describe(&agent, &sample_host_json()).unwrap();
    let decoded: Vec<AgentInfo> = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].name, "echo");
    assert_eq!(decoded[0].tools[0].name, "echo");
}

#[test]
fn dispatch_invoke_decodes_args_and_maps_unknown_tools() {
    let agent = EchoAgent;
    let out = block_ready(dispatch_invoke(&agent, "echo", r#"{"message":"hi"}"#)).unwrap();
    assert_eq!(out.content, "hi");
    assert!(out.failure.is_none());

    let bad_json = block_ready(dispatch_invoke(&agent, "echo", "{not-json")).unwrap_err();
    assert_eq!(bad_json.code, "invalid_argument");

    let unknown = block_ready(dispatch_invoke(&agent, "missing", "{}")).unwrap_err();
    assert_eq!(unknown.code, "invalid_argument");
    assert!(!AgentToolError::retryable("busy", "later").cancelled);
    assert!(AgentToolError::cancelled("stopped").cancelled);
}
