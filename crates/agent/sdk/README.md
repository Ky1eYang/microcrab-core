# microcrab-agent-sdk

Rust Guest SDK for authoring MicroCrab WebAssembly Component Model agent guests
without copying workspace `build.rs` or WIT staging logic.

## Quick Start

Add `microcrab-agent-sdk` to a `cdylib` crate in `Cargo.toml`:

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
microcrab-agent-sdk = "0.6.4"
```

```rust,no_run
use microcrab_agent_sdk::{
    Action, AgentInfo, AgentMode, AgentRole, AgentToolError, AgentToolOutput, HostInfo,
    Matcher, MicroCrabAgent, Permission, ToolCallContext, ToolDefinition, Variable, json,
};

#[derive(Default)]
struct EchoAgent;

impl MicroCrabAgent for EchoAgent {
    fn describe(&self, _host: &HostInfo) -> Result<Vec<AgentInfo>, String> {
        Ok(vec![AgentInfo {
            name: "echo".into(),
            modes: vec![AgentMode {
                name: "default".into(),
                description: "Echo tool guest".into(),
                prompt: "Use echo to repeat caller text.".into(),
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
                description: "Echo a message.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": { "message": { "type": "string" } },
                    "required": ["message"],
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
        let args = call.parse_json()?;
        let msg = args["message"]
            .as_str()
            .ok_or_else(|| AgentToolError::invalid_argument("message must be a string"))?;
        Ok(AgentToolOutput::text(msg))
    }
}

microcrab_agent_sdk::export_agent!(EchoAgent);
```

## Build a Component `.wasm`

```sh
rustup target add wasm32-unknown-unknown
cargo build --target wasm32-unknown-unknown --release
wasm-tools component new target/wasm32-unknown-unknown/release/my_agent.wasm -o my_agent.component.wasm
wasm-tools validate --features all my_agent.component.wasm
```
