# microcrab-agent-sdk

Rust Guest SDK for authoring MicroCrab WebAssembly Component Model agent guests
without copying workspace `build.rs` or WIT staging logic.

## Quick Start

For a conversation-only component (SDK version `0.6.19`), implement
`MicroCrabAgent` with `CATALOG` and use `export_agent!`. The default Resolve
declares no tools or permissions. For a tool provider, enable `tools` on the
SDK dependency and implement `AgentTools` as well; enable `round-hooks` to
implement `AgentRoundHooks` (`RoundEvent`, `AgentRoundError`) so `export_agent!`
exports `microcrab:agent/round@0.13.2` callbacks (compatible with `0.13.1` linkage),
and see `microcrab:agent/collaboration@0.13.2` for committed collaboration events.
The features determine the actual component exports.

Override `MicroCrabAgent::on_session_created` for one-time setup after Resolve.
`CreationOrigin` distinguishes `New`, `Fork` and `Delegate`. The SDK default
returns Ready. A component using WIT directly may omit the `creation` world.
Ordinary restore and Epoch refresh do not call creation again. Select tools
in Resolve, not during creation.

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
microcrab-agent-sdk = { version = "0.6.19", features = ["tools"] }
# Or inside a local checkout:
# microcrab-agent-sdk = { path = "../microcrab-core/crates/agent/sdk", features = ["tools"] }
```

```rust,no_run
use microcrab_agent_sdk::{
    Action, AgentInfo, AgentToolError, AgentToolOutput, AgentTools, HostInfo,
    Matcher, MicroCrabAgent, Permission, Resolution, ToolCallContext, ToolDefinition, json,
};

#[derive(Default)]
struct EchoAgent;

impl MicroCrabAgent for EchoAgent {
    const CATALOG: &'static [u8] = br#"[{"name":"echo","modes":[{"name":"default",
        "description":"Echo tool guest","prompt":"Use echo to repeat caller text.","role":"both"}]}]"#;

    fn resolve(&self, _host: &HostInfo, _mode: &str, _bootstrap: &microcrab_agent_sdk::Variable, mut agent: AgentInfo) -> Resolution {
        agent.modes[0].permissions = vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("echo".into())),
            args: Vec::new(),
            action: Action::Allow,
        }];
        agent.tools = vec![ToolDefinition {
            name: "echo".into(),
            description: "Echo a message.".into(),
            parameters: json!({
                "type": "object",
                "properties": { "message": { "type": "string" } },
                "required": ["message"],
                "additionalProperties": false
            }),
            attachment_types: Vec::new(),
        }];
        Resolution::Ready(agent)
    }

}

impl AgentTools for EchoAgent {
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

The standalone `examples/hello-guest` builds the greeting tool by default.
Use `--no-default-features` there to build a conversation-only Guest instead.
Use the same JSON file for `MicroCrabAgent::CATALOG` and final packaging
(`catalog.json` for the default starter, `chat.json` for conversation only).
For one Agent with a shared tool catalog and two mode policies, build with
`--features multi-mode` and package with `multi.json` as `multi.wasm`. Select
`hello-guest` explicitly. Either initial mode projects `greet` and both policies:
`default` allows the call and `talk` denies it. Return the entire Agent catalog
for the current environment in one Resolve; switching modes changes policy,
not tool definitions. Put it in `MICROCRAB_TEST_SDK_COMPONENTS` and run the
`session_wasm` ignored test filtered by `packaged_sdk_multi_mode`.
For the bound parent/child case, build with `--features multi-agent` and
package with `delegation.json` as `delegation.wasm` in the same directory.
Run `cargo xtask test core -p microcrab-creator --lib --ignored --filter packaged_sdk_delegation`
from the superproject. Only the delegated `greeter` projects `greet`.
After any auxiliary composition, run the Core workspace's `package-agent`
task with a new output path. It checks the outer section and validates the
component without instantiating the Guest. Execution still checks identity.

```sh
rustup target add wasm32-unknown-unknown
cargo build --target wasm32-unknown-unknown --release
wasm-tools component new target/wasm32-unknown-unknown/release/my_agent.wasm -o my_agent.component.wasm
cargo run --manifest-path ../microcrab-core/Cargo.toml --locked --offline -p microcrab-xtask -- package-agent my_agent.component.wasm catalog.json my_agent.wasm
```

For the in-repository loading test, keep the two packaged starter variants as
`chat.wasm` and `tools.wasm`, and the unsealed tool component as
`tools.component.wasm` in one isolated directory. Set `MICROCRAB_TEST_SDK_COMPONENTS`
to that directory and run from the superproject:

```sh
cargo xtask test core -p microcrab-session --all-features --test session_wasm --ignored --filter packaged_sdk_variants
```
