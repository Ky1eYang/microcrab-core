# Agent auxiliary Components

Auxiliary Components supply reusable capabilities to Agents at composition
time. The agent catalog and normal registration path receive the composed
Agent Component.

From the Core checkout, build the standalone HTTP, TLS and WebSocket
auxiliary using the pinned Rust target and wasm-tools:

```sh
cargo xtask build-auxiliary net-transport /absolute/path/to/output
```

The command emits `net-transport.component.wasm` after checking its
WIT mirrors, validating the component and checking the standalone world.
The Browser Zig guest keeps its endpoint and CDP policy and consumes the
artifact through its private transport interface.

To build the Agent-side MCP protocol auxiliary (`microcrab:auxiliary/mcp@0.12.0`,
supporting Streamable HTTP and stdio with header-token and OAuth 2.1
client-credentials authentication):

```sh
cargo xtask build-auxiliary mcp /absolute/path/to/output
```

The command emits `mcp.component.wasm` after staging the canonical WIT
tree, validating the component, and verifying `world mcp`.
