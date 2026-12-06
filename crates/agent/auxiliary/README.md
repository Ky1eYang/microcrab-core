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
