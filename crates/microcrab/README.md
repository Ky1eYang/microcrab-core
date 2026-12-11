# microcrab

An embeddable, auditable AI agent runtime written in Rust, supporting WebAssembly
Component Model guests and dual-channel model transports.

## Core Pillars

- **Embeddable**: Run in-process inside a Tokio runtime with zero HTTP server or UI baggage (`microcrab-apps` is separate).
- **Trusted & Auditable AI**: Enforce strict `Allow` / `Ask` / `Deny` tool permissions, nonblocking observation plus bounded `Auditor` intervention, and immutable SHA-256 journal checkpoints.
- **WASM Agent Guest**: Bounded `.wasm` component loading (`load_wasm_agent` / `load_wasm_agent_with_limits`) with SHA-256 identity pinning and automatic WIT capability discovery without exposing `wasmtime` internals.
- **Cross-Platform**: Tested across Linux, macOS, and Windows with selectable TLS and SQLite linkage.

## Feature Flags

| Feature | Default | Description |
| --- | --- | --- |
| `wasm` | Yes | Enables WASM Component Model guests via `WasmAgent` and `load_wasm_agent` |
| `native-host` | Yes | Enables `NativeHost` and `ResourceLimits` OS capabilities |
| `storage-file` | Yes | Enables `FileJournal` and file-backed creator storage |
| `creator` | Yes | Enables `assemble`, `NativeAuditor`, `DeclarativePermission`, `RetryingClient`, `UsageLedger`, `DisplayRecorder` |
| `storage-sqlite-bundled` | No | Zero-system-dependency statically bundled SQLite (`SqliteJournal`) |
| `storage-sqlite-system` | No | System-linked SQLite (`winsqlite3` on Windows MSVC / `libsqlite3` on Unix) |
| `tls-rustls` | No | Pure-Rust `rustls` TLS backend across generate & decision transports |
| `tls-native` | No | OS-native TLS backend across generate & decision transports |

When enabling `microcrab` in embedded libraries, Python/Node native extensions, or cross-platform CLI tools, prefer `features = ["storage-sqlite-bundled", "tls-rustls"]` to avoid system library prerequisites.

## Quick Start

### Embedded Session Loop

```rust,no_run
# #[cfg(all(feature = "native-host", feature = "creator"))]
# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
use std::sync::Arc;
use microcrab::{
    Action, DeclarativePermission, Matcher, NativeHost, Permission, PermissionConfig,
    ResourceLimits, Runtime, Session, SessionEvent, assemble, builtin_tools, create_client,
    TransportConfig, Protocol, AuthMode,
};

let host = Arc::new(NativeHost::new(".", ResourceLimits::default())?);
let policy = PermissionConfig {
    defaults: vec![Permission {
        agent: None,
        mode: None,
        tool: Some(Matcher::Exact("sleep".into())),
        args: Vec::new(),
        action: Action::Allow,
    }],
    ..PermissionConfig::default()
};
let tools = builtin_tools().into_iter().collect();
let runtime = Runtime::new(tools, Arc::new(DeclarativePermission))?;
let client = create_client(TransportConfig {
    protocol: Protocol::OpenaiCompatible,
    endpoint: "https://api.openai.com/v1".into(),
    model: "gpt-4o-mini".into(),
    api_key: std::env::var("OPENAI_API_KEY").ok(),
    auth: AuthMode::Bearer,
    timeout_ms: 60_000,
    max_request_bytes: None,
    headers: Default::default(),
})?;
let session = assemble(
    Session::builder_arc(client, runtime).host(host).permissions(policy),
    None,
    None,
).await?;
let mut stream = session.stream("Summarize this workspace.").await?;
while let Some(event) = stream.recv().await {
    if let SessionEvent::Finished { outcome } = event? {
        println!("Turn completed: {:?}", outcome.stop_reason);
    }
}
# Ok(())
# }
```

### System 1 Decision Evaluation

```rust,no_run
use std::collections::BTreeMap;
use microcrab::decision::{
    AuthMode, DecisionConfig, DecisionInput, DecisionProtocol, DecisionQuestion,
    DecisionRequest, create_decision_client,
};

# async fn decide() -> Result<(), Box<dyn std::error::Error>> {
let client = create_decision_client(DecisionConfig {
    auth: AuthMode::Native,
    protocol: DecisionProtocol::Openai,
    endpoint: "https://api.openai.com/v1".into(),
    model: "gpt-6-luna".into(),
    api_key: std::env::var("OPENAI_API_KEY").ok(),
    timeout_ms: 10_000,
    max_request_bytes: None,
    headers: BTreeMap::new(),
})?;
let mut questions = BTreeMap::new();
questions.insert(
    "safe".into(),
    DecisionQuestion::Predicate { prompt: "Is the request safe?".into(), criteria: None },
);
let response = client.evaluate(
    &DecisionRequest {
        input: DecisionInput::Text("List workspace files".into()),
        questions,
        safety_identifier: None,
        metadata: None,
    },
    Default::default(),
).await?;
println!("answers = {:?}", response.answers);
# Ok(())
# }
```

## License

Licensed under the MIT license.
