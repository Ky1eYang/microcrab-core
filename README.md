# microcrab-core

Embeddable deterministic agent session runtime written in Rust. It provides
session-owned execution, declarative tool permissions (`Allow` / `Ask` / `Deny`),
conversation context and hard budgets, Sans-FS storage IR and contracts (with an
in-memory runtime backend), dual model transports (`generate` and `decision`),
Host traits and `NativeHost`, and WebAssembly Component Model agent execution.

Durable database adapters, authenticated servers, and client UIs live in
[`microcrab-apps`](https://github.com/Ky1eYang/microcrab-apps).

## Workspace

| Area | Responsibility |
| --- | --- |
| [`microcrab`](crates/microcrab) | Thin public facade crate re-exporting the minimal embedder loop, WASM loader, and dual transports |
| [`embed`](crates/embed) | FFI-ready narrow embedder layer (`microcrab-embed`) with owned-DTO async bridges for external languages |
| [`session`](crates/session) | Session lifecycle, context epochs, hard budgets, tool execution, slash control plane, and policy |
| [`creator`](crates/creator), [`storage`](crates/storage) | Session assembly, Sans-FS `RuntimeStoragePort` contracts, and in-memory state kernel |
| [`transport`](crates/transport) | Shared HTTP/TLS (`common`), System 2 streaming (`generate`), and System 1 calibrated (`decision`) model transports |
| [`host`](crates/host) | Host capability traits (`microcrab-host-api`) and cross-platform native workspace authority (`microcrab-host-native`) |
| [`agent`](crates/agent) | Shared agent types, canonical WIT (`microcrab-agent-wit`), Rust guest SDK (`microcrab-agent-sdk`), and Universal WASM agent |
| [`shared`](crates/shared), [`auditor`](crates/auditor) | Provider-neutral protocol AST, permission evaluation, and observation/intervention contracts |

## Quick Use

Add the `microcrab` facade crate to `Cargo.toml` (from `crates.io` or tracking `main`)
and select `tls-rustls` or `tls-native` for your certificate store:

```toml
[dependencies]
microcrab = { git = "https://github.com/Ky1eYang/microcrab-core", branch = "main", features = ["tls-rustls"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Run an in-process session over a scoped local workspace:

```rust
use std::sync::Arc;
use microcrab::{
    AuthMode, DeclarativePermission, NativeHost, PermissionConfig, Protocol,
    ResourceLimits, Runtime, Session, SessionEvent, TransportConfig, assemble,
    builtin_tools, create_client,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = Arc::new(NativeHost::new(".", ResourceLimits::default())?);
    let runtime = Runtime::new(
        builtin_tools().into_iter().collect(),
        Arc::new(DeclarativePermission),
    )?;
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
        Session::builder_arc(client, runtime)
            .host(host)
            .permissions(PermissionConfig::default()),
        None,
        None,
    )
    .await?;

    let mut stream = session.stream("Summarize this workspace.").await?;
    while let Some(event) = stream.recv().await {
        if let SessionEvent::Finished { outcome } = event? {
            println!("Stop reason: {:?}", outcome.stop_reason);
        }
    }
    Ok(())
}
```

### Build the bundled Universal WASM Agent

With the `wasm32-unknown-unknown` target and `wasm-tools` installed:

```sh
cargo xtask build-wasm --release --validate --install
```

Compiled components are installed to `.microcrab/agents` (or `--install-dir PATH`).

## Development and Documentation

Cross-repository build orchestration (`cargo xtask`), offline verification gates,
WIT compatibility rules, and architecture specifications are maintained in the
MicroCrab superproject root (`docs/`).

## License

[MIT](LICENSE).
