# microcrab-core

An embeddable agent session runtime written in Rust. It provides session-owned
execution, permissions, conversation state, durable history, model transport and
WebAssembly agents.

## Workspace

| Area | Responsibility |
| --- | --- |
| [`microcrab`](crates/microcrab) | Thin public facade crate re-exporting the minimal embedder loop, WASM loader, and dual transports |
| [`embed`](crates/embed) | FFI-ready narrow embedder layer (`microcrab-embed`) with owned-DTO async bridges for Python/TypeScript |
| [`session`](crates/session) | Session lifecycle, context, budgets, execution and policy |
| [`creator`](crates/creator), [`storage`](crates/storage) | Session assembly, persistence (`storage-file`, `storage-sqlite-bundled`, `storage-sqlite-system`) and recovery |
| [`transport`](crates/transport) | Shared HTTP/TLS (`common`), System 2 streaming (`generate`), and System 1 decision (`decision`) model transports |
| [`host`](crates/host) | Host interfaces and cross-platform native OS implementation (`microcrab-host-api`, `microcrab-host-native`) |
| [`agent`](crates/agent) | Shared agent types, canonical WIT (`microcrab-agent-wit`), Rust guest SDK (`microcrab-agent-sdk`), and Universal WASM agent ([WIT compatibility](docs/agent-wit-compatibility.md)) |
| [`shared`](crates/shared), [`auditor`](crates/auditor) | Protocol, permission and audit contracts |
| [`xtask`](crates/xtask) | Architecture checks and WASM agent builds |

Server applications, the web UI and Python bindings are maintained separately.

## Use

Add the `microcrab` facade crate (from `crates.io` once published, or via Git while tracking unreleased commits):

```toml
[dependencies]
microcrab = { version = "0.6.19", features = ["storage-sqlite-bundled", "tls-rustls"] }
# Or while tracking unreleased commits:
# microcrab = { git = "https://github.com/Ky1eYang/microcrab-core", branch = "main", features = ["storage-sqlite-bundled", "tls-rustls"] }
```

Select `storage-sqlite-bundled` for zero-system-dependency builds (embedders, Python/Node native extensions) or `storage-sqlite-system` for OS-managed SQLite linkage (`winsqlite3` / system `libsqlite3`). Select `tls-rustls` or `tls-native` depending on your certificate store requirements. Advanced consumers can also depend on individual sub-crates (`microcrab-embed`, `microcrab-session`, `microcrab-generate-transport`, `microcrab-decision-transport`, etc.) using the exact same revision or published `0.6.19` series. See [docs/releasing.md](docs/releasing.md) for the topological `crates.io` release order.

## Development

Use a recent stable Rust toolchain supporting edition 2024 and a native build
environment for your platform. The Windows configuration expects `rust-lld.exe`
on `PATH`; SQLite-enabled builds also require the Windows SDK.

```sh
git clone git@github.com:Ky1eYang/microcrab-core.git
cd microcrab-core
cargo fetch --locked
cargo fmt --all -- --check
cargo xtask check-session
cargo test --workspace --all-features --locked --offline -- --test-threads=1
```

Routine checks use the committed lockfile and cached dependencies. Tests that
explicitly require prepared guest components identify their prerequisites in their
ignore messages or artifact loader errors. Use `MICROCRAB_CODING_WASM` with the
current Zig Coding component from the sibling `microcrab-agents` repository.
Set `MICROCRAB_UNIVERSAL_WASM`, `MICROCRAB_BROWSER_WASM`, `MICROCRAB_COMUX_WASM` and
`MICROCRAB_ORCHESTRATOR_WASM` to the corresponding prepared components. The callback
probe uses `MICROCRAB_ASYNC_PROBE_WASM` and the packaged SDK fixtures use the
`MICROCRAB_TEST_SDK_COMPONENTS` directory. Use absolute paths and run
`cargo xtask test core --all-features -p microcrab-session --include-ignored`
from the superproject root to exercise the prepared Session suites.
`NativeHost` provides authenticated
file-version authority on Linux. The Coding catalog fixture uses the real Host
on every platform, and the buffered read fixture supplies an isolated test
identity if the Host has no such authority.

To build and validate WASM agents, first install `wasm-tools` and the
`wasm32-unknown-unknown` Rust target, then run:

```sh
cargo xtask build-wasm --release --validate --install
```

Components are installed under `.microcrab/agents` relative to the calling working
directory. Use `--install-dir PATH` to choose another deployment directory.

## Contributing

Open an issue or pull request with a focused change and relevant verification.
Preserve Session ownership boundaries, permission checks and frozen history.
Keep credentials, private configuration and generated artifacts out of commits.

## License

[MIT](LICENSE).
