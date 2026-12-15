# Releasing `microcrab` and Core Crates to `crates.io`

Publishing the `microcrab` core workspace requires topological ordering because intra-workspace crates pin matching `0.6.x` versions. Internal tooling and non-library crates (`microcrab-xtask`, `microcrab-agent-universal`, auxiliary crates, and examples) have `publish = false` and are excluded from that publish order.

## Topological Publish Order (16 Crates)

Wait briefly between stages (e.g. `sleep 15` or verify `cargo info`) so the `crates.io` sparse index propagates before publishing dependent layers.

1. **Stage 1 (Leaf Primitives & Canonical WIT):**
   ```sh
   cargo publish -p microcrab-protocol --locked
   cargo publish -p microcrab-permission --locked
   cargo publish -p microcrab-agent-wit --locked
   ```
2. **Stage 2 (Common Transport, Agent Types, Auditor & Host API):**
   ```sh
   cargo publish -p microcrab-transport-common --locked
   cargo publish -p microcrab-agent-types --locked
   cargo publish -p microcrab-auditor --locked
   cargo publish -p microcrab-host-api --locked
   ```
3. **Stage 3 (Agent SDK, Decision & Generative Transports, Native Host):**
   ```sh
   cargo publish -p microcrab-agent-sdk --locked
   cargo publish -p microcrab-decision-transport --locked
   cargo publish -p microcrab-generate-transport --locked
   cargo publish -p microcrab-host-native --locked
   ```
4. **Stage 4 (Session Runtime):**
   ```sh
   cargo publish -p microcrab-session --locked
   ```
5. **Stage 5 (Storage Backends):**
   ```sh
   cargo publish -p microcrab-storage --locked
   ```
6. **Stage 6 (Creator Assembly & FFI-Ready Narrow Embed Layer):**
   ```sh
   cargo publish -p microcrab-creator --locked
   cargo publish -p microcrab-embed --locked
   ```
7. **Stage 7 (Facade Entry Point):**
   ```sh
   cargo publish -p microcrab --locked
   ```

## Pre-Publish Verification Checklist

1. **Offline Packaging & Isolated Smoke Build:**
   Unpack all 16 `.crate` tarballs produced by `cargo package --workspace --exclude microcrab-xtask --exclude microcrab-agent-universal --no-verify --locked --offline`, patch `[patch.crates-io]` in a standalone consumer crate outside the workspace, and verify `features = ["storage-sqlite-bundled"]` and examples build and execute.
2. **Documentation & Public API Check:**
   Run `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked --offline` and verify no `wasmtime` types appear in `microcrab`'s public signatures.
3. **Dry-Run Topological Validation (at publish time, once dependencies exist on `crates.io` or via `--no-verify` before Stage 1):**
   Run `cargo publish --dry-run` in topological order before actual publication.
4. **Post-Publish External Smoke Test:**
   Create a temporary standalone Cargo project outside the workspace depending on `microcrab = "<version>"` (without `[patch.crates-io]`) from `crates.io` and run minimal, SQLite-bundled, and decision examples.
