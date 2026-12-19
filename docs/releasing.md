# Releasing `microcrab` and Core Crates to `crates.io`

`microcrab-core` separates **workspace/product milestone development** from **`crates.io` library releases**:

- **Workspace track**: Everyday development in `microcrab-core` and sibling consumers (`microcrab-apps` via `git + rev` pins) uses local `path` dependencies and follows the superproject version workflow (`docs/architecture/ownership.md#versioning-and-plans` in the MicroCrab root): each crate is an independent version unit, the developer decides Minor/Major changes, and every crate changed by a root plan (`YYMMDD-N`) gets exactly one Patch bump at integration. Individual commits do not bump versions, and a version bump never implies publishing to `crates.io`.
- **Registry track**: Each of the 16 publishable crates owns an **independent `crates.io` SemVer version** (starting from the `0.6.19` initial baseline). Internal tooling and non-library crates (`microcrab-xtask`, `microcrab-agent-universal`, auxiliary crates, and examples) set `publish = false` and are excluded.

## Per-Crate Versioning & Dependency Constraint Rules

1. **No shared `[workspace.package].version`**: Every publishable crate declares its own `[package].version`.
2. **Caret floors only (`"0.6.19"`, never `"=0.6.19"`)**: `[workspace.dependencies]` records the minimum compatible caret floor plus local `path` for each internal crate. Never use exact `=` pins on internal dependencies so downstream users receive patch fixes automatically.
3. **Incremental release by change type (Pre-v1.0 `0.x.y`)**:
   - **Internal bugfix / optimization (no new public API, no breaking change)**: Bump only the modified crate's Patch (`0.6.19 -> 0.6.20`). Leave `[workspace.dependencies]` floors unchanged and publish **only that crate**.
   - **Backward-compatible new public API**: Bump the defining crate's Patch (`0.6.20`), raise the dependency floor in `[workspace.dependencies]` (or in the caller) to `"0.6.20"`, and publish only the defining crate plus callers that actually use the new API.
   - **Breaking public change (`0.x -> 0.(x+1)`)**: Bump the defining crate's Minor (`0.7.0`), raise `[workspace.dependencies]` to `"0.7.0"`, and synchronously bump/publish every upstream crate that re-exports or exposes those types in its public API (including `microcrab` / `microcrab-embed` when affected) so consumers never split types across incompatible minors.
   - **WIT contract changes (`microcrab-agent-wit`)**: Bump Patch for additive WIT interfaces or Minor for breaking WIT changes, and publish only `microcrab-agent-wit` plus guests/hosts (`microcrab-session`, `microcrab-agent-sdk`) whose bindings changed.
4. **Release tag & authority**: `crates.io` itself is the single source of truth for which `(crate, version)` pairs are already published. When the top-level `microcrab` facade crate publishes a new version, tag the release commit with `v<microcrab-version>` (for example, `v0.6.20`) rather than creating per-subcrate tags.

## Planning & Validating an Incremental Release

Run the workspace policy checker and incremental planner before publishing:

```sh
# Enforce independent versions, caret floors, and SemVer compatibility across all 16 crates:
cargo xtask release-plan --check-only

# Inspect which crates changed since their last <crate>-v* tag (or a chosen Git ref)
# and print only the minimal topological `cargo publish` commands:
cargo xtask release-plan
cargo xtask release-plan --base 540da3c2
```

## Full Topological Order (16 Publishable Crates)

When publishing a subset, preserve this relative dependency order and wait briefly between stages if Cargo's sparse-index check needs propagation time:

1. **Stage 1 (Leaf Primitives & Canonical WIT):**
   `microcrab-protocol`, `microcrab-permission`, `microcrab-agent-wit`
2. **Stage 2 (Common Transport, Agent Types, Auditor & Host API):**
   `microcrab-transport-common`, `microcrab-agent-types`, `microcrab-auditor`, `microcrab-host-api`
3. **Stage 3 (Agent SDK, Decision & Generative Transports, Native Host):**
   `microcrab-agent-sdk`, `microcrab-decision-transport`, `microcrab-generate-transport`, `microcrab-host-native`
4. **Stage 4 (Session Runtime):**
   `microcrab-session`
5. **Stage 5 (Storage Backends):**
   `microcrab-storage`
6. **Stage 6 (Creator Assembly & FFI-Ready Narrow Embed Layer):**
   `microcrab-creator`, `microcrab-embed`
7. **Stage 7 (Facade Entry Point):**
   `microcrab`

## GitHub Actions Release Workflow

`.github/workflows/release.yml` publishes incrementally from `main` via manual `workflow_dispatch` using the protected `crates-io` environment (`CARGO_REGISTRY_TOKEN` scoped to `publish-update` for `microcrab*`):

- **Automatic version-diff detection**: Leaving `crates` empty scans all 16 publishable crates in strict topological order via `cargo xtask release-plan --all --emit-names`, checks `crates.io` API for each `(crate, version)`, skips any `200` already-published version with zero compilation, fails fast on unexpected HTTP errors, and builds/publishes only `404` newly bumped versions.
- **Safe `dry_run: true` default**: Prints the exact filtered publish queue and runs offline `cargo package --no-verify --locked --offline` plus `cargo check -p microcrab --all-features --locked --offline` (supporting multi-crate linked floor bumps without false errors).
- **Top-level tagging**: When `dry_run: false` and `push_tags: true`, automatically creates and pushes `v<microcrab-version>` once `microcrab` itself is published.

## Pre-Publish Verification Checklist

1. **Version Policy & Incremental Plan:**
   Run `cargo xtask release-plan --check-only` and `cargo xtask release-plan` to verify caret constraints and confirm the exact subset of crates to publish.
2. **Documentation & Public API Check:**
   Run `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked --offline` and verify no `wasmtime` types appear in `microcrab`'s public signatures.
3. **Dry-Run Validation:**
   Run `cargo publish --dry-run -p <crate> --locked` for each crate in the planned subset in topological order.
4. **Post-Publish External Smoke Test:**
   Create a temporary standalone Cargo project outside the workspace depending on `microcrab = "<version>"` (without `[patch.crates-io]`) from `crates.io` and run minimal, SQLite-bundled, and decision checks.
