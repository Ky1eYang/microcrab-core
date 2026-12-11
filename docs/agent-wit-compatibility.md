# MicroCrab Agent WIT Compatibility Matrix

`microcrab-agent-wit` (owned by `microcrab-core`) is the single canonical authority for all WebAssembly Component Model contracts between the MicroCrab Session runtime and agent guest Components.

## Contract Versions (`0.6.x`)

| Package / Interface | Canonical Version | Consumer / Notes |
| --- | --- | --- |
| `microcrab:agent/agent` | `0.11.0` | Required base guest world (`init`, `describe`, `invoke`) |
| `microcrab:agent/mutation` | `0.11.0` | Optional reversible file-effect travel export (`agent-with-mutation`) |
| `microcrab:agent/tool-content` | `0.11.1` | Optional framed argument/result streaming import |
| `microcrab:agent/framed-invoke` | `0.11.1` | Optional framed invocation export (`invoke-framed`) |
| `microcrab:agent/lifecycle` | `0.11.2` | Optional Session lifecycle callback export (`on-event`) |
| `microcrab:host` (`host-info`, `process`, `fs`, `fs-async`, `net`) | `0.2.0` | Host discovery & OS capability imports |
| `microcrab:session` (`types`, `session`) | `0.6.0` | Runtime result types & Rhai session scripting import |

## Crate & Artifact Alignment

| `microcrab` / `microcrab-core` Release | `microcrab-agent-wit` | `microcrab-agent-sdk` | Compatible `microcrab-agents` Artifacts |
| --- | --- | --- | --- |
| `0.6.x` | `0.6.x` (WIT `0.11.x` / `0.2.0` / `0.6.0`) | `0.6.x` | Built against `microcrab:agent@0.11.x`, `microcrab:host@0.2.0`, `microcrab:session@0.6.0` |

## Verifying Prebuilt `.wasm` Artifacts

Every official release in `microcrab-agents` publishes a `manifest.json` validated against [agent-release-manifest.schema.json](agent-release-manifest.schema.json). Before loading a downloaded `.wasm` component:

1. Check `wit_compatibility` in `manifest.json` against the table above.
2. Verify the downloaded `.wasm` bytes match the artifact entry's lowercase 64-hex `sha256` and `size_bytes`.
3. Pass the verified file to `microcrab::load_wasm_agent(path, host)` (or `WasmAgent::probe(&bytes, limits, host)`) so MicroCrab hashes and compiles the exact admitted snapshot and discovers declared Host capabilities automatically from WIT imports.
