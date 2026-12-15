# MicroCrab Agent WIT Compatibility Matrix

`microcrab-agent-wit` (owned by `microcrab-core`) is the single canonical authority for all WebAssembly Component Model contracts between the MicroCrab Session runtime and agent guest Components.

## Contract Versions (`0.6.19`)

| Package / Interface | Canonical Version | Consumer / Notes |
| --- | --- | --- |
| `microcrab:agent/essential` | `0.13.2` | Required base guest world (`resolve`) |
| `microcrab:agent/creation` | `0.13.2` | Optional one-time owner initialization world (`on-session-created`) |
| `microcrab:agent/tools` | `0.13.2` | Optional tool projection & execution world (`project-tools`, `invoke`) |
| `microcrab:agent/mutation` | `0.13.2` | Optional reversible file-effect travel export (`travel-mutation`) |
| `microcrab:agent/tool-content` | `0.13.2` | Optional framed argument/result streaming import |
| `microcrab:agent/framed-invoke` | `0.13.2` | Optional framed invocation export (`invoke-framed`) |
| `microcrab:agent/lifecycle` | `0.13.2` | Optional Session lifecycle callback export (`on-event`) |
| `microcrab:agent/round` | `0.13.2` | Optional `before-round`/`after-round` snapshot callback export (`on-round`) |
| `microcrab:agent/collaboration` | `0.13.2` | Optional committed collaboration callback export (`on-collaboration`) |
| `microcrab:host` (`host-info`, `process`, `fs`, `fs-async`, `net`) | `0.2.0` | Host discovery & OS capability imports |
| `microcrab:session` (`types`, `session`) | `0.6.0` | Runtime result types & Rhai session scripting import |

The additive `round` (`0.13.1`) and `collaboration` (`0.13.2`) interfaces preserve exact `0.13.0` and `0.13.1` guest linkage.

## Crate & Artifact Alignment

| `microcrab` / `microcrab-core` Release | `microcrab-agent-wit` | `microcrab-agent-sdk` | Compatible `microcrab-agents` Artifacts |
| --- | --- | --- | --- |
| `0.6.19` | `0.6.19` (WIT `0.13.2`, `0.13.0` and `0.13.1` linkage / `0.2.0` / `0.6.0`) | `0.6.19` | The maintained Coding, Browser Use, CoMux and Orchestrator Components use `microcrab:agent@0.13.2`, `microcrab:host@0.2.0` and `microcrab:session@0.6.0`. |

## Verifying Prebuilt `.wasm` Artifacts

Every official release in `microcrab-agents` publishes a `manifest.json` validated against [agent-release-manifest.schema.json](agent-release-manifest.schema.json). Before loading a downloaded `.wasm` component:

1. Check `wit_compatibility` in `manifest.json` against the table above.
2. Verify the downloaded `.wasm` bytes match the artifact entry's lowercase 64-hex `sha256` and `size_bytes`.
3. Pass the verified file to `microcrab::load_wasm_agent(path, host)` (or `WasmAgent::probe(&bytes, limits, host)`) so MicroCrab hashes and compiles the exact admitted snapshot and discovers declared Host capabilities automatically from WIT imports.
