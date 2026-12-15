//! Bounded WASM agent loading, SHA-256 pinning, and WIT capability probing.
//!
//! Run without arguments to exercise bounded read-only probing (`WasmAgent::probe`), or pass a
//! compiled Component Model `.wasm` path via `MICROCRAB_AGENT_WASM=/path/to/agent.wasm` to
//! execute `load_wasm_agent_with_limits` and inspect discovered agents, modes, and tools.

use microcrab::{
    DeclarativePermission, NativeHost, ResourceLimits, Runtime, ToolRegistration, WasmAgent,
    WasmLimits, load_wasm_agent_with_limits,
};
use std::path::PathBuf;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let host = Arc::new(NativeHost::new(
        workspace.path(),
        ResourceLimits::default(),
    )?);
    let limits = WasmLimits::default();

    if let Some(wasm_path) = std::env::var_os("MICROCRAB_AGENT_WASM").map(PathBuf::from) {
        let (agent, digest) = load_wasm_agent_with_limits(&wasm_path, limits, host)?;
        println!(
            "Loaded WASM agent {} (sha256={digest}, agents={}, modes={:?}, tools={})",
            wasm_path.display(),
            agent.agents().len(),
            agent.modes(),
            agent.tools().len()
        );
        let tools = agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect();
        let _runtime = Runtime::new(tools, Arc::new(DeclarativePermission))?
            .with_agent_binding(agent.lifecycle())?;
        println!("Constructed Session Runtime with the loaded Agent binding.");
    } else {
        let invalid_report = WasmAgent::probe(b"not-a-valid-wasm-component", limits, host);
        println!(
            "Probe sample (set MICROCRAB_AGENT_WASM to load a real component): healthy={}, digest={}, phase={:?}, code={:?}",
            invalid_report.healthy,
            invalid_report.digest,
            invalid_report.failure_phase,
            invalid_report.failure_code
        );
    }

    Ok(())
}
