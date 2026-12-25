//! The maintained Coding artifact no longer advertises or imports legacy image reading.
#![cfg(feature = "wasm")]
use microcrab_session::runtime::wasm::{WasmAgent, WasmLimits};
use std::sync::Arc;

#[test]
fn actual_coding_omits_legacy_read_image() {
    let artifact = std::fs::read(
        std::env::var_os("MICROCRAB_CODING_WASM")
            .expect("parent gate supplies the current Coding Component"),
    )
    .unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let host = Arc::new(
        microcrab_host_native::NativeHost::new_filesystem(workspace.path(), Default::default())
            .unwrap(),
    );
    let agent = WasmAgent::load_selected(&artifact, WasmLimits::default(), host, "coding", "build")
        .unwrap();
    assert_eq!(agent.modes(), ["plan", "build"]);
    let info = &agent.agents()[0];
    for name in [
        "read",
        "write",
        "edit",
        "patch",
        "apply_patch",
        "glob",
        "grep",
    ] {
        assert!(
            info.tools.iter().any(|tool| tool.name == name),
            "{name} requires NativeHost fs@0.2.0 primitives"
        );
    }
    assert!(!info.tools.iter().any(|tool| tool.name == "read_image"));
    assert!(
        info.tools
            .iter()
            .all(|tool| tool.attachment_types.is_empty())
    );
    // Component names, including import names, contain their UTF-8 bytes verbatim.
    for legacy in [
        b"microcrab:host/filesystem@0.1.0".as_slice(),
        b"microcrab:session/file-versions@0.2.0".as_slice(),
    ] {
        assert!(!artifact.windows(legacy.len()).any(|name| name == legacy));
    }
}
