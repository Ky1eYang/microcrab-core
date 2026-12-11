//! Bounded SHA-256 component loading helper for embedders.
#![forbid(unsafe_code)]

use crate::{Error, Host, WasmAgent, WasmLimits};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

/// Load a WASM Agent component against `host` using [`WasmLimits::default()`] and return its
/// full lowercase SHA-256 digest.
///
/// Hashing and runtime compilation operate on the exact same bounded byte snapshot read from
/// disk so TOCTOU changes between validation and loading cannot occur.
pub fn load_wasm_agent(path: &Path, host: Arc<dyn Host>) -> Result<(WasmAgent, String), Error> {
    load_wasm_agent_with_limits(path, WasmLimits::default(), host)
}

/// Load a WASM Agent component against `host` and explicit `limits`, returning its full
/// lowercase SHA-256 digest over the exact bounded snapshot passed to [`WasmAgent::load`].
pub fn load_wasm_agent_with_limits(
    path: &Path,
    limits: WasmLimits,
    host: Arc<dyn Host>,
) -> Result<(WasmAgent, String), Error> {
    let (bytes, digest) = read_snapshot(path, limits.max_component_bytes)?;
    let agent = WasmAgent::load(&bytes, limits, host)?;
    Ok((agent, digest))
}

fn read_snapshot(path: &Path, max_component_bytes: usize) -> Result<(Vec<u8>, String), Error> {
    let mut bytes = Vec::new();
    // Retain one overflow byte so Core's WasmAgent::load surfaces its typed LimitKind::WasmBytes error.
    let limit = (max_component_bytes as u64).saturating_add(1);
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    Ok((bytes, digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::LimitKind;
    use crate::session::observation::diagnostics::{DiagnosticCode, DiagnosticPhase};
    use crate::{FsApi, HostAPI, NetApi, ProcessApi, ShellApi};
    use std::io::ErrorKind;

    struct FixtureHost;
    impl ProcessApi for FixtureHost {}
    impl FsApi for FixtureHost {}
    impl NetApi for FixtureHost {}
    impl ShellApi for FixtureHost {}
    impl HostAPI for FixtureHost {}
    impl Host for FixtureHost {}

    #[test]
    fn snapshot_hashes_exact_binary_bytes() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let input = b"\x00\xff\r\nabc\x00";
        std::fs::write(file.path(), input).unwrap();
        let (bytes, digest) = read_snapshot(file.path(), input.len()).unwrap();
        assert_eq!(bytes, input);
        assert_eq!(
            digest,
            "2a26772bfcee7be9b43bd9c90e0dc414ac8583a294f0e4e0e8b3487ed1d080fb"
        );
    }

    #[test]
    fn loader_preserves_core_limit_and_validation_diagnostic() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let cap = WasmLimits::default().max_component_bytes;
        file.as_file().set_len(cap as u64).unwrap();
        assert!(matches!(
            load_wasm_agent(file.path(), Arc::new(FixtureHost)),
            Err(Error::Diagnostic(diagnostic))
                if diagnostic.code == DiagnosticCode::WasmTrap
                    && diagnostic.phase == DiagnosticPhase::Validation
        ));

        file.as_file().set_len(cap as u64 + 64).unwrap();
        let Err(Error::Limit(limit)) = load_wasm_agent(file.path(), Arc::new(FixtureHost)) else {
            panic!("expected Core byte limit error");
        };
        assert_eq!(limit.kind, LimitKind::WasmBytes);
        assert_eq!(limit.required_bytes, Some(cap + 1));
        assert_eq!(limit.budget_bytes, Some(cap));
    }

    #[test]
    fn loader_propagates_open_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.wasm");
        assert!(matches!(
            load_wasm_agent(&path, Arc::new(FixtureHost)),
            Err(Error::Io(source)) if source.kind() == ErrorKind::NotFound
        ));
    }
}
