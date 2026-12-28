//! Optional persistent AOT artifact hook for Wasmtime components.
//!
//! Strictly Sans-FS: internal embedders (e.g. `microcrab-server`) supply a
//! concrete [`AotCacheStore`] backed by owner-only authenticated storage. All
//! `unsafe` deserialization is confined to [`deserialize_verified_component`].

use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock, RwLock};
use wasmtime::Engine;
use wasmtime::component::Component;

/// Cache identity binding raw component bytes to an exact Wasmtime Engine
/// configuration and platform target.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AotCacheKey {
    pub wasm_sha256: [u8; 32],
    pub engine_compat_sha256: [u8; 32],
}

/// Internal embedder backing store for verified precompiled `.cwasm` artifacts.
///
/// # Trust Boundary (Pre-v1.0)
/// This is an internal embedder hook (`#[doc(hidden)]`) kept safe so
/// `microcrab-apps` can preserve `[workspace.lints.rust] unsafe_code = "forbid"`
/// while `microcrab-session` stays Sans-FS. Only trusted embedding applications
/// may install an implementation, and implementations MUST verify authenticity,
/// process ownership, privacy modes, and tamper resistance before returning
/// bytes from [`AotCacheStore::load`]. Returning attacker-controlled bytes can
/// cause memory corruption inside `wasmtime::component::Component::deserialize`.
#[doc(hidden)]
pub trait AotCacheStore: Send + Sync {
    fn load(&self, key: &AotCacheKey) -> Option<Vec<u8>>;
    fn store(&self, key: &AotCacheKey, bytes: &[u8]);
}

fn global_slot() -> &'static RwLock<Option<Arc<dyn AotCacheStore>>> {
    static SLOT: OnceLock<RwLock<Option<Arc<dyn AotCacheStore>>>> = OnceLock::new();
    SLOT.get_or_init(|| RwLock::new(None))
}

/// Install or replace the process-wide internal AOT cache store.
///
/// See [`AotCacheStore`] for the required embedder trust boundary.
#[doc(hidden)]
pub fn install_aot_cache(store: Arc<dyn AotCacheStore>) {
    let mut guard = global_slot().write().unwrap_or_else(|e| e.into_inner());
    *guard = Some(store);
}

pub(super) fn current_store() -> Option<Arc<dyn AotCacheStore>> {
    global_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Unified deterministic SHA-256 over the shared engine compatibility contract.
///
/// Identical across both `wasm-cranelift` and AOT-only builds so a `.cwasm`
/// precompiled with Cranelift matches the exact key looked up by an AOT-only
/// runtime. Wasmtime's own `Component::deserialize` additionally validates the
/// exact Wasmtime version, CPU ISA flags, target triple, and engine tunables
/// embedded inside the `.cwasm` artifact.
#[doc(hidden)]
pub fn shared_engine_compat_sha256() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"microcrab-aot-v1\0");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"\0");
    // Mirrors `super::shared_engine()` configuration knobs.
    hasher.update((64u64 * 1024 * 1024).to_le_bytes()); // memory_reservation
    hasher.update((64u64 * 1024 * 1024).to_le_bytes()); // memory_reservation_for_growth
    hasher.update((64u64 * 1024).to_le_bytes()); // memory_guard_size
    hasher.update([1u8, 1u8]); // epoch_interruption, component_model_async_stackful
    hasher.finalize().into()
}

pub(super) fn engine_compat_sha256(_engine: &Engine) -> [u8; 32] {
    shared_engine_compat_sha256()
}

/// Deserialize a precompiled component returned by the installed embedder
/// [`AotCacheStore`].
#[allow(unsafe_code)]
pub(super) fn deserialize_verified_component(
    engine: &Engine,
    bytes: &[u8],
) -> wasmtime::Result<Component> {
    // SAFETY: Pre-v1.0 internal embedder trust boundary — bytes originate solely
    // from the `#[doc(hidden)]` `AotCacheStore::load` hook installed by the
    // trusted embedding application (e.g. `microcrab-server`'s `FsAotCacheStore`),
    // whose contract requires owner-only EUID/mode checks and keyed SHA-256
    // authentication against `(wasm_sha256, shared_engine_compat_sha256())`.
    // Wasmtime additionally validates ELF metadata, target ISA, and engine
    // tunables during deserialization.
    unsafe { Component::deserialize(engine, bytes) }
}

#[cfg(all(test, feature = "wasm-cranelift"))]
mod tests;
