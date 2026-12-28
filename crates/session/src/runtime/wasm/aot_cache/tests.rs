use super::*;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

struct MemoryStore {
    entries: Mutex<HashMap<AotCacheKey, Vec<u8>>>,
    loads: AtomicUsize,
    stores: AtomicUsize,
}

impl MemoryStore {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            loads: AtomicUsize::new(0),
            stores: AtomicUsize::new(0),
        }
    }
}

impl AotCacheStore for MemoryStore {
    fn load(&self, key: &AotCacheKey) -> Option<Vec<u8>> {
        self.loads.fetch_add(1, Ordering::Relaxed);
        self.entries.lock().unwrap().get(key).cloned()
    }

    fn store(&self, key: &AotCacheKey, bytes: &[u8]) {
        self.stores.fetch_add(1, Ordering::Relaxed);
        self.entries.lock().unwrap().insert(*key, bytes.to_vec());
    }
}

#[test]
fn aot_cache_round_trip_corrupt_fallback_and_key_mismatch() {
    let engine = super::super::shared_engine();
    let wasm = wat::parse_str("(component)").expect("valid component WAT");
    let wasm_sha: [u8; 32] = Sha256::digest(&wasm).into();
    let compat = engine_compat_sha256(engine);
    let key = AotCacheKey {
        wasm_sha256: wasm_sha,
        engine_compat_sha256: compat,
    };

    let store = Arc::new(MemoryStore::new());
    let compiled = Component::new(engine, &wasm).expect("compile component");
    let serialized = compiled.serialize().expect("serialize component");
    assert!(!serialized.is_empty());

    // Store and verify deserialization hit.
    store.store(&key, &serialized);
    let loaded = store.load(&key).expect("stored entry");
    assert!(deserialize_verified_component(engine, &loaded).is_ok());

    // Key mismatch returns None cleanly.
    let wrong_key = AotCacheKey {
        wasm_sha256: wasm_sha,
        engine_compat_sha256: [0xaa; 32],
    };
    assert!(store.load(&wrong_key).is_none());

    // Corrupted payload fails deserialization cleanly instead of panicking.
    let mut corrupt = serialized.clone();
    corrupt[0] ^= 0xff;
    assert!(deserialize_verified_component(engine, &corrupt).is_err());

    // Also test fallback path through compile_with_aot_store.
    let store2 = Arc::new(MemoryStore::new());
    let mut bad = serialized;
    bad[0] ^= 0xff;
    store2.store(&key, &bad);
    let store2_dyn: Arc<dyn AotCacheStore> = store2.clone();
    let recovered = super::super::compile_with_aot_store(engine, &wasm, Some(&store2_dyn))
        .expect("corrupt cache falls back to Cranelift compile");
    drop(recovered);
    assert_eq!(store2.loads.load(Ordering::Relaxed), 1);
    assert_eq!(store2.stores.load(Ordering::Relaxed), 2);
    // Subsequent load with fresh valid entry hits without storing again.
    let _hit = super::super::compile_with_aot_store(engine, &wasm, Some(&store2_dyn))
        .expect("valid AOT cache hit");
    assert_eq!(store2.loads.load(Ordering::Relaxed), 2);
    assert_eq!(store2.stores.load(Ordering::Relaxed), 2);
}

#[test]
#[ignore]
fn bench_aot_cold_vs_warm() {
    let path = std::env::var("MICROCRAB_BENCH_WASM").expect("set MICROCRAB_BENCH_WASM");
    let wasm = std::fs::read(&path).expect("read wasm");
    let engine = super::super::shared_engine();

    let t0 = std::time::Instant::now();
    let compiled = Component::new(engine, &wasm).expect("cold compile");
    let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = std::time::Instant::now();
    let serialized = compiled.serialize().expect("serialize");
    let ser_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = std::time::Instant::now();
    let _warm = deserialize_verified_component(engine, &serialized).expect("warm deserialize");
    let warm_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let reduction = (1.0 - warm_ms / cold_ms) * 100.0;
    println!(
        "AOT_BENCH path={path} wasm_bytes={} cwasm_bytes={} cold_ms={cold_ms:.2} serialize_ms={ser_ms:.2} warm_ms={warm_ms:.2} reduction_pct={reduction:.2}",
        wasm.len(),
        serialized.len()
    );
    assert!(
        reduction >= 80.0,
        "expected >= 80% AOT cold-reload reduction, got {reduction:.2}%"
    );
}
