//! OS-level process resource constraints and pressure-aware admission.
//! Replaces static process-count and cumulative byte quotas with configurable
//! CPU rate, logical core affinity, and memory ceilings (or unlimited mode).
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const DEFAULT_AGGREGATE_CPU_PERCENT: u32 = 200;
const DEFAULT_CAPTURE_RING_BYTES: usize = 4 * 1024 * 1024;
const MIN_DEFAULT_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const PRESSURE_SAMPLE_TTL: Duration = Duration::from_millis(250);

/// Configurable OS-enforced resource limits for processes spawned by `NativeHost`.
///
/// `None` on any field disables that specific OS constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Host-wide aggregate CPU cap expressed as single-core percentage
    /// (e.g. `Some(200)` = up to 2.0 logical cores combined across active process trees).
    pub max_cpu_percent: Option<u32>,
    /// Maximum logical cores exposed via CPU affinity mask.
    pub max_logical_cores: Option<usize>,
    /// Host-wide aggregate memory cap in bytes for active spawned process trees.
    pub max_memory_bytes: Option<u64>,
    /// Optional per-process-tree CPU cap (single-core percentage).
    pub per_process_cpu_percent: Option<u32>,
    /// Optional per-process-tree memory cap in bytes.
    pub per_process_memory_bytes: Option<u64>,
    /// Non-blocking rolling capture ring buffer budget per shell process.
    /// Exceeding this drops oldest captured lines (`truncated = true`) without failing the process.
    pub capture_ring_bytes: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_cpu_percent: Some(DEFAULT_AGGREGATE_CPU_PERCENT),
            max_logical_cores: None,
            max_memory_bytes: default_memory_limit_bytes(),
            per_process_cpu_percent: None,
            per_process_memory_bytes: None,
            capture_ring_bytes: DEFAULT_CAPTURE_RING_BYTES,
        }
    }
}

impl ResourceLimits {
    /// Disable all OS CPU, core affinity, and memory ceilings.
    pub fn unlimited() -> Self {
        Self {
            max_cpu_percent: None,
            max_logical_cores: None,
            max_memory_bytes: None,
            per_process_cpu_percent: None,
            per_process_memory_bytes: None,
            capture_ring_bytes: DEFAULT_CAPTURE_RING_BYTES,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_cpu_percent == Some(0) {
            return Err("max_cpu_percent must be positive when set");
        }
        if self.max_logical_cores == Some(0) {
            return Err("max_logical_cores must be positive when set");
        }
        if self.max_memory_bytes == Some(0) {
            return Err("max_memory_bytes must be positive when set");
        }
        if self.per_process_cpu_percent == Some(0) {
            return Err("per_process_cpu_percent must be positive when set");
        }
        if self.per_process_memory_bytes == Some(0) {
            return Err("per_process_memory_bytes must be positive when set");
        }
        if self.capture_ring_bytes == 0 {
            return Err("capture_ring_bytes must be positive");
        }
        Ok(())
    }

    pub fn is_unlimited(&self) -> bool {
        self.max_cpu_percent.is_none()
            && self.max_logical_cores.is_none()
            && self.max_memory_bytes.is_none()
            && self.per_process_cpu_percent.is_none()
            && self.per_process_memory_bytes.is_none()
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct MemorySnapshot {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[cfg(windows)]
pub(crate) fn system_memory() -> Option<MemorySnapshot> {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
    }
    let mut status = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    // SAFETY: `status.length` is set to the exact Win32 `MEMORYSTATUSEX` size
    // and the buffer is exclusively owned and writable on the stack.
    if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 || status.total_phys == 0 {
        return None;
    }
    Some(MemorySnapshot {
        total_bytes: status.total_phys,
        available_bytes: status.avail_phys,
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn system_memory() -> Option<MemorySnapshot> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb = None;
    let mut avail_kb = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    let total_bytes = total_kb?.saturating_mul(1024);
    let available_bytes = avail_kb.unwrap_or(total_kb? / 2).saturating_mul(1024);
    (total_bytes > 0).then_some(MemorySnapshot {
        total_bytes,
        available_bytes,
    })
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn system_memory() -> Option<MemorySnapshot> {
    None
}

fn default_memory_limit_bytes() -> Option<u64> {
    let mem = system_memory()?;
    let half = mem.total_bytes / 2;
    Some(if mem.total_bytes >= MIN_DEFAULT_MEMORY_BYTES * 2 {
        half.max(MIN_DEFAULT_MEMORY_BYTES)
    } else {
        half.max(256 * 1024 * 1024)
    })
}

struct CachedSample {
    captured_at: Instant,
    memory: Option<MemorySnapshot>,
}

/// Lightweight TTL-cached host pressure sampler for async admission backpressure.
pub(crate) struct ResourceMonitor {
    sample: Mutex<Option<CachedSample>>,
    released: Notify,
}

impl Default for ResourceMonitor {
    fn default() -> Self {
        Self {
            sample: Mutex::new(None),
            released: Notify::new(),
        }
    }
}

impl ResourceMonitor {
    pub(crate) fn notify_released(&self) {
        self.released.notify_waiters();
    }

    pub(crate) fn memory_snapshot(&self) -> Option<MemorySnapshot> {
        let mut guard = self.sample.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(cached) = guard.as_ref()
            && now.duration_since(cached.captured_at) < PRESSURE_SAMPLE_TTL
        {
            return cached.memory;
        }
        let memory = system_memory();
        *guard = Some(CachedSample {
            captured_at: now,
            memory,
        });
        memory
    }

    /// Returns true if system available physical memory is critically low while
    /// a memory ceiling is configured (below 5% free RAM and below 64 MiB).
    pub(crate) fn system_memory_pressured(&self, limits: &ResourceLimits) -> bool {
        let Some(_cap) = limits.max_memory_bytes else {
            return false;
        };
        let Some(mem) = self.memory_snapshot() else {
            return false;
        };
        mem.available_bytes < (mem.total_bytes / 20).min(64 * 1024 * 1024)
    }

    pub(crate) async fn wait_pressure_backoff(&self) {
        tokio::select! {
            _ = self.released.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}
