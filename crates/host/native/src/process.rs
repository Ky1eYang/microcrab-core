//! Own the entire shell process tree. Windows enrolls a suspended child before
//! user code runs; POSIX uses a fresh process group. This is lifecycle control,
//! not containment against commands that deliberately escape OS process groups.

/// Record only native error facts: Display/source text can contain command paths.
/// Call at the failing operation, before cleanup can replace its public outcome.
pub(crate) fn native_failure(
    operation: &'static str,
    phase: &'static str,
    error: &std::io::Error,
    pid: Option<u32>,
) {
    tracing::error!(
        target: "microcrab_host_native::process",
        operation,
        phase,
        pid,
        error_kind = ?error.kind(),
        raw_os_error = error.raw_os_error(),
        "local native process operation failed"
    );
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{HostResourcePool, ProcessTree, spawn};

#[cfg(unix)]
use crate::resource_policy::{ResourceLimits, ResourceMonitor};
#[cfg(unix)]
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[cfg(unix)]
pub(crate) struct HostResourcePool {
    limits: ResourceLimits,
    active: AtomicUsize,
    monitor: Arc<ResourceMonitor>,
}

#[cfg(unix)]
impl HostResourcePool {
    pub(crate) fn new(limits: ResourceLimits, monitor: Arc<ResourceMonitor>) -> Self {
        Self {
            limits,
            active: AtomicUsize::new(0),
            monitor,
        }
    }
}

#[cfg(unix)]
pub(crate) struct ProcessTree {
    pid: u32,
    pool: Arc<HostResourcePool>,
    detach_descendants: bool,
}

#[cfg(unix)]
pub(crate) fn spawn(
    mut command: tokio::process::Command,
    pool: &Arc<HostResourcePool>,
    detach_descendants: bool,
) -> std::io::Result<(tokio::process::Child, ProcessTree)> {
    command.process_group(0);
    let active = pool.active.fetch_add(1, Ordering::AcqRel) + 1;
    let mem_cap = match (
        pool.limits.max_memory_bytes,
        pool.limits.per_process_memory_bytes,
    ) {
        (Some(agg), Some(per)) => Some((agg / active as u64).max(1).min(per)),
        (Some(agg), None) => Some((agg / active as u64).max(1)),
        (None, Some(per)) => Some(per),
        (None, None) => None,
    };
    let core_cap = pool.limits.max_logical_cores;
    if mem_cap.is_some() || core_cap.is_some() {
        // SAFETY: pre_exec runs in the forked child before exec and only calls async-signal-safe
        // libc setrlimit / sched_setaffinity with stack-allocated structs.
        unsafe {
            command.pre_exec(move || {
                if let Some(bytes) = mem_cap {
                    let limit = libc::rlimit {
                        rlim_cur: bytes as libc::rlim_t,
                        rlim_max: bytes as libc::rlim_t,
                    };
                    #[cfg(target_os = "linux")]
                    let resource = libc::RLIMIT_AS;
                    #[cfg(not(target_os = "linux"))]
                    let resource = libc::RLIMIT_DATA;
                    let _ = libc::setrlimit(resource, &limit);
                }
                #[cfg(target_os = "linux")]
                if let Some(cores) = core_cap {
                    let mut set: libc::cpu_set_t = std::mem::zeroed();
                    libc::CPU_ZERO(&mut set);
                    let count = cores.min(libc::CPU_SETSIZE as usize);
                    for cpu in 0..count {
                        libc::CPU_SET(cpu, &mut set);
                    }
                    let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
                }
                let _ = core_cap;
                Ok(())
            });
        }
    }
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            pool.active.fetch_sub(1, Ordering::AcqRel);
            pool.monitor.notify_released();
            native_failure("process.spawn", "spawn", &error, None);
            return Err(error);
        }
    };
    let id = match child.id() {
        Some(id) => id,
        None => {
            pool.active.fetch_sub(1, Ordering::AcqRel);
            pool.monitor.notify_released();
            return Err(std::io::Error::other("spawned shell has no process id"));
        }
    };
    Ok((
        child,
        ProcessTree {
            pid: id,
            pool: Arc::clone(pool),
            detach_descendants,
        },
    ))
}

#[cfg(unix)]
impl ProcessTree {
    pub(crate) fn terminate(&self) -> std::io::Result<()> {
        // SAFETY: the positive pid identifies the process group created by spawn;
        // negation addresses only that group and no Rust memory is accessed.
        if unsafe { libc::kill(-(self.pid as i32), libc::SIGKILL) } == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                native_failure(
                    "process.terminate",
                    "kill_process_group",
                    &error,
                    Some(self.pid),
                );
                return Err(error);
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for ProcessTree {
    fn drop(&mut self) {
        if !self.detach_descendants {
            let _ = self.terminate();
        }
        self.pool.active.fetch_sub(1, Ordering::AcqRel);
        self.pool.monitor.notify_released();
    }
}
