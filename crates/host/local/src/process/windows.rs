//! Kill-on-close Windows Job owned by one supervisor; handles never inherit.
//! Enforces configurable aggregate/per-process CPU rate, logical core affinity,
//! and Job memory limits across active spawned process trees.

use super::native_failure;
use crate::resource_policy::{ResourceLimits, ResourceMonitor};
use std::{
    io,
    mem::size_of,
    ptr::null,
    sync::{Arc, Mutex, Weak},
    time::Instant,
};
use tokio::process::{Child, Command};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
            JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_AFFINITY,
            JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
            JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectCpuRateControlInformation,
            JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
            TerminateJobObject,
        },
        Threading::{
            CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED, OpenThread,
            ResumeThread, THREAD_SUSPEND_RESUME,
        },
    },
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn GetProcessAffinityMask(
        process: HANDLE,
        process_affinity_mask: *mut usize,
        system_affinity_mask: *mut usize,
    ) -> i32;
}

// An owned kernel handle is a value. Integer storage permits moving ownership
// between executor threads without claiming a borrowed pointer is thread-safe.
pub(crate) struct OwnedHandle(usize);
impl OwnedHandle {
    fn new(raw: HANDLE) -> io::Result<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw as usize))
        }
    }
    fn raw(&self) -> HANDLE {
        self.0 as HANDLE
    }
}
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this non-inherited handle has exactly one owner and closes once.
        if unsafe { CloseHandle(self.raw()) } == 0 {
            native_failure(
                "process.cleanup",
                "close_handle",
                &io::Error::last_os_error(),
                None,
            );
        }
    }
}

fn current_affinity_mask() -> usize {
    let mut process_mask: usize = 0;
    let mut system_mask: usize = 0;
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the current process,
    // and both mask pointers point to initialized stack storage.
    if unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut process_mask, &mut system_mask) }
        != 0
        && process_mask != 0
    {
        return process_mask;
    }
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(usize::BITS as usize);
    if cores >= usize::BITS as usize {
        usize::MAX
    } else {
        (1usize << cores) - 1
    }
}

fn select_lowest_cores(mask: usize, count: usize) -> usize {
    if count == 0 || mask == 0 {
        return mask;
    }
    let mut selected = 0usize;
    let mut remaining = count;
    for bit in 0..(usize::BITS as usize) {
        let candidate = 1usize << bit;
        if mask & candidate != 0 {
            selected |= candidate;
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
    }
    if selected == 0 { mask } else { selected }
}

fn apply_job_limits(
    job: HANDLE,
    effective_cpu_percent: Option<u32>,
    effective_memory_bytes: Option<u64>,
    affinity_mask: Option<usize>,
) -> io::Result<()> {
    let mut extended = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    extended.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(mask) = affinity_mask {
        extended.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_AFFINITY;
        extended.BasicLimitInformation.Affinity = mask;
    }
    if let Some(bytes) = effective_memory_bytes {
        let capped = usize::try_from(bytes).unwrap_or(usize::MAX).max(1);
        extended.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        extended.JobMemoryLimit = capped;
    }
    // SAFETY: `extended` is fully initialized and matches JobObjectExtendedLimitInformation.
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&extended as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        let error = io::Error::last_os_error();
        native_failure("process.spawn", "set_job_limits", &error, None);
        return Err(error);
    }

    if let Some(cpu_percent) = effective_cpu_percent {
        let logical_cores = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(1)
            .max(1);
        // Win32 CpuRate is always scaled across total system logical processors
        // (1..=10000 => 0.01%..=100% system), independent of affinity masks.
        let rate = ((u64::from(cpu_percent) * 100) / logical_cores).clamp(1, 10_000) as u32;
        let cpu_info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 { CpuRate: rate },
        };
        // SAFETY: `cpu_info` is initialized with the exact Win32 CPU rate control layout.
        if unsafe {
            SetInformationJobObject(
                job,
                JobObjectCpuRateControlInformation,
                (&cpu_info as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            )
        } == 0
        {
            let error = io::Error::last_os_error();
            native_failure("process.spawn", "set_job_cpu_rate", &error, None);
            return Err(error);
        }
    }
    Ok(())
}

/// Coordinates host-wide aggregate OS limits across active per-tree Job Objects.
pub(crate) struct HostResourcePool {
    limits: ResourceLimits,
    affinity_mask: Option<usize>,
    active: Mutex<Vec<Weak<OwnedHandle>>>,
    monitor: Arc<ResourceMonitor>,
}

impl HostResourcePool {
    pub(crate) fn new(limits: ResourceLimits, monitor: Arc<ResourceMonitor>) -> Self {
        let base_mask = current_affinity_mask();
        let affinity_mask = limits
            .max_logical_cores
            .map(|cores| select_lowest_cores(base_mask, cores));
        Self {
            limits,
            affinity_mask,
            active: Mutex::new(Vec::new()),
            monitor,
        }
    }

    pub(crate) fn effective_budgets(&self, active_count: usize) -> (Option<u32>, Option<u64>) {
        let count = active_count.max(1);
        let cpu = match (
            self.limits.max_cpu_percent,
            self.limits.per_process_cpu_percent,
        ) {
            (Some(agg), Some(per)) => Some((agg / count as u32).max(1).min(per)),
            (Some(agg), None) => Some((agg / count as u32).max(1)),
            (None, Some(per)) => Some(per),
            (None, None) => None,
        };
        let memory = match (
            self.limits.max_memory_bytes,
            self.limits.per_process_memory_bytes,
        ) {
            (Some(agg), Some(per)) => Some((agg / count as u64).max(1).min(per)),
            (Some(agg), None) => Some((agg / count as u64).max(1)),
            (None, Some(per)) => Some(per),
            (None, None) => None,
        };
        (cpu, memory)
    }

    fn register_and_rebalance(&self, job: &Arc<OwnedHandle>) -> io::Result<()> {
        let live: Vec<Arc<OwnedHandle>> = {
            let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
            active.retain(|weak| weak.strong_count() > 0);
            active.push(Arc::downgrade(job));
            active.iter().filter_map(Weak::upgrade).collect()
        };
        let (cpu, memory) = self.effective_budgets(live.len());
        for handle in live {
            if Arc::ptr_eq(&handle, job) {
                apply_job_limits(handle.raw(), cpu, memory, self.affinity_mask)?;
            } else {
                // Rebalancing existing siblings is best-effort if one is terminating concurrently.
                let _ = apply_job_limits(handle.raw(), cpu, memory, self.affinity_mask);
            }
        }
        Ok(())
    }

    fn unregister_and_rebalance(&self) {
        let live: Vec<Arc<OwnedHandle>> = {
            let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
            active.retain(|weak| weak.strong_count() > 0);
            active.iter().filter_map(Weak::upgrade).collect()
        };
        let (cpu, memory) = self.effective_budgets(live.len());
        for handle in live {
            let _ = apply_job_limits(handle.raw(), cpu, memory, self.affinity_mask);
        }
        self.monitor.notify_released();
    }
}

pub(crate) struct ProcessTree {
    job: Option<Arc<OwnedHandle>>,
    pid: Option<u32>,
    pool: Arc<HostResourcePool>,
    enrolled_in_pool: bool,
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        // Release our strong reference to the Job handle first, then rebalance siblings.
        self.job.take();
        if self.enrolled_in_pool {
            self.pool.unregister_and_rebalance();
        }
    }
}

impl ProcessTree {
    pub(crate) fn terminate(&self) -> io::Result<()> {
        let Some(job) = self.job.as_ref() else {
            return Ok(());
        };
        // SAFETY: the Job handle is valid for the entire call and remains owned.
        if unsafe { TerminateJobObject(job.raw(), 1) } == 0 {
            let error = io::Error::last_os_error();
            native_failure("process.terminate", "terminate_job", &error, self.pid);
            return Err(error);
        }
        Ok(())
    }

    /// Termination is asynchronous in Windows. Do not release admission until
    /// accounting confirms the enrolled tree is empty, or report cleanup failure.
    pub(crate) async fn wait_empty(&self) -> io::Result<()> {
        let Some(job) = self.job.as_ref() else {
            return Ok(());
        };
        let started = Instant::now();
        let mut last_active_processes = None;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                // SAFETY: this valid Job owns the queried processes; the writable
                // initialized buffer exactly matches the selected information class.
                if unsafe {
                    QueryInformationJobObject(
                        job.raw(),
                        JobObjectBasicAccountingInformation,
                        (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                        size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                        std::ptr::null_mut(),
                    )
                } == 0
                {
                    let error = io::Error::last_os_error();
                    native_failure("process.cleanup", "query_job_accounting", &error, self.pid);
                    return Err(error);
                }
                last_active_processes = Some(accounting.ActiveProcesses);
                if accounting.ActiveProcesses == 0 {
                    return Ok(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| {
            tracing::error!(
                operation = "process.cleanup", phase = "wait_job_empty", pid = self.pid,
                error_kind = ?io::ErrorKind::TimedOut,
                timeout_ms = 2000_u64, elapsed_ms = started.elapsed().as_millis() as u64,
                last_active_processes,
                "local Windows job cleanup timed out"
            );
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows shell Job did not become empty after termination",
            )
        })?
    }
}

pub(crate) fn spawn(
    mut command: Command,
    pool: &Arc<HostResourcePool>,
    detach_descendants: bool,
) -> io::Result<(Child, ProcessTree)> {
    if detach_descendants {
        command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        let child = command.spawn().inspect_err(|error| {
            native_failure("process.spawn", "spawn_detached", error, None);
        })?;
        let pid = child.id();
        return Ok((
            child,
            ProcessTree {
                job: None,
                pid,
                pool: Arc::clone(pool),
                enrolled_in_pool: false,
            },
        ));
    }
    // SAFETY: null security attributes and name create a private non-inherited Job.
    let job = Arc::new(
        OwnedHandle::new(unsafe { CreateJobObjectW(null(), null()) }).inspect_err(|error| {
            native_failure("process.spawn", "create_job", error, None);
        })?,
    );
    pool.register_and_rebalance(&job)?;
    command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            native_failure("process.spawn", "spawn_suspended", &error, None);
            drop(job);
            pool.unregister_and_rebalance();
            return Err(error);
        }
    };
    let setup = (|| {
        let process = child
            .raw_handle()
            .ok_or_else(|| io::Error::other("spawned shell has no process handle"))?;
        // SAFETY: the child still owns the valid process handle and has not run.
        if unsafe { AssignProcessToJobObject(job.raw(), process as HANDLE) } == 0 {
            let error = io::Error::last_os_error();
            native_failure("process.spawn", "assign_job", &error, child.id());
            return Err(error);
        }
        let thread = primary_thread(
            child
                .id()
                .ok_or_else(|| io::Error::other("spawned shell has no pid"))?,
        )?;
        // SAFETY: this is the suspended child's sole initial thread; the owned
        // handle has resume permission and cannot close during this call.
        let previous = unsafe { ResumeThread(thread.raw()) };
        if previous == u32::MAX {
            let error = io::Error::last_os_error();
            native_failure("process.spawn", "resume_thread", &error, child.id());
            return Err(error);
        }
        if previous != 1 {
            tracing::error!(
                operation = "process.spawn",
                phase = "resume_thread_count",
                pid = child.id(),
                previous_suspend_count = previous,
                "local suspended child thread count was unexpected"
            );
            return Err(io::Error::other(
                "unexpected initial thread suspension count",
            ));
        }
        Ok(())
    })();
    if let Err(error) = setup {
        if let Err(kill_error) = child.start_kill() {
            native_failure(
                "process.cleanup",
                "setup_start_kill",
                &kill_error,
                child.id(),
            );
        }
        drop(job);
        pool.unregister_and_rebalance();
        return Err(error);
    }
    let pid = child.id();
    Ok((
        child,
        ProcessTree {
            job: Some(job),
            pid,
            pool: Arc::clone(pool),
            enrolled_in_pool: true,
        },
    ))
}

fn primary_thread(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the snapshot owns system thread metadata; no pointers are borrowed.
    let snapshot = OwnedHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) })
        .inspect_err(|error| {
            native_failure("process.spawn", "snapshot_threads", error, Some(pid));
        })?;
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut found = None;
    let mut phase = "thread_first";
    // SAFETY: entry is initialized with the required layout and size.
    let mut available = unsafe { Thread32First(snapshot.raw(), &mut entry) };
    loop {
        if available == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                native_failure("process.spawn", phase, &error, Some(pid));
                return Err(error);
            }
            break;
        }
        if entry.th32OwnerProcessID == pid {
            if found.is_some() {
                let error = io::Error::other("suspended child unexpectedly has multiple threads");
                native_failure(
                    "process.spawn",
                    "multiple_primary_threads",
                    &error,
                    Some(pid),
                );
                return Err(error);
            }
            found = Some(entry.th32ThreadID);
        }
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        phase = "thread_next";
        // SAFETY: snapshot and correctly sized writable entry remain valid.
        available = unsafe { Thread32Next(snapshot.raw(), &mut entry) };
    }
    let id = found.ok_or_else(|| {
        let error = io::Error::other("suspended child thread not found");
        native_failure("process.spawn", "primary_thread_missing", &error, Some(pid));
        error
    })?;
    // SAFETY: the thread id belongs to the suspended child; the returned handle
    // is private and requests only the permission needed to resume that thread.
    OwnedHandle::new(unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, id) }).inspect_err(|error| {
        native_failure("process.spawn", "open_primary_thread", error, Some(pid));
    })
}
