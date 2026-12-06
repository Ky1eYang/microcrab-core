//! Rust process-execution auxiliary component for MicroCrab Coding and Universal.
//! Owns invocation-scoped `spawn` -> initial `wait-for-state` -> bounded prefix
//! capture -> short-completion `release` / `ProcessJob` handoff over `microcrab:host/process@0.2.0`.
//! Targets `wasm32-unknown-unknown` with ZERO WASI imports.

pub mod logic;

#[cfg(target_arch = "wasm32")]
mod component {
    wit_bindgen::generate!({
        path: "wit",
        world: "process",
        generate_all,
    });

    use crate::logic::{
        PostPrefixDecision, ProbeWaitDecision, ShortState, clamp_probe_timeout_ms,
        decide_post_prefix, decide_probe_wait, prefix_cap,
    };
    use exports::microcrab::process::runner::{
        Guest, JobHandoff, ObserveOptions, ProbeResult, ProcessError, RunOutcome, ShortResult,
        Stage,
    };
    use microcrab::host::process::{
        self, CaptureMode, ProcessHandle, ProcessSignal, ProcessSpec, ProcessState,
    };
    use microcrab::host::types::HostError;

    struct Component;

    fn err_at(stage: Stage, host: HostError) -> ProcessError {
        ProcessError { stage, host }
    }

    async fn read_prefix(
        handle: ProcessHandle,
        stderr: bool,
        final_bytes: usize,
        prefix_limit: usize,
    ) -> Result<(Vec<u8>, bool), ProcessError> {
        let stage = if stderr {
            Stage::ReadStderr
        } else {
            Stage::ReadStdout
        };
        let mut buf = Vec::new();
        loop {
            let max = prefix_limit.saturating_sub(buf.len());
            if max == 0 {
                return Ok((buf, false));
            }
            let max_u32 = u32::try_from(max).unwrap_or(u32::MAX);
            let chunk = if stderr {
                process::read_stderr(handle, max_u32).await
            } else {
                process::read_stdout(handle, max_u32).await
            }
            .map_err(|host| err_at(stage, host))?;
            match chunk {
                Some(bytes) => {
                    buf.extend_from_slice(&bytes);
                    if buf.len() > final_bytes {
                        return Ok((buf, false));
                    }
                }
                None => return Ok((buf, true)),
            }
        }
    }

    impl Guest for Component {
        fn ping(input: String) -> String {
            format!("pong:{input}")
        }

        async fn run(spec: ProcessSpec, options: ObserveOptions) -> Result<RunOutcome, ProcessError> {
            let is_private = matches!(spec.capture, CaptureMode::PrivateBytes);
            let handle = process::spawn(spec)
                .await
                .map_err(|host| err_at(Stage::Spawn, host))?;

            if is_private {
                return Ok(RunOutcome::Job(JobHandoff {
                    process: handle,
                    initial_stdout: Vec::new(),
                    initial_stderr: Vec::new(),
                    truncated: false,
                    include_initial: false,
                }));
            }

            let status = process::wait_for_state(handle, options.yield_ms)
                .await
                .map_err(|host| err_at(Stage::WaitForState, host))?;

            if matches!(status.state, ProcessState::Running) {
                return Ok(RunOutcome::Job(JobHandoff {
                    process: handle,
                    initial_stdout: Vec::new(),
                    initial_stderr: Vec::new(),
                    truncated: false,
                    include_initial: true,
                }));
            }

            let (final_bytes, prefix_limit) = prefix_cap(options.final_bytes, options.prefix_limit);
            let (initial_stdout, stdout_eof) =
                read_prefix(handle, false, final_bytes, prefix_limit).await?;
            let (initial_stderr, stderr_eof) =
                read_prefix(handle, true, final_bytes, prefix_limit).await?;

            let short_state = match status.state {
                ProcessState::Exited(exit) => ShortState::Exited(exit.code),
                ProcessState::Failed(msg) => ShortState::Failed(msg),
                ProcessState::Running => ShortState::Running,
            };

            match decide_post_prefix(
                short_state,
                options.allow_short_release,
                final_bytes,
                initial_stdout,
                stdout_eof,
                initial_stderr,
                stderr_eof,
            ) {
                PostPrefixDecision::ReleaseShort(short) => {
                    process::release(handle)
                        .await
                        .map_err(|host| err_at(Stage::Release, host))?;
                    Ok(RunOutcome::Final(ShortResult {
                        exit_code: short.exit_code,
                        failed_message: short.failed_message,
                        stdout: short.stdout,
                        stderr: short.stderr,
                    }))
                }
                PostPrefixDecision::HandoffJob {
                    initial_stdout,
                    initial_stderr,
                    truncated,
                    include_initial,
                } => Ok(RunOutcome::Job(JobHandoff {
                    process: handle,
                    initial_stdout,
                    initial_stderr,
                    truncated,
                    include_initial,
                })),
            }
        }

        async fn probe(spec: ProcessSpec, timeout_ms: u64) -> ProbeResult {
            let handle = match process::spawn(spec).await {
                Ok(h) => h,
                Err(host) => return ProbeResult::SpawnError(host),
            };
            let wait_ms = clamp_probe_timeout_ms(timeout_ms);
            match process::wait_for_state(handle, wait_ms).await {
                Ok(status) => {
                    let short_state = match status.state {
                        ProcessState::Exited(exit) => ShortState::Exited(exit.code),
                        ProcessState::Failed(msg) => ShortState::Failed(msg),
                        ProcessState::Running => ShortState::Running,
                    };
                    match decide_probe_wait(short_state) {
                        ProbeWaitDecision::ReleaseExited(code) => {
                            let _ = process::release(handle).await;
                            ProbeResult::Exited(code)
                        }
                        ProbeWaitDecision::ReleaseFailed(msg) => {
                            let _ = process::release(handle).await;
                            ProbeResult::Failed(msg)
                        }
                        ProbeWaitDecision::KillAndReleaseTimeout => {
                            if process::kill_tree(handle, true).await.is_err() {
                                let _ = process::signal(handle, ProcessSignal::Kill).await;
                            }
                            let _ = process::wait_for_state(handle, 500).await;
                            let _ = process::release(handle).await;
                            ProbeResult::TimedOut
                        }
                    }
                }
                Err(host) => {
                    if process::kill_tree(handle, true).await.is_err() {
                        let _ = process::signal(handle, ProcessSignal::Kill).await;
                    }
                    let _ = process::wait_for_state(handle, 500).await;
                    let _ = process::release(handle).await;
                    ProbeResult::Failed(host.message)
                }
            }
        }
    }

    export!(Component);
}
