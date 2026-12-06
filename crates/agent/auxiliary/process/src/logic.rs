//! Pure state-transition decisions for `microcrab-process`.
//! Keeps the 64-byte combined short-result rule and exit/failure projections independent of WIT bindings.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortState {
    Running,
    Exited(Option<i32>),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortOutcome {
    pub exit_code: Option<i32>,
    pub failed_message: Option<String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostPrefixDecision {
    ReleaseShort(ShortOutcome),
    HandoffJob {
        initial_stdout: Vec<u8>,
        initial_stderr: Vec<u8>,
        truncated: bool,
        include_initial: bool,
    },
}

pub fn prefix_cap(final_bytes: u32, prefix_limit: u32) -> (usize, usize) {
    let final_bytes = final_bytes as usize;
    let prefix_limit = (prefix_limit as usize).max(final_bytes.saturating_add(1));
    (final_bytes, prefix_limit)
}

pub fn decide_post_prefix(
    state: ShortState,
    allow_short_release: bool,
    final_bytes: usize,
    stdout: Vec<u8>,
    stdout_eof: bool,
    stderr: Vec<u8>,
    stderr_eof: bool,
) -> PostPrefixDecision {
    if allow_short_release
        && stdout_eof
        && stderr_eof
        && stdout.len().saturating_add(stderr.len()) <= final_bytes
    {
        let (exit_code, failed_message) = match state {
            ShortState::Exited(code) => (code, None),
            ShortState::Failed(msg) => (None, Some(msg)),
            ShortState::Running => (None, None),
        };
        return PostPrefixDecision::ReleaseShort(ShortOutcome {
            exit_code,
            failed_message,
            stdout,
            stderr,
        });
    }
    PostPrefixDecision::HandoffJob {
        initial_stdout: stdout,
        initial_stderr: stderr,
        truncated: false,
        include_initial: true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeWaitDecision {
    ReleaseExited(Option<i32>),
    ReleaseFailed(String),
    KillAndReleaseTimeout,
}

pub fn clamp_probe_timeout_ms(timeout_ms: u64) -> u64 {
    timeout_ms.clamp(1, 60_000)
}

pub fn decide_probe_wait(state: ShortState) -> ProbeWaitDecision {
    match state {
        ShortState::Exited(code) => ProbeWaitDecision::ReleaseExited(code),
        ShortState::Failed(msg) => ProbeWaitDecision::ReleaseFailed(msg),
        ShortState::Running => ProbeWaitDecision::KillAndReleaseTimeout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_release_allows_exact_64_combined_bytes_when_both_streams_eof() {
        let out = vec![b'a'; 40];
        let err = vec![b'b'; 24];
        let (final_bytes, _) = prefix_cap(64, 65);
        assert_eq!(
            decide_post_prefix(ShortState::Exited(Some(0)), true, final_bytes, out.clone(), true, err.clone(), true),
            PostPrefixDecision::ReleaseShort(ShortOutcome {
                exit_code: Some(0),
                failed_message: None,
                stdout: out,
                stderr: err,
            })
        );
    }

    #[test]
    fn combined_65_bytes_or_non_eof_hands_off_process_job() {
        let (final_bytes, limit) = prefix_cap(64, 65);
        assert_eq!(limit, 65);

        let over = decide_post_prefix(
            ShortState::Exited(Some(0)),
            true,
            final_bytes,
            vec![b'a'; 40],
            true,
            vec![b'b'; 25],
            true,
        );
        assert!(matches!(over, PostPrefixDecision::HandoffJob { truncated: false, include_initial: true, .. }));

        let sentinel = decide_post_prefix(
            ShortState::Exited(Some(0)),
            true,
            final_bytes,
            vec![b'x'; 65],
            false,
            Vec::new(),
            true,
        );
        assert!(matches!(sentinel, PostPrefixDecision::HandoffJob { truncated: false, include_initial: true, .. }));
    }

    #[test]
    fn nonzero_and_failed_states_preserve_exit_or_error_for_agent_projection() {
        let (final_bytes, _) = prefix_cap(64, 65);
        assert_eq!(
            decide_post_prefix(ShortState::Exited(Some(17)), true, final_bytes, Vec::new(), true, b"e".to_vec(), true),
            PostPrefixDecision::ReleaseShort(ShortOutcome {
                exit_code: Some(17),
                failed_message: None,
                stdout: Vec::new(),
                stderr: b"e".to_vec(),
            })
        );
        assert_eq!(
            decide_post_prefix(ShortState::Failed("boom".into()), true, final_bytes, Vec::new(), true, Vec::new(), true),
            PostPrefixDecision::ReleaseShort(ShortOutcome {
                exit_code: None,
                failed_message: Some("boom".into()),
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        );
    }

    #[test]
    fn probe_decisions_bound_timeout_and_map_states() {
        assert_eq!(clamp_probe_timeout_ms(0), 1);
        assert_eq!(clamp_probe_timeout_ms(1500), 1500);
        assert_eq!(clamp_probe_timeout_ms(120_000), 60_000);
        assert_eq!(
            decide_probe_wait(ShortState::Exited(Some(0))),
            ProbeWaitDecision::ReleaseExited(Some(0))
        );
        assert_eq!(
            decide_probe_wait(ShortState::Failed("exec error".into())),
            ProbeWaitDecision::ReleaseFailed("exec error".into())
        );
        assert_eq!(
            decide_probe_wait(ShortState::Running),
            ProbeWaitDecision::KillAndReleaseTimeout
        );
    }
}
