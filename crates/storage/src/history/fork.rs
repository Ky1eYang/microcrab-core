//! Read-only resolution of a certified finished inter-Turn fork point.
//! Never mutates the source Journal selection or requires an idle source Session.
use crate::history::{RestorePoint, RuntimeJournalBackend, valid_hash};
use crate::ir::RuntimeStoragePort;
use microcrab_session::{Error, NavigationBoundary, Recover};
use std::collections::HashSet;
use std::sync::Arc;

/// Walk the source Session's selected `history_nodes` chain backwards without
/// mutating any selection state, returning the newest certified finished
/// inter-Turn checkpoint matching `matches_target`.
///
/// If `expected_checkpoint_id` is supplied, it must lie on the selected path
/// at or after the matched target checkpoint (so a forward-advancing live Turn
/// stays valid, while an Undo/branch change past it fails with a cursor conflict).
pub async fn inspect_turn_end_fork_point(
    storage: Arc<dyn RuntimeStoragePort>,
    owner: &str,
    session_id: &str,
    expected_checkpoint_id: Option<&str>,
    matches_target: impl Fn(&Recover) -> bool,
) -> Result<RestorePoint, Error> {
    if let Some(expected) = expected_checkpoint_id {
        valid_hash(expected)?;
    }
    let backend = RuntimeJournalBackend::new(storage, owner, session_id);
    let (_, selected) = backend.current_head().await?;
    let mut current = selected.ok_or_else(|| Error::protocol("journal has no committed head"))?;
    let mut seen = HashSet::new();
    let mut seen_expected = expected_checkpoint_id.is_none();
    loop {
        if !seen.insert(current) {
            return Err(Error::protocol("turn-end fork ancestry cycle"));
        }
        let point = backend.load_point(current).await?;
        if expected_checkpoint_id == Some(point.cursor.checkpoint_id.as_str()) {
            seen_expected = true;
        }
        let eligible = !matches!(
            point.checkpoint.navigation_boundary,
            Some(NavigationBoundary::Internal)
        ) && point.checkpoint.recover.continuation.is_none()
            && !point.checkpoint.recover.context.pending_epoch
            && !point
                .checkpoint
                .recover
                .state
                .executions
                .iter()
                .any(|task| task.status.is_pending());
        if eligible && matches_target(&point.checkpoint.recover) {
            if !seen_expected {
                return Err(Error::protocol("journal cursor conflict"));
            }
            return Ok(point);
        }
        let Some(parent_hex) = point.parent else {
            break;
        };
        current = RuntimeJournalBackend::parse_digest(&parent_hex)?;
    }
    if !seen_expected {
        return Err(Error::protocol("journal cursor conflict"));
    }
    Err(Error::config(
        "historical fork target is unavailable: no certified finished Turn checkpoint found",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::CreatorJournal;
    use crate::ir::MemoryStorageInstance;
    use microcrab_session::{
        Journal, Limits, SessionState,
        context::{ContentItem, Context},
        protocol::Response,
    };
    use serde_json::json;

    fn make_recover(context: &Context) -> Recover {
        let mut state = SessionState::new(Limits::default());
        state.epoch_id = context.epoch();
        Recover {
            state,
            context: context.snapshot().unwrap(),
            continuation: None,
            workspace: None,
            cache_report: None,
            agent: None,
            prompt_config: None,
        }
    }

    fn last_assistant_text(recover: &Recover) -> Option<String> {
        recover
            .context
            .items
            .iter()
            .rev()
            .find_map(|item| match item {
                ContentItem::Assistant { content, .. } => Some(content.clone()),
                _ => None,
            })
    }

    #[tokio::test]
    async fn inspect_turn_end_fork_point_resolves_earlier_turn_and_enforces_cursor() {
        let memory = MemoryStorageInstance::ephemeral_session("hist-fork").unwrap();
        let (journal, _) = CreatorJournal::open_memory(memory.clone(), "hist-fork".into(), false)
            .await
            .unwrap();

        let mut context =
            Context::new("sys".into(), vec![], Limits::default().max_context_bytes).unwrap();
        context.admit_user("turn 1", &json!({})).unwrap();
        context
            .append_response(&Response {
                content: "answer 1".into(),
                tool_calls: vec![],
                usage: Default::default(),
                provider_metadata: None,
            })
            .unwrap();
        journal
            .commit_boundary(make_recover(&context), NavigationBoundary::InterTurn)
            .await
            .unwrap();
        let turn1_cursor = journal.cursor().await.unwrap();

        // Advance with an ineligible internal checkpoint whose text matches turn 1
        // or a newer turn, then a newer finished turn 2, then a pending-epoch head.
        let mut internal_rec = make_recover(&context);
        internal_rec.context.pending_epoch = true;
        journal
            .commit_boundary(internal_rec, NavigationBoundary::Internal)
            .await
            .unwrap();

        context.admit_user("turn 2", &json!({})).unwrap();
        context
            .append_response(&Response {
                content: "answer 2".into(),
                tool_calls: vec![],
                usage: Default::default(),
                provider_metadata: None,
            })
            .unwrap();
        journal
            .commit_boundary(make_recover(&context), NavigationBoundary::InterTurn)
            .await
            .unwrap();
        let turn2_cursor = journal.cursor().await.unwrap();

        // Add an Internal checkpoint on top (simulating an in-flight newer turn).
        context.admit_user("turn 3 in flight", &json!({})).unwrap();
        journal
            .commit_boundary(make_recover(&context), NavigationBoundary::Internal)
            .await
            .unwrap();
        let latest_cursor = journal.cursor().await.unwrap();

        // Resolving Turn 1 while Turn 3 is in flight must return Turn 1's checkpoint
        // without mutating the source journal head.
        let point = inspect_turn_end_fork_point(
            memory.clone(),
            "ephemeral",
            "hist-fork",
            Some(&turn2_cursor.checkpoint_id),
            |rec| last_assistant_text(rec).as_deref() == Some("answer 1"),
        )
        .await
        .unwrap();
        assert_eq!(point.cursor.checkpoint_id, turn1_cursor.checkpoint_id);
        assert_eq!(
            journal.cursor().await.as_ref().map(|c| &c.checkpoint_id),
            Some(&latest_cursor.checkpoint_id)
        );

        // Passing an expected checkpoint that is NOT on the selected path (or is
        // before the target) must fail with "journal cursor conflict".
        let unknown_cp = "a".repeat(64);
        let conflict = inspect_turn_end_fork_point(
            memory.clone(),
            "ephemeral",
            "hist-fork",
            Some(&unknown_cp),
            |rec| last_assistant_text(rec).as_deref() == Some("answer 1"),
        )
        .await
        .unwrap_err();
        assert!(
            conflict
                .diagnostic_reason()
                .contains("journal cursor conflict"),
            "unexpected error: {}",
            conflict.diagnostic_reason()
        );

        // Target that only exists on an Internal checkpoint must be skipped/rejected.
        let internal_only = inspect_turn_end_fork_point(
            memory.clone(),
            "ephemeral",
            "hist-fork",
            None,
            |rec| {
                rec.context.items.iter().any(|item| matches!(
                    item,
                    ContentItem::User { parts, .. }
                        if parts.iter().any(|p| matches!(
                            p,
                            microcrab_protocol::InputPart::Text { text } if text == "turn 3 in flight"
                        ))
                ))
            },
        )
        .await
        .unwrap_err();
        assert!(
            internal_only
                .diagnostic_reason()
                .contains("historical fork target is unavailable"),
            "unexpected error: {}",
            internal_only.diagnostic_reason()
        );
    }

    #[tokio::test]
    async fn inspect_turn_end_fork_point_skips_continuation_and_pending_execution() {
        let memory = MemoryStorageInstance::ephemeral_session("hist-fork-skip").unwrap();
        let (journal, _) =
            CreatorJournal::open_memory(memory.clone(), "hist-fork-skip".into(), false)
                .await
                .unwrap();

        let mut context =
            Context::new("sys".into(), vec![], Limits::default().max_context_bytes).unwrap();
        context.admit_user("q1", &json!({})).unwrap();
        context
            .append_response(&Response {
                content: "settled".into(),
                tool_calls: vec![],
                usage: Default::default(),
                provider_metadata: None,
            })
            .unwrap();
        journal
            .commit_boundary(make_recover(&context), NavigationBoundary::InterTurn)
            .await
            .unwrap();
        let settled_cursor = journal.cursor().await.unwrap();

        // Continuation present -> ineligible even if marked InterTurn.
        let mut with_cont = make_recover(&context);
        with_cont.state.turn_id = Some(1);
        with_cont.continuation = Some(microcrab_session::RoundContinuation {
            next_round: 1,
            unattended_rounds: 0,
            usage: Default::default(),
            request_prepared: false,
            state_observation_pending: false,
            pending_slash: None,
            turn_tool_calls_executed: 0,
            turn_start_item_index: None,
        });
        // Use a different text or just verify it returns settled_cursor.
        with_cont.context.items.push(ContentItem::Assistant {
            content: "partial".into(),
            tool_calls: vec![],
            provider_metadata: None,
        });
        journal
            .commit_boundary(with_cont, NavigationBoundary::Internal)
            .await
            .unwrap();

        let err = inspect_turn_end_fork_point(
            memory.clone(),
            "ephemeral",
            "hist-fork-skip",
            None,
            |rec| last_assistant_text(rec).as_deref() == Some("partial"),
        )
        .await
        .unwrap_err();
        assert!(
            err.diagnostic_reason()
                .contains("historical fork target is unavailable")
        );

        // Pending execution present -> ineligible even if marked InterTurn.
        let mut with_pending_exec = make_recover(&context);
        with_pending_exec
            .context
            .items
            .push(ContentItem::Assistant {
                content: "pending-exec".into(),
                tool_calls: vec![],
                provider_metadata: None,
            });
        with_pending_exec.state.executions.push(
            microcrab_session::runtime::execution::ExecutionSnapshot {
                subject: Default::default(),
                execution_id: microcrab_session::execution::ExecutionId(1),
                session_id: "hist-fork-skip".into(),
                call_id: "c1".into(),
                tool: "bash".into(),
                agent: "a".into(),
                mode: None,
                status: microcrab_session::runtime::execution::ExecutionStatus::Running,
                delegate_child: None,
                capabilities: Default::default(),
                failure: None,
                diagnostic: None,
                output: None,
                started_at_unix_ms: None,
                elapsed_ms: None,
                delivery: None,
                result: None,
                arguments: None,
                invocation_result: None,
                output_availability: None,
                arguments_available: None,
                result_available: None,
                capture: None,
            },
        );
        journal
            .commit_boundary(with_pending_exec, NavigationBoundary::InterTurn)
            .await
            .unwrap();

        let err = inspect_turn_end_fork_point(
            memory.clone(),
            "ephemeral",
            "hist-fork-skip",
            None,
            |rec| last_assistant_text(rec).as_deref() == Some("pending-exec"),
        )
        .await
        .unwrap_err();
        assert!(
            err.diagnostic_reason()
                .contains("historical fork target is unavailable")
        );

        let point =
            inspect_turn_end_fork_point(memory, "ephemeral", "hist-fork-skip", None, |rec| {
                last_assistant_text(rec).as_deref() == Some("settled")
            })
            .await
            .unwrap();
        assert_eq!(point.cursor.checkpoint_id, settled_cursor.checkpoint_id);
    }
}
