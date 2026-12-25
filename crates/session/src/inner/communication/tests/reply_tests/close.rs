use super::*;
use crate::state::communication::{AgentId, reply::close_bound_dialogue};
use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn live_close_is_bound_idempotent_and_independent_from_turn_liveness() {
    let model = Arc::new(Script::default());
    let session = with_memory(model.clone(), MemoryJournal::new());
    prepare(&session).await;
    let (first, empty) = enqueue(&session, "empty").await;
    let (second, partial) = enqueue(&session, "partial").await;
    assert!(
        session
            .close_bound_dialogue(&empty)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        session.state().communication.unwrap().inbox.pending.len(),
        2
    );
    assert!(session.state().active_external_dialogues.is_empty());
    model.batch(vec![call(
        "progress",
        &second.dialogue_id,
        "progress",
        false,
    )]);
    model.timeout();
    assert!(matches!(
        session.resume().await,
        Err(Error::ProviderTimeout)
    ));
    assert!(session.retry_ready());
    for key in [&empty, &partial] {
        let open = record(&session, key).await;
        assert!(open.terminal().is_none() && !open.is_no_reply());
    }
    let mut closers = tokio::task::JoinSet::new();
    for _ in 0..100 {
        let session = session.clone();
        let key = empty.clone();
        closers.spawn(async move { session.close_bound_dialogue(&key).await });
    }
    let winner = closers
        .join_next()
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(winner.is_no_reply());
    assert_eq!(winner.revision(), 1);
    while let Some(result) = closers.join_next().await {
        assert!(result.unwrap().unwrap().unwrap() == winner);
    }
    assert!(record(&session, &partial).await.terminal().is_none());
    for entry in session.state().active_external_dialogues {
        assert_eq!(entry.finalized, entry.alias == first.dialogue_id);
    }
    assert!(session.retry_ready());
    model.batch(vec![call("late", &first.dialogue_id, "late", false)]);
    model.batch(vec![]);
    session.resume().await.unwrap();
    assert!(record(&session, &empty).await == winner);
    assert!(record(&session, &partial).await.terminal().is_none());
    let done = session
        .close_bound_dialogue(&partial)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.revision(), 2);
    assert_eq!(done.chunks()[0].message(), "progress");
    assert_eq!(
        done.terminal().unwrap().reason(),
        DialogueTerminalReason::Completed
    );
    assert!(!done.is_no_reply());
    assert!(
        session
            .close_bound_dialogue(&partial)
            .await
            .unwrap()
            .unwrap()
            == done
    );
    assert!(model.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn closing_under_owner_authority_does_not_wait_for_an_append_requesting_it() {
    let model = Arc::new(Script::default());
    let entered = Arc::new(tokio::sync::Semaphore::new(0));
    let adapter = Arc::new(Adapter {
        before_guard: Some(entered.clone()),
        ..Default::default()
    });
    let authority = adapter.authority.clone().lock_owned().await;
    let session = with_adapter(model.clone(), MemoryJournal::new(), adapter.clone())
        .dialogue_reply_store_with(|id| Ok(Arc::new(MemoryDialogueReplies::new(id.clone()))))
        .build()
        .unwrap();
    prepare(&session).await;
    let (receipt, key) = enqueue(&session, "pending-append").await;
    model.batch(vec![call(
        "append",
        &receipt.dialogue_id,
        "too late",
        false,
    )]);
    model.batch(vec![]);
    let running = session.clone();
    let turn = tokio::spawn(async move { running.resume().await });
    tokio::time::timeout(Duration::from_secs(3), entered.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    let winner = tokio::time::timeout(Duration::from_secs(3), session.close_bound_dialogue(&key))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(winner.is_no_reply());
    drop(authority);
    turn.await.unwrap().unwrap();
    assert!(adapter.error.lock().unwrap().is_some());
    assert!(record(&session, &key).await == winner);
}

#[derive(Clone, Copy)]
enum Race {
    LostAck,
    Uncommitted,
    Cancelled,
    Interrupted,
    Append,
}
struct RacingStore {
    memory: MemoryDialogueReplies,
    race: Race,
    attempts: AtomicUsize,
}
#[async_trait::async_trait]
impl DialogueReplyStore for RacingStore {
    async fn load(
        &self,
        agent: &AgentId,
        key: &DialogueAdmissionKey,
    ) -> Result<Option<DurableDialogueReply>, Error> {
        self.memory.load(agent, key).await
    }
    async fn apply(&self, mutation: DialogueReplyMutation) -> Result<ReplyWrite, Error> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let DialogueReplyMutation::Settle {
            binding,
            expected_revision,
            ..
        } = mutation.clone()
        else {
            panic!("close must only settle");
        };
        let competing = match self.race {
            Race::LostAck => mutation,
            Race::Uncommitted => return Err(Error::ExecutionInterrupted),
            Race::Cancelled | Race::Interrupted => DialogueReplyMutation::Settle {
                binding,
                expected_revision,
                at_ms: 9,
                reason: if matches!(self.race, Race::Cancelled) {
                    DialogueTerminalReason::Cancelled
                } else {
                    DialogueTerminalReason::Interrupted
                },
            },
            Race::Append => DialogueReplyMutation::Append {
                binding,
                expected_revision,
                effect_id: uuid::Uuid::new_v4(),
                message: "winner".into(),
                is_final: false,
                at_ms: 9,
            },
        };
        self.memory.apply(competing).await?;
        Err(Error::ExecutionInterrupted)
    }
}

#[tokio::test]
async fn dormant_settlement_observes_competing_terminal_once_or_reports_uncertainty() {
    let model = Arc::new(Script::default());
    let session = with_memory(model.clone(), MemoryJournal::new());
    prepare(&session).await;
    let (_, key) = enqueue(&session, "op").await;
    model.timeout();
    assert!(matches!(
        session.resume().await,
        Err(Error::ProviderTimeout)
    ));
    let open = record(&session, &key).await;
    let binding = open.binding();
    let agent = binding.agent_id();
    for partial in [false, true] {
        for race in [
            Race::LostAck,
            Race::Uncommitted,
            Race::Cancelled,
            Race::Interrupted,
            Race::Append,
        ] {
            let store = RacingStore {
                memory: MemoryDialogueReplies::new(agent.clone()),
                race,
                attempts: AtomicUsize::new(0),
            };
            assert!(
                close_bound_dialogue(&store, agent, &key)
                    .await
                    .unwrap()
                    .is_none()
            );
            store
                .memory
                .apply(DialogueReplyMutation::Open {
                    binding: binding.clone(),
                })
                .await
                .unwrap();
            if partial {
                store
                    .memory
                    .apply(DialogueReplyMutation::Append {
                        binding: binding.clone(),
                        expected_revision: 0,
                        effect_id: uuid::Uuid::new_v4(),
                        message: "partial".into(),
                        is_final: false,
                        at_ms: 5,
                    })
                    .await
                    .unwrap();
            }
            let result = close_bound_dialogue(&store, agent, &key).await;
            let saved = store.load(agent, &key).await.unwrap().unwrap();
            assert_eq!(store.attempts.load(Ordering::SeqCst), 1);
            let reason = match race {
                Race::Uncommitted | Race::Append => {
                    let diagnostic = result.err().unwrap().tool_diagnostic();
                    assert_eq!(
                        diagnostic.effects,
                        crate::observation::diagnostics::EffectKnowledge::MayHaveOccurred
                    );
                    assert_eq!(diagnostic.retryable, Some(false));
                    assert!(saved.terminal().is_none());
                    assert_eq!(
                        saved.chunks().len(),
                        usize::from(partial) + usize::from(matches!(race, Race::Append))
                    );
                    continue;
                }
                Race::Cancelled => DialogueTerminalReason::Cancelled,
                Race::Interrupted => DialogueTerminalReason::Interrupted,
                Race::LostAck => DialogueTerminalReason::Completed,
            };
            assert!(result.unwrap().unwrap() == saved);
            assert_eq!(saved.terminal().unwrap().reason(), reason);
            assert_eq!(
                saved.is_no_reply(),
                !partial && reason == DialogueTerminalReason::Completed
            );
            assert_eq!(saved.revision(), 1 + u64::from(partial));
            if partial {
                assert_eq!(saved.chunks()[0].message(), "partial");
            }
            assert!(
                close_bound_dialogue(&store, agent, &key)
                    .await
                    .unwrap()
                    .unwrap()
                    == saved
            );
            assert_eq!(store.attempts.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn live_close_waits_for_the_final_append_and_shares_the_turn_terminal() {
    let model = Arc::new(Script::default());
    let slot = Arc::new(Mutex::new(None));
    let put = slot.clone();
    let session = session_builder(model.clone(), MemoryJournal::new())
        .dialogue_reply_store_with(move |id| {
            let store = Arc::new(GatedStore {
                memory: MemoryDialogueReplies::new(id.clone()),
                enter: tokio::sync::Semaphore::new(0),
                permit: tokio::sync::Semaphore::new(0),
            });
            *put.lock().unwrap() = Some(store.clone());
            Ok(store)
        })
        .build()
        .unwrap();
    let store = slot.lock().unwrap().take().unwrap();
    prepare(&session).await;
    let (receipt, key) = enqueue(&session, "op").await;
    model.batch(vec![call("final", &receipt.dialogue_id, "accepted", true)]);
    model.batch(vec![]);
    let runner = session.clone();
    let turn = tokio::spawn(async move { runner.resume().await });
    tokio::time::timeout(Duration::from_secs(3), store.enter.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    let pending = session.close_bound_dialogue(&key);
    tokio::pin!(pending);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut pending)
            .await
            .is_err()
    );
    store.permit.add_permits(1);
    let winner = pending.await.unwrap().unwrap();
    turn.await.unwrap().unwrap();
    assert!(record(&session, &key).await == winner);
    assert_eq!(winner.revision(), 2);
    assert_eq!(winner.chunks()[0].message(), "accepted");
    assert!(!winner.is_no_reply());
    assert_eq!(
        winner.terminal().unwrap().reason(),
        DialogueTerminalReason::Completed
    );
}
