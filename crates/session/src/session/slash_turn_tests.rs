use crate::context::{Content, ContentItem};
use crate::runtime::journal::{Journal, MemoryJournal, Recover};
use crate::runtime::tool::DenyAll;
use crate::runtime::{Runtime, TurnStopReason};
use crate::{
    Client, Error, ResolvedSlashDirective, Session, SlashInvocation, SlashTurnDirective,
    TurnContextVisibility,
};
use microcrab_auditor::{Auditor, VariableView};
use microcrab_protocol::{ImageSource, InputPart, Response, SessionInput, Usage};
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

async fn recv_within<T: Clone>(
    rx: &mut tokio::sync::broadcast::Receiver<T>,
) -> Result<T, tokio::sync::broadcast::error::RecvError> {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("timed out waiting for channel event")
}

struct RecordingClient {
    calls: AtomicUsize,
    fail_once: AtomicBool,
    seen_requests: Mutex<Vec<Content>>,
    replies: Mutex<Vec<String>>,
}

impl RecordingClient {
    fn new(replies: Vec<&str>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            fail_once: AtomicBool::new(false),
            seen_requests: Mutex::new(Vec::new()),
            replies: Mutex::new(replies.into_iter().rev().map(str::to_owned).collect()),
        }
    }
}

#[async_trait::async_trait]
impl Client for RecordingClient {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_requests.lock().unwrap().push(content.clone());
        if self.fail_once.swap(false, Ordering::SeqCst) {
            return Err(microcrab_generate_transport::Error::Transport);
        }
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| "llm-ok".into());
        Ok(Response {
            provider_metadata: None,
            content: reply,
            tool_calls: vec![],
            usage: Usage {
                input_tokens: Some(10),
                output_tokens: Some(5),
                total_tokens: Some(15),
                samples: 1,
                ..Usage::default()
            },
        })
    }
}

#[derive(Default)]
struct RecordingJournal {
    inner: MemoryJournal,
    commits: Mutex<Vec<Recover>>,
}

#[async_trait::async_trait]
impl Journal for RecordingJournal {
    async fn commit(&self, recover: Recover) -> Result<(), Error> {
        self.commits.lock().unwrap().push(recover.clone());
        self.inner.commit(recover).await
    }

    async fn recovered(&self, recover: Recover) -> Result<(), Error> {
        self.inner.recovered(recover).await
    }
}

#[tokio::test]
async fn slash_settle_ephemeral_zero_llm_and_isolated() {
    let client = Arc::new(RecordingClient::new(vec!["first-reply", "second-reply"]));
    let journal = Arc::new(RecordingJournal::default());
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .journal_arc(journal.clone())
        .build()
        .unwrap();
    let mut turns = session.subscribe_turns();

    let first = session.submit("hello").await.unwrap();
    assert_eq!(first.content, "first-reply");
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    let _ = recv_within(&mut turns).await.unwrap();

    let snap_before = session.context_snapshot().unwrap();
    let msgs_before = session.messages();

    let ephemeral = session
        .execute_slash_directive(
            "status",
            "",
            SlashTurnDirective::SettleDirect {
                output: "status: idle-secret-banner".into(),
                visibility: TurnContextVisibility::Ephemeral,
                rejected: false,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ephemeral.rounds, 0);
    assert_eq!(ephemeral.stop_reason, TurnStopReason::DirectSlash);
    let settlement = ephemeral.slash.as_ref().unwrap();
    assert_eq!(settlement.turn_id, 2);
    assert_eq!(settlement.llm_calls, 0);
    assert_eq!(settlement.tokens_used, 0);
    assert_eq!(settlement.visibility, TurnContextVisibility::Ephemeral);
    assert!(!settlement.rejected);
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);

    let completed = recv_within(&mut turns).await.unwrap();
    assert_eq!(completed.turn, 2);
    assert_eq!(completed.outcome.stop_reason, TurnStopReason::DirectSlash);

    let rejected = session
        .execute_slash_directive(
            "goal",
            "bad",
            SlashTurnDirective::SettleDirect {
                output: "invalid goal syntax".into(),
                visibility: TurnContextVisibility::Ephemeral,
                rejected: true,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.stop_reason, TurnStopReason::DirectSlashRejected);
    assert_eq!(rejected.slash.as_ref().unwrap().turn_id, 3);
    assert!(rejected.slash.as_ref().unwrap().rejected);
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    let _ = recv_within(&mut turns).await.unwrap();

    // Context items and prefix remain byte-for-byte untouched.
    assert_eq!(session.messages(), msgs_before);
    assert_eq!(session.context_snapshot().unwrap().items, snap_before.items);

    let second = session.submit("next question").await.unwrap();
    assert_eq!(second.content, "second-reply");
    assert_eq!(client.calls.load(Ordering::SeqCst), 2);
    let seen = client.seen_requests.lock().unwrap();
    let encoded = serde_json::to_string(&seen[1]).unwrap();
    assert!(!encoded.contains("idle-secret-banner"));
    assert!(!encoded.contains("invalid goal syntax"));
}

#[tokio::test]
async fn slash_settle_ephemeral_preserves_pending_retry_continuation() {
    let client = Arc::new(RecordingClient::new(vec!["recovered-reply", "next-reply"]));
    client.fail_once.store(true, Ordering::SeqCst);
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();
    let mut turns = session.subscribe_turns();

    let err = session.submit("fail first").await.unwrap_err();
    assert!(matches!(err, Error::Transport), "{err:?}");

    let status = session
        .execute_slash_directive(
            "status",
            "",
            SlashTurnDirective::SettleDirect {
                output: "retry pending".into(),
                visibility: TurnContextVisibility::Ephemeral,
                rejected: false,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(status.slash.as_ref().unwrap().turn_id, 2);
    assert_eq!(recv_within(&mut turns).await.unwrap().turn, 2);
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);

    // Retry must still succeed and report its original Turn ID (1) without colliding with 2!
    let mut stream = session.retry_stream().await.unwrap();
    let mut outcome = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(10), stream.recv())
        .await
        .expect("timed out waiting for stream event")
    {
        if let crate::SessionEvent::Finished { outcome: done } = ev.unwrap() {
            outcome = Some(done);
        }
    }
    assert_eq!(outcome.unwrap().content, "recovered-reply");
    assert_eq!(recv_within(&mut turns).await.unwrap().turn, 1);
    assert_eq!(client.calls.load(Ordering::SeqCst), 2);

    // Next normal submit allocates monotonic Turn ID 3.
    let next = session.submit("after retry").await.unwrap();
    assert_eq!(next.content, "next-reply");
    assert_eq!(recv_within(&mut turns).await.unwrap().turn, 3);
}

#[tokio::test]
async fn slash_settle_recorded_visible_to_next_turn_and_compact_and_recovery() {
    let client = Arc::new(RecordingClient::new(vec!["saw-recorded-note"]));
    let journal = Arc::new(RecordingJournal::default());
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .journal_arc(journal.clone())
        .build()
        .unwrap();

    let recorded = session
        .execute_slash_directive(
            "note",
            "remember X",
            SlashTurnDirective::SettleDirect {
                output: "Noted: remember X".into(),
                visibility: TurnContextVisibility::Recorded,
                rejected: false,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(recorded.rounds, 0);
    assert_eq!(recorded.stop_reason, TurnStopReason::DirectSlash);
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);

    let msgs = session.messages();
    assert!(msgs.iter().any(|item| matches!(
        item,
        ContentItem::User { parts, .. }
            if parts.iter().any(|p| matches!(p, InputPart::Text { text } if text == "/note remember X"))
    )));
    assert!(msgs.iter().any(|item| matches!(
        item,
        ContentItem::Assistant { content, tool_calls, .. }
            if content == "Noted: remember X" && tool_calls.is_empty()
    )));

    let follow = session.submit("what did I note?").await.unwrap();
    assert_eq!(follow.content, "saw-recorded-note");
    let encoded = {
        let seen = client.seen_requests.lock().unwrap();
        serde_json::to_string(&seen[0]).unwrap()
    };
    assert!(encoded.contains("/note remember X"));
    assert!(encoded.contains("Noted: remember X"));

    // Compaction works seamlessly on top of recorded direct slash items.
    session
        .compact("compacted summary with note", json!({}))
        .await
        .unwrap();

    // Journal recovery restores last_turn_id and recorded items.
    let latest = journal.commits.lock().unwrap().last().unwrap().clone();
    let restored = Session::restore(
        Session::builder_arc(
            Arc::new(RecordingClient::new(vec![])),
            Runtime::new(vec![], Arc::new(DenyAll)).unwrap(),
        ),
        latest,
    )
    .await
    .unwrap();
    assert!(restored.state().last_turn_id() >= 2);
}

#[tokio::test]
async fn slash_continue_turn_enters_llm_loop_and_projects_updated_state() {
    let client = Arc::new(RecordingClient::new(vec!["llm-continued"]));
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    session
        .state_handle()
        .inject("goal_mode", json!("active"))
        .await
        .unwrap();

    let outcome = session
        .execute_slash_directive(
            "goal",
            "pass tests",
            SlashTurnDirective::ContinueWithLlm {
                prompt: "Work towards goal: pass tests".into(),
                preamble: Some("Goal set".into()),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(outcome.content, "llm-continued");
    assert_eq!(outcome.rounds, 1);
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    let seen = client.seen_requests.lock().unwrap();
    let encoded = serde_json::to_string(&seen[0]).unwrap();
    assert!(encoded.contains("goal_mode"));
    assert!(encoded.contains("Work towards goal: pass tests"));
}

#[tokio::test]
async fn slash_batch_multi_direct_ephemeral_combines_zero_llm() {
    let client = Arc::new(RecordingClient::new(vec!["after-batch"]));
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    let outcome = session
        .execute_slash_batch(
            vec![
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "status".into(),
                        raw_args: String::new(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "status: idle".into(),
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: false,
                    },
                },
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "goal".into(),
                        raw_args: "status".into(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "goal: none".into(),
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: false,
                    },
                },
            ],
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(outcome.rounds, 0);
    assert_eq!(outcome.stop_reason, TurnStopReason::DirectSlash);
    assert_eq!(outcome.content, "status: idle\n\ngoal: none");
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);

    let settlement = outcome.slash.expect("batch settlement");
    assert_eq!(settlement.invocations.len(), 2);
    assert_eq!(settlement.control_outputs.len(), 2);
    assert_eq!(settlement.visibility, TurnContextVisibility::Ephemeral);
    assert_eq!(settlement.llm_calls, 0);

    let next = session.submit("normal prompt").await.unwrap();
    assert_eq!(next.content, "after-batch");
    let seen = client.seen_requests.lock().unwrap();
    let encoded = serde_json::to_string(&seen[0]).unwrap();
    assert!(!encoded.contains("status: idle"));
    assert!(!encoded.contains("goal: none"));
}

#[tokio::test]
async fn slash_batch_with_user_input_and_image_enters_single_llm_turn() {
    let client = Arc::new(RecordingClient::new(vec!["composite-reply"]));
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    let outcome = session
        .execute_slash_batch(
            vec![
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "status".into(),
                        raw_args: String::new(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "ephemeral-status-banner".into(),
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: false,
                    },
                },
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "goal".into(),
                        raw_args: "fix parser".into(),
                    },
                    directive: SlashTurnDirective::ContinueWithLlm {
                        prompt: "Goal directive: fix parser".into(),
                        preamble: Some("Goal activated".into()),
                    },
                },
            ],
            Some(SessionInput {
                parts: vec![
                    InputPart::Text {
                        text: "check attached screenshot".into(),
                    },
                    InputPart::Image {
                        source: ImageSource::Data {
                            media_type: "image/png".into(),
                            data: {
                                let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
                                bytes.extend_from_slice(&1u32.to_be_bytes());
                                bytes.extend_from_slice(&1u32.to_be_bytes());
                                bytes.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
                                bytes
                            },
                        },
                    },
                ],
                variables: Default::default(),
            }),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(outcome.content, "composite-reply");
    assert_eq!(outcome.rounds, 1);
    assert_eq!(client.calls.load(Ordering::SeqCst), 1);

    let settlement = outcome.slash.expect("composite slash settlement");
    assert_eq!(settlement.invocations.len(), 2);
    assert_eq!(settlement.control_outputs.len(), 2);
    assert!(settlement.llm_calls >= 1);

    let seen = client.seen_requests.lock().unwrap();
    let encoded = serde_json::to_string(&seen[0]).unwrap();
    assert!(encoded.contains("Goal directive: fix parser"));
    assert!(encoded.contains("check attached screenshot"));
    assert!(encoded.contains("image/png"));
    assert!(!encoded.contains("ephemeral-status-banner"));
}

#[tokio::test]
async fn slash_batch_rejection_aborts_before_llm_and_drops_user_input() {
    let client = Arc::new(RecordingClient::new(vec!["should-not-run"]));
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    let outcome = session
        .execute_slash_batch(
            vec![
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "status".into(),
                        raw_args: String::new(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "status ok".into(),
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: false,
                    },
                },
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "goal".into(),
                        raw_args: "".into(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "usage: /goal <criteria>".into(),
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: true,
                    },
                },
            ],
            Some(SessionInput::text("also run this task")),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(outcome.rounds, 0);
    assert_eq!(outcome.stop_reason, TurnStopReason::DirectSlashRejected);
    assert_eq!(outcome.content, "usage: /goal <criteria>");
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    assert!(session.messages().is_empty());
    let settlement = outcome.slash.expect("rejected batch settlement");
    assert!(settlement.rejected);
    assert_eq!(settlement.invocations.len(), 2);
    assert_eq!(settlement.control_outputs.len(), 1);
    assert!(settlement.control_outputs[0].rejected);
    assert_eq!(settlement.control_outputs[0].command, "goal");
}

#[derive(Default)]
struct FailNthCommitJournal {
    inner: MemoryJournal,
    fail_on_call: usize,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl Journal for FailNthCommitJournal {
    async fn commit(&self, recover: Recover) -> Result<(), Error> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if idx == self.fail_on_call {
            return Err(Error::config("injected journal failure"));
        }
        self.inner.commit(recover).await
    }

    async fn recovered(&self, recover: Recover) -> Result<(), Error> {
        self.inner.recovered(recover).await
    }
}

#[tokio::test]
async fn slash_direct_fault_containment_and_recorded_composite_visibility() {
    let client = Arc::new(RecordingClient::new(vec!["composite-with-recorded"]));
    let journal = Arc::new(FailNthCommitJournal {
        inner: MemoryJournal::default(),
        fail_on_call: 2,
        calls: AtomicUsize::new(0),
    });
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .journal_arc(journal)
        .build()
        .unwrap();

    let activity = session.subscribe_activity();
    let err = session
        .execute_slash_directive(
            "note",
            "remember fail",
            SlashTurnDirective::SettleDirect {
                output: "Noted".into(),
                visibility: TurnContextVisibility::Recorded,
                rejected: false,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("injected journal failure"),
        "{err:?}"
    );
    assert!(session.is_faulted());
    assert!(!activity.borrow().active);

    // Separate session verifying Recorded + Ephemeral + user_input batch composition.
    let client2 = Arc::new(RecordingClient::new(vec!["composite-with-recorded"]));
    let session2 = Session::builder_arc(
        client2.clone(),
        Runtime::new(vec![], Arc::new(DenyAll)).unwrap(),
    )
    .build()
    .unwrap();
    let outcome = session2
        .execute_slash_batch(
            vec![
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "status".into(),
                        raw_args: String::new(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "ephemeral-status-secret".into(),
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: false,
                    },
                },
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "note".into(),
                        raw_args: "pin decision".into(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "Noted pin decision".into(),
                        visibility: TurnContextVisibility::Recorded,
                        rejected: false,
                    },
                },
            ],
            Some(SessionInput::text("now summarize")),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(outcome.content, "composite-with-recorded");
    let settlement = outcome.slash.expect("settlement");
    assert_eq!(settlement.visibility, TurnContextVisibility::Recorded);
    let seen = client2.seen_requests.lock().unwrap();
    let encoded = serde_json::to_string(&seen[0]).unwrap();
    assert!(encoded.contains("/note pin decision"));
    assert!(encoded.contains("Noted pin decision"));
    assert!(encoded.contains("now summarize"));
    assert!(!encoded.contains("ephemeral-status-secret"));
}

#[tokio::test]
async fn slash_batch_mixed_ephemeral_and_recorded_direct_isolates_ephemeral_from_context() {
    let client = Arc::new(RecordingClient::new(vec!["follow-up-reply"]));
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    let direct = session
        .execute_slash_batch(
            vec![
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "status".into(),
                        raw_args: String::new(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "ephemeral-direct-secret".into(),
                        visibility: TurnContextVisibility::Ephemeral,
                        rejected: false,
                    },
                },
                ResolvedSlashDirective {
                    invocation: SlashInvocation {
                        command: "note".into(),
                        raw_args: "keep this".into(),
                    },
                    directive: SlashTurnDirective::SettleDirect {
                        output: "Noted keep this".into(),
                        visibility: TurnContextVisibility::Recorded,
                        rejected: false,
                    },
                },
            ],
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(direct.rounds, 0);
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    assert!(direct.content.contains("ephemeral-direct-secret"));
    assert!(direct.content.contains("Noted keep this"));

    let msgs_encoded = serde_json::to_string(&session.messages()).unwrap();
    assert!(msgs_encoded.contains("/note keep this"));
    assert!(msgs_encoded.contains("Noted keep this"));
    assert!(!msgs_encoded.contains("/status"));
    assert!(!msgs_encoded.contains("ephemeral-direct-secret"));

    let next = session.submit("what did I record?").await.unwrap();
    assert_eq!(next.content, "follow-up-reply");
    let seen = client.seen_requests.lock().unwrap();
    let encoded = serde_json::to_string(&seen[0]).unwrap();
    assert!(encoded.contains("/note keep this"));
    assert!(encoded.contains("Noted keep this"));
    assert!(!encoded.contains("ephemeral-direct-secret"));
}

#[tokio::test]
async fn slash_composite_malformed_image_fails_before_admission() {
    let client = Arc::new(RecordingClient::new(vec!["unreachable"]));
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    let err = session
        .execute_slash_batch(
            vec![ResolvedSlashDirective {
                invocation: SlashInvocation {
                    command: "note".into(),
                    raw_args: "attach".into(),
                },
                directive: SlashTurnDirective::ContinueWithLlm {
                    prompt: "inspect image".into(),
                    preamble: Some("preparing".into()),
                },
            }],
            Some(SessionInput {
                parts: vec![InputPart::Image {
                    source: ImageSource::Data {
                        media_type: "image/png".into(),
                        data: b"not-a-valid-png".to_vec(),
                    },
                }],
                variables: Default::default(),
            }),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(!err.to_string().is_empty());
    assert_eq!(client.calls.load(Ordering::SeqCst), 0);
    assert!(session.messages().is_empty());
    assert_eq!(session.state().last_turn_id(), 0);
    assert!(!session.is_faulted());
}

#[tokio::test]
async fn pending_slash_settlement_persists_through_retry_and_recover_without_replay() {
    let client = Arc::new(RecordingClient::new(vec![
        "retried-slash-reply",
        "restored-slash-reply",
        "superseding-reply",
        "after-compact",
        "after-rollback",
    ]));
    client.fail_once.store(true, Ordering::SeqCst);
    let journal = Arc::new(RecordingJournal::default());
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .journal_arc(journal.clone())
        .build()
        .unwrap();
    let initial_ckpt = session.checkpoint().await.unwrap();

    // 1. ContinueWithLlm slash batch fails with retryable Transport error on first attempt.
    let (mut stream, guard) = session
        .stream_slash_batch_with_settlement(
            vec![ResolvedSlashDirective {
                invocation: SlashInvocation {
                    command: "brief".into(),
                    raw_args: "topic".into(),
                },
                directive: SlashTurnDirective::ContinueWithLlm {
                    prompt: "summarize topic".into(),
                    preamble: Some("preparing brief".into()),
                },
            }],
            None,
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let mut saw_err = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(10), stream.recv())
        .await
        .expect("timed out waiting for stream event")
    {
        if let Err(err) = ev {
            assert!(matches!(err, Error::Transport), "{err:?}");
            saw_err = true;
            break;
        }
    }
    assert!(saw_err);
    drop(guard);

    let suspended_checkpoint = journal
        .commits
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("suspended slash checkpoint recorded");
    assert!(
        suspended_checkpoint
            .continuation
            .as_ref()
            .and_then(|c| c.pending_slash.as_ref())
            .is_some(),
        "suspended Recover checkpoint must retain pending_slash"
    );

    // 2. Explicit in-memory retry preserves original slash settlement.
    let mut retry = session.retry_stream().await.unwrap();
    let mut retry_outcome = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(10), retry.recv())
        .await
        .expect("timed out waiting for retry event")
    {
        if let crate::SessionEvent::Finished { outcome } = ev.unwrap() {
            retry_outcome = Some(outcome);
        }
    }
    let settled = retry_outcome.unwrap();
    assert_eq!(settled.content, "retried-slash-reply");
    let slash_meta = settled.slash.expect("retry must preserve slash settlement");
    assert_eq!(slash_meta.command, "brief");
    assert_eq!(slash_meta.raw_args, "topic");
    assert_eq!(slash_meta.invocations.len(), 1);
    assert_eq!(slash_meta.control_outputs.len(), 1);
    assert_eq!(slash_meta.control_outputs[0].output, "preparing brief");

    // 3. Durable Recover restore into a fresh Session also preserves pending_slash across retry.
    let restored = Session::restore(
        Session::builder_arc(
            client.clone(),
            Runtime::new(vec![], Arc::new(DenyAll)).unwrap(),
        ),
        suspended_checkpoint,
    )
    .await
    .unwrap();
    let mut restored_retry = restored.retry_stream().await.unwrap();
    let mut restored_outcome = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(10), restored_retry.recv())
        .await
        .expect("timed out waiting for restored retry event")
    {
        if let crate::SessionEvent::Finished { outcome } = ev.unwrap() {
            restored_outcome = Some(outcome);
        }
    }
    let restored_settled = restored_outcome.unwrap();
    assert_eq!(restored_settled.content, "restored-slash-reply");
    assert_eq!(
        restored_settled.slash.as_ref().map(|s| s.command.as_str()),
        Some("brief")
    );

    // 4. Subsequent normal turn, compact, fork, and recover(rollback) do not replay settled slash.
    let normal = restored.submit("normal follow-up").await.unwrap();
    assert_eq!(normal.content, "superseding-reply");
    assert!(normal.slash.is_none(), "normal turn must not replay slash");

    let forked = restored
        .fork(Session::builder_arc(
            client.clone(),
            Runtime::new(vec![], Arc::new(DenyAll)).unwrap(),
        ))
        .await
        .unwrap();
    forked
        .compact("compacted summary", serde_json::json!({}))
        .await
        .unwrap();
    let post_compact = forked.submit("after compact").await.unwrap();
    assert_eq!(post_compact.content, "after-compact");
    assert!(post_compact.slash.is_none());

    restored.recover(initial_ckpt).await.unwrap();
    let after_rollback = restored.submit("fresh after rollback").await.unwrap();
    assert!(after_rollback.slash.is_none());
}

#[tokio::test]
async fn slash_recorded_empty_output_is_rejected_before_admission() {
    let client = Arc::new(RecordingClient::new(vec![]));
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = Session::builder_arc(client.clone(), runtime)
        .build()
        .unwrap();

    let err = session
        .execute_slash_directive(
            "note",
            "",
            SlashTurnDirective::SettleDirect {
                output: String::new(),
                visibility: TurnContextVisibility::Recorded,
                rejected: false,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err:?}");
    assert!(session.messages().is_empty());
    assert!(!session.is_faulted());
}
