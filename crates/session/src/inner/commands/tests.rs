//! Command admission and close meet at token registration, before model effects.
use super::*;
use crate::context::Content;
use crate::runtime::{Runtime, journal::Recover, tool::DenyAll};
use crate::{NoopAuditor, VariableView};
use microcrab_protocol::Response;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::sync::Notify;
mod interrupt;

/// Only test builds can pause a command after reservation and before registration.
pub(crate) struct RegistrationGate {
    entered: Notify,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}
impl RegistrationGate {
    pub(super) fn wait(&self) {
        self.entered.notify_one();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .expect("test releases command registration");
    }
}

#[derive(Default)]
struct PendingModel {
    calls: AtomicUsize,
    dropped: AtomicUsize,
    entered: Notify,
}
struct ModelCall<'a>(&'a AtomicUsize);
impl Drop for ModelCall<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl Client for PendingModel {
    async fn complete(
        &self,
        _: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _call = ModelCall(&self.dropped);
        self.entered.notify_one();
        std::future::pending().await
    }
}
#[derive(Default)]
struct JournalLog(Mutex<Vec<Recover>>);
#[async_trait::async_trait]
impl crate::runtime::journal::Journal for JournalLog {
    async fn commit(&self, recover: Recover) -> Result<(), Error> {
        self.0.lock().unwrap().push(recover);
        Ok(())
    }
}
fn session(
    client: Arc<PendingModel>,
    journal: Arc<dyn crate::runtime::journal::Journal>,
) -> Arc<SessionInner> {
    SessionInner::new(SessionParts {
        dialogue_reply_store: None,
        model_admission: None,
        kind: crate::SessionKind::Interactive,
        communication: None,
        client,
        main_identity: None,
        main_max_output_tokens: None,
        roles: Default::default(),
        route: None,
        auto_compaction: None,
        round_limit_callback: None,
        attachment_resolver: None,
        runtime: Runtime::new(vec![], Arc::new(DenyAll)).unwrap(),
        prompt_config: Default::default(),
        prompt_provenance: None,
        materialized_system: None,
        limits: Limits::default(),
        agent: None,
        auditor: Arc::new(NoopAuditor),
        journal,
        host: None,
        references: vec![],
        default_writable_reference: None,
        session_id: "command-close".into(),
        processes_parent: None,
        catalog: vec![],
        is_main: true,
        permissions: None,
        permission_parent: None,
    })
    .unwrap()
}
#[derive(Clone, Copy, Debug)]
enum Command {
    Start,
    Refresh,
    Compact,
    ModelCompact,
}
impl Command {
    async fn run(self, inner: Arc<SessionInner>) -> Result<(), Error> {
        match self {
            Self::Start => inner.start().await,
            Self::Refresh => inner.refresh_references().await,
            Self::Compact => {
                inner
                    .compact("must not install".into(), serde_json::json!({}))
                    .await
            }
            Self::ModelCompact => inner
                .compact_with_model(
                    "must not reach model".into(),
                    serde_json::json!({}),
                    CancellationToken::new(),
                )
                .await
                .map(|_| ()),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_before_command_registration_rejects_without_model_or_compaction_publication() {
    for command in [
        Command::Start,
        Command::Refresh,
        Command::Compact,
        Command::ModelCompact,
    ] {
        let model = Arc::new(PendingModel::default());
        let journal = Arc::new(JournalLog::default());
        let inner = session(model.clone(), journal.clone());
        inner.start().await.unwrap();
        let before = serde_json::to_value(inner.context_snapshot().unwrap()).unwrap();
        let (release, receiver) = std::sync::mpsc::channel();
        let gate = Arc::new(RegistrationGate {
            entered: Notify::new(),
            release: Mutex::new(receiver),
        });
        *inner.command_registration_gate.lock().unwrap() = Some(gate.clone());
        let running = inner.clone();
        let operation = tokio::spawn(async move { command.run(running).await });
        tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
            .await
            .unwrap();
        let mut activity = inner.subscribe_activity();
        activity.borrow_and_update();
        let stopping = inner.clone();
        let closed = tokio::spawn(async move { stopping.close().await });
        // Close publishes activity after sealing and interrupting. The held command
        // has not registered a token, so this observes close winning that boundary.
        tokio::time::timeout(Duration::from_secs(3), activity.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            inner.submit("closed probe".into(), None).await,
            Err(Error::Closed)
        ));
        release.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), operation)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(result, Err(Error::Closed | Error::Cancelled)),
            "{command:?}: {result:?}"
        );
        tokio::time::timeout(Duration::from_secs(3), closed)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(model.calls.load(Ordering::SeqCst), 0, "{command:?}");
        assert_eq!(
            serde_json::to_value(inner.context_snapshot().unwrap()).unwrap(),
            before,
            "{command:?}"
        );
        assert!(
            journal
                .0
                .lock()
                .unwrap()
                .iter()
                .all(|recover| { serde_json::to_value(&recover.context).unwrap() == before }),
            "{command:?}: no compaction checkpoint may be published"
        );
    }
}

#[tokio::test]
async fn close_after_model_compaction_registration_cancels_the_owned_call() {
    let model = Arc::new(PendingModel::default());
    let journal = Arc::new(JournalLog::default());
    let inner = session(model.clone(), journal.clone());
    inner.start().await.unwrap();
    let before = serde_json::to_value(inner.context_snapshot().unwrap()).unwrap();
    let running = inner.clone();
    let operation = tokio::spawn(async move { Command::ModelCompact.run(running).await });
    tokio::time::timeout(Duration::from_secs(3), model.entered.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), inner.close())
        .await
        .unwrap()
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), operation)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(Error::Cancelled)));
    assert_eq!(model.calls.load(Ordering::SeqCst), 1);
    assert_eq!(model.dropped.load(Ordering::SeqCst), 1);
    assert_eq!(
        serde_json::to_value(inner.context_snapshot().unwrap()).unwrap(),
        before
    );
    assert!(
        journal
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|recover| { serde_json::to_value(&recover.context).unwrap() == before })
    );
}

#[derive(Default)]
struct FailedJournalClose {
    commits: AtomicUsize,
    closes: AtomicUsize,
}
#[async_trait::async_trait]
impl crate::runtime::journal::Journal for FailedJournalClose {
    async fn commit(&self, _: Recover) -> Result<(), Error> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn close(&self) -> Result<(), Error> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        Err(Error::Lifecycle("injected journal close failure".into()))
    }
}
#[tokio::test]
async fn explicit_close_reconciliation_never_replays_or_erases_terminal_failure() {
    let journal = Arc::new(FailedJournalClose::default());
    let inner = session(Arc::new(PendingModel::default()), journal.clone());
    assert!(inner.close().await.is_err());
    let commits = journal.commits.load(Ordering::SeqCst);
    for _ in 0..2 {
        assert!(inner.reconcile_close().await.is_err());
    }
    assert_eq!(journal.closes.load(Ordering::SeqCst), 1);
    assert_eq!(journal.commits.load(Ordering::SeqCst), commits);
    assert!(inner.closed.load(Ordering::SeqCst));
}

#[derive(Default)]
struct FailedFinalSnapshot {
    commits: AtomicUsize,
    closes: AtomicUsize,
    panic: bool,
}
#[async_trait::async_trait]
impl crate::runtime::journal::Journal for FailedFinalSnapshot {
    async fn commit(&self, _: Recover) -> Result<(), Error> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        assert!(!self.panic, "injected final snapshot panic");
        Err(Error::Protocol("injected final snapshot failure".into()))
    }
    async fn close(&self) -> Result<(), Error> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
#[tokio::test]
async fn destructive_settlement_discards_only_failed_final_snapshot() {
    let journal = Arc::new(FailedFinalSnapshot::default());
    let inner = session(Arc::new(PendingModel::default()), journal.clone());
    assert!(inner.close().await.is_err());
    assert!(inner.settle_for_delete(true).await.is_ok());
    assert!(
        inner.close().await.is_err(),
        "ordinary close preserves its failure"
    );
    assert!(inner.reconcile_close().await.is_err());
    assert_eq!(journal.commits.load(Ordering::SeqCst), 1);
    assert_eq!(journal.closes.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn destructive_settlement_never_tolerates_close_panic_or_journal_release_failure() {
    // Delete never writes a terminal snapshot, so a panicking final-snapshot
    // writer is not reached; the Journal is still released exactly once.
    let panic = Arc::new(FailedFinalSnapshot {
        panic: true,
        ..Default::default()
    });
    let inner = session(Arc::new(PendingModel::default()), panic.clone());
    assert!(inner.settle_for_delete(false).await.is_ok());
    assert!(inner.settle_for_delete(true).await.is_ok());
    assert_eq!(panic.commits.load(Ordering::SeqCst), 0);
    assert_eq!(panic.closes.load(Ordering::SeqCst), 1);
    let journal = Arc::new(FailedJournalClose::default());
    let inner = session(Arc::new(PendingModel::default()), journal.clone());
    assert!(inner.settle_for_delete(false).await.is_err());
    assert!(inner.settle_for_delete(true).await.is_err());
    assert_eq!(journal.closes.load(Ordering::SeqCst), 1);
}

#[derive(Default)]
struct CoherentInputModel(Mutex<Vec<Content>>);
#[async_trait::async_trait]
impl Client for CoherentInputModel {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.0.lock().unwrap().push(content.clone());
        Ok(Response {
            content: "done".into(),
            tool_calls: vec![],
            provider_metadata: None,
            usage: Default::default(),
        })
    }
}
struct ModePublicationGap {
    cancel: Option<CancellationToken>,
    controller: Arc<crate::policy::PermissionController>,
    armed: Arc<AtomicBool>,
}
#[async_trait::async_trait]
impl crate::Reference for ModePublicationGap {
    fn kind(&self) -> &str {
        "skills"
    }
    fn capabilities(&self) -> crate::ReferenceCapabilities {
        crate::ReferenceCapabilities::read_only()
    }
    async fn load(&self, _cancel: CancellationToken) -> Result<(), crate::ReferenceError> {
        Ok(())
    }
    fn list(&self) -> Result<Vec<crate::ReferenceEntry>, crate::ReferenceError> {
        Ok(vec![])
    }
    fn projections(&self) -> Result<crate::ReferenceProjection, crate::ReferenceError> {
        if self.armed.swap(false, Ordering::SeqCst) {
            if let Some(token) = &self.cancel {
                token.cancel();
                return Ok(crate::ReferenceProjection {
                    exact: Some(serde_json::json!([])),
                    short_model: None,
                });
            }
            // Pause a real mode publication after policy commit but before its
            // State name commit, exactly while candidate reference refresh runs.
            self.controller
                .configure_mode("input-fixture", "build", &[])
                .map_err(|error| crate::ReferenceError::failed(error.to_string()))?;
        }
        Ok(crate::ReferenceProjection {
            exact: Some(serde_json::json!([])),
            short_model: None,
        })
    }
    async fn expand(
        &self,
        _: &str,
        _cancel: CancellationToken,
    ) -> Result<Option<crate::ReferenceContent>, crate::ReferenceError> {
        Ok(None)
    }
}

struct TurnEndProjectionFailure {
    owner: Arc<std::sync::OnceLock<std::sync::Weak<SessionInner>>>,
    attempts: Arc<AtomicUsize>,
    panic: bool,
}

#[async_trait::async_trait]
impl crate::Reference for TurnEndProjectionFailure {
    fn kind(&self) -> &str {
        "skills"
    }

    fn capabilities(&self) -> crate::ReferenceCapabilities {
        crate::ReferenceCapabilities::read_only()
    }

    async fn load(&self, _: CancellationToken) -> Result<(), crate::ReferenceError> {
        Ok(())
    }

    fn list(&self) -> Result<Vec<crate::ReferenceEntry>, crate::ReferenceError> {
        Ok(vec![])
    }

    fn projections(&self) -> Result<crate::ReferenceProjection, crate::ReferenceError> {
        let after_round = self.owner.get().and_then(std::sync::Weak::upgrade)
            .and_then(|owner| owner.state.view().ok())
            .is_some_and(|view| view["session"]["boundary"] == "round_ended");
        if after_round && self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            assert!(!self.panic, "injected TurnEnded callback panic");
            return Err(crate::ReferenceError::failed("injected TurnEnded read failure"));
        }
        Ok(crate::ReferenceProjection {
            exact: Some(serde_json::json!([])),
            short_model: None,
        })
    }

    async fn expand(
        &self,
        _: &str,
        _: CancellationToken,
    ) -> Result<Option<crate::ReferenceContent>, crate::ReferenceError> {
        Ok(None)
    }
}

#[tokio::test]
async fn turn_end_reference_failure_and_panic_preserve_settlement_and_clear_activity() {
    for panic in [false, true] {
        let owner = Arc::new(std::sync::OnceLock::new());
        let attempts = Arc::new(AtomicUsize::new(0));
        let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
        let model = Arc::new(CoherentInputModel::default());
        let session = crate::Session::builder_arc(model.clone(), runtime)
            .references(vec![crate::DynReference::new(TurnEndProjectionFailure {
                owner: owner.clone(),
                attempts: attempts.clone(),
                panic,
            }).unwrap()])
            .build().unwrap();
        owner.set(Arc::downgrade(&session.inner)).unwrap();
        session.start().await.unwrap();
        session.submit("settle the first turn").await.unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(!session.inbox_snapshot().active);
        assert!(!session.inner.is_faulted());
        session.submit("accept a second turn").await.unwrap();
        assert_eq!(model.0.lock().unwrap().len(), 2);
        session.close().await.unwrap();
    }
}

#[tokio::test]
async fn stale_post_hook_input_candidate_neither_faults_nor_allocates_a_turn_and_can_be_retried() {
    use serde_json::json;
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let controller = runtime.permission_controller();
    let armed = Arc::new(AtomicBool::new(false));
    let model = Arc::new(CoherentInputModel::default());
    let agent = serde_json::from_value(json!({"name":"input-fixture","modes":[
        {"name":"plan","role":"both","prompt":"Inspect only","permissions":[]},
        {"name":"build","role":"both","prompt":"Implement changes","permissions":[]}
    ],"tools":[],"variables":{}}))
    .unwrap();
    let session = crate::Session::builder_arc(model.clone(), runtime)
        .agent(agent)
        .references(vec![
            crate::DynReference::new(ModePublicationGap {
                cancel: None,
                controller,
                armed: armed.clone(),
            })
            .unwrap(),
        ])
        .build()
        .unwrap();
    session.start().await.unwrap();
    let before = serde_json::to_value(session.context_snapshot().unwrap()).unwrap();
    armed.store(true, Ordering::SeqCst);
    let mut input = crate::SessionInput::text("staged input");
    input.variables.set.insert("input_only".into(), json!(7));
    let error = session.submit(input).await.unwrap_err();
    assert!(
        matches!(error, Error::StateObservationConflict),
        "{error:?}"
    );
    assert!(!session.inner.is_faulted());
    assert_eq!(session.state().last_turn_id(), 0);
    assert!(session.state_handle().extract("input_only").is_none());
    assert!(model.0.lock().unwrap().is_empty());
    assert_eq!(
        serde_json::to_value(session.context_snapshot().unwrap()).unwrap(),
        before
    );
    session.select_mode("build").await.unwrap();
    session.submit("retry complete mode").await.unwrap();
    assert_eq!(session.state().last_turn_id(), 1);
    assert!(!session.inner.is_faulted());
    let requests = model.0.lock().unwrap().clone();
    let mut admitted = json!({});
    for item in &requests[0].items {
        if let crate::context::ContentItem::State(frame) = item {
            microcrab_generate_transport::apply_state_patch(&mut admitted, frame).unwrap();
        }
    }
    assert_eq!(admitted["mode"], "build");
    assert_eq!(admitted["mode_prompt"], "Implement changes");
    session.close().await.unwrap();
}

struct SettledToolModel {
    requests: Mutex<Vec<Content>>,
}
#[async_trait::async_trait]
impl Client for SettledToolModel {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let first = {
            let mut requests = self.requests.lock().unwrap();
            let first = requests.is_empty();
            requests.push(content.clone());
            first
        };
        Ok(Response {
            content: if first { String::new() } else { "done".into() },
            tool_calls: if first {
                vec![microcrab_protocol::ToolCall {
                    id: "settled-once".into(),
                    name: "once".into(),
                    arguments: serde_json::json!({}),
                    provider_metadata: None,
                }]
            } else {
                vec![]
            },
            provider_metadata: None,
            usage: microcrab_protocol::Usage {
                input_tokens: Some(11),
                output_tokens: Some(3),
                samples: 1,
                ..Default::default()
            },
        })
    }
}
struct OnceTool(Arc<AtomicUsize>, Arc<AtomicBool>);
#[async_trait::async_trait]
impl crate::runtime::tool::Tool for OnceTool {
    fn definition(&self) -> microcrab_protocol::ToolDefinition {
        microcrab_protocol::ToolDefinition {
            attachment_types: Vec::new(),
            name: "once".into(),
            description: "Count committed effects".into(),
            parameters: serde_json::json!({"type":"object","additionalProperties":false}),
        }
    }
    async fn execute(
        &self,
        _: Value,
        _: crate::runtime::tool::ToolContext,
    ) -> Result<crate::runtime::execution::ToolOutput, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        self.1.store(true, Ordering::SeqCst);
        Ok(crate::runtime::execution::ToolOutput::text(
            "committed once",
        ))
    }
}

#[tokio::test]
async fn admitted_state_conflict_persists_exact_retry_boundary_without_replaying_input_or_tools() {
    use serde_json::json;
    let effects = Arc::new(AtomicUsize::new(0));
    let armed = Arc::new(AtomicBool::new(false));
    let runtime = Runtime::new(
        vec![crate::runtime::ToolRegistration::Wasm(Arc::new(OnceTool(
            effects.clone(),
            armed.clone(),
        )))],
        Arc::new(crate::runtime::tool::AllowTools::new(["once"])),
    )
    .unwrap();
    let controller = runtime.permission_controller();
    let model = Arc::new(SettledToolModel {
        requests: Mutex::new(vec![]),
    });
    let journal = crate::runtime::journal::MemoryJournal::new();
    let agent = serde_json::from_value(json!({"name":"input-fixture","modes":[
        {"name":"plan","role":"both","prompt":"Inspect only","permissions":[]},
        {"name":"build","role":"both","prompt":"Implement changes","permissions":[]}
    ],"tools":[],"variables":{}}))
    .unwrap();
    let session = crate::Session::builder_arc(model.clone(), runtime)
        .agent(agent)
        .references(vec![
            crate::DynReference::new(ModePublicationGap { controller, armed, cancel: None }).unwrap(),
        ])
        .journal(journal.clone())
        .build()
        .unwrap();
    let error = session
        .submit("one admitted instruction")
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::StateObservationConflict),
        "{error:?}"
    );
    assert!(!session.inner.is_faulted());
    assert!(session.retry_ready());
    assert!(session.inbox_snapshot().paused);
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    assert_eq!(model.requests.lock().unwrap().len(), 1);
    let recover = journal.latest().unwrap();
    recover.validate().unwrap();
    let continuation = recover.continuation.as_ref().unwrap();
    assert!(!continuation.request_prepared);
    assert!(continuation.state_observation_pending);
    assert_eq!(continuation.next_round, 2);
    assert_eq!(continuation.unattended_rounds, 1);
    assert_eq!(continuation.usage.input_tokens, Some(11));
    assert_eq!(continuation.usage.output_tokens, Some(3));
    assert_eq!(continuation.usage.samples, 1);
    let admitted_prefix = serde_json::to_value(&recover.context.items).unwrap();
    session.select_mode("build").await.unwrap();
    session.resume().await.unwrap();
    assert!(!session.retry_ready());
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    {
        let requests = model.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].turn_id, requests[0].turn_id);
        assert_eq!(requests[1].round, Some(2));
        assert_eq!(
            serde_json::to_value(&requests[1].items[..recover.context.items.len()]).unwrap(),
            admitted_prefix
        );
        assert_eq!(
            requests[1]
                .items
                .iter()
                .filter(|item| matches!(item, crate::context::ContentItem::User { .. }))
                .count(),
            1
        );
        assert_eq!(requests[1].items.iter().filter(|item| matches!(item,crate::context::ContentItem::Tool{call_id,..} if call_id == "settled-once")).count(),1);
    }
    session.close().await.unwrap();
}

#[tokio::test]
async fn slash_candidate_isolates_writes_detects_conflicts_and_advances_epoch() {
    use microcrab_protocol::{VariableRole, VariablesChange};
    use std::sync::atomic::AtomicBool;

    let limits = Limits::default();
    let (live, _ep) = State::new(limits).bind_writer(
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (original, candidate, cand_ep) = live.lifecycle_candidate(
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );

    // Candidate writes must stay invisible to live state before commit.
    candidate
        .apply_change_batch(
            vec![VariablesChange {
                set: serde_json::Map::from_iter([("staged_key".into(), serde_json::json!("v1"))]),
                ..Default::default()
            }],
            VariableRole::Agent,
        )
        .unwrap();
    drop(cand_ep);

    assert!(live.extract("staged_key").is_none());

    // Concurrent live edit must cause conflict instead of overwriting live state.
    live.apply_change_batch(
        vec![VariablesChange {
            set: serde_json::Map::from_iter([("concurrent".into(), serde_json::json!(true))]),
            ..Default::default()
        }],
        VariableRole::Client,
    )
    .unwrap();
    assert!(matches!(
        live.commit_control_state(&original, &candidate),
        Err(Error::StateObservationConflict)
    ));
    assert_eq!(live.extract("concurrent"), Some(serde_json::json!(true)));
    assert!(live.extract("staged_key").is_none());

    // Fresh candidate without conflict commits atomically.
    let (orig2, cand2, cand2_ep) = live.lifecycle_candidate(
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    cand2
        .apply_change_batch(
            vec![crate::VariablesChange {
                set: serde_json::Map::from_iter([("staged_key".into(), serde_json::json!("v1"))]),
                ..Default::default()
            }],
            microcrab_protocol::VariableRole::Agent,
        )
        .unwrap();
    drop(cand2_ep);
    live.commit_control_state(&orig2, &cand2).unwrap();
    assert_eq!(live.extract("staged_key"), Some(serde_json::json!("v1")));

    // Witness check allows epoch advance only when allow_epoch_advance is true.
    let (orig3, _cand3, cand3_ep) = live.lifecycle_candidate(
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    drop(cand3_ep);
    live.update(|s| s.enter_epoch(orig3.snapshot().epoch_id + 1));
    assert!(matches!(
        live.validate_control_witness(&orig3, false),
        Err(Error::StateObservationConflict)
    ));
    live.validate_control_witness(&orig3, true).unwrap();
}

#[tokio::test]
async fn slash_composed_resolver_commits_only_on_admitted_model_turn() {
    struct OkModel;
    #[async_trait::async_trait]
    impl Client for OkModel {
        async fn complete(
            &self,
            _: &Content,
            _: &dyn crate::Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            Ok(Response {
                provider_metadata: None,
                content: "ok".into(),
                tool_calls: vec![],
                usage: microcrab_protocol::Usage::default(),
            })
        }
    }
    struct ProbeResolver {
        prepared: Arc<AtomicUsize>,
        committed: Arc<AtomicUsize>,
        fail_prepare: bool,
    }
    #[async_trait::async_trait]
    impl crate::InputAdmissionResolver for ProbeResolver {
        async fn prepare(
            &self,
            _: crate::InputAdmissionBoundary,
            _: &crate::SessionInput,
            _: CancellationToken,
        ) -> Result<crate::PreparedInputAdmission, Error> {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            if self.fail_prepare {
                return Err(Error::config("resolver aborted"));
            }
            let committed = self.committed.clone();
            Ok(crate::PreparedInputAdmission::new(Default::default(), None).with_commit(
                move || {
                    committed.fetch_add(1, Ordering::SeqCst);
                },
            ))
        }
    }

    let prepared = Arc::new(AtomicUsize::new(0));
    let committed = Arc::new(AtomicUsize::new(0));
    let model: Arc<dyn Client> = Arc::new(OkModel);
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let session = crate::Session::builder_arc(model, runtime).build().unwrap();

    // 1. Failing resolver discards staged control state cleanly without committing.
    let (original, candidate, ep) = session.inner.state.lifecycle_candidate(
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    candidate
        .apply_change_batch(
            vec![crate::VariablesChange {
                set: serde_json::Map::from_iter([("staged_key".into(), serde_json::json!("v1"))]),
                ..Default::default()
            }],
            microcrab_protocol::VariableRole::Agent,
        )
        .unwrap();
    drop(ep);
    let reservation = session.inner.reserve_model().await.unwrap();
    let (mut stream, guard) = session.stream_composed_with_reservation(
        crate::ComposedSlashBatch::ContinueWithLlm {
            input: crate::SessionInput::text("hi"),
            invocations: vec![crate::SlashInvocation {
                command: "cmd".into(),
                raw_args: String::new(),
            }],
            control_outputs: vec![],
            generated_part_count: 0,
        },
        Some(crate::inner::StagedSlashControl {
            original,
            candidate,
        }),
        Some(Arc::new(ProbeResolver {
            prepared: prepared.clone(),
            committed: committed.clone(),
            fail_prepare: true,
        })),
        reservation,
        CancellationToken::new(),
    );
    while let Some(item) = stream.recv().await {
        if item.is_err() {
            break;
        }
    }
    drop(guard);
    assert_eq!(prepared.load(Ordering::SeqCst), 1);
    assert_eq!(committed.load(Ordering::SeqCst), 0);
    assert!(session.inner.state.extract("staged_key").is_none());

    // 2. Admitted resolver commits both staged variables and resolver commit callback.
    let (original, candidate, ep) = session.inner.state.lifecycle_candidate(
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    candidate
        .apply_change_batch(
            vec![crate::VariablesChange {
                set: serde_json::Map::from_iter([("staged_key".into(), serde_json::json!("v1"))]),
                ..Default::default()
            }],
            microcrab_protocol::VariableRole::Agent,
        )
        .unwrap();
    drop(ep);
    let reservation = session.inner.reserve_model().await.unwrap();
    let (mut stream, guard) = session.stream_composed_with_reservation(
        crate::ComposedSlashBatch::ContinueWithLlm {
            input: crate::SessionInput::text("hi"),
            invocations: vec![crate::SlashInvocation {
                command: "cmd".into(),
                raw_args: String::new(),
            }],
            control_outputs: vec![],
            generated_part_count: 0,
        },
        Some(crate::inner::StagedSlashControl {
            original,
            candidate,
        }),
        Some(Arc::new(ProbeResolver {
            prepared: prepared.clone(),
            committed: committed.clone(),
            fail_prepare: false,
        })),
        reservation,
        CancellationToken::new(),
    );
    while let Some(ev) = stream.recv().await {
        if matches!(ev, Ok(crate::SessionEvent::Finished { .. })) {
            break;
        }
    }
    drop(guard);
    assert_eq!(prepared.load(Ordering::SeqCst), 2);
    assert_eq!(committed.load(Ordering::SeqCst), 1);
    assert_eq!(
        session.inner.state.extract("staged_key"),
        Some(serde_json::json!("v1"))
    );
    session.close().await.unwrap();
}

#[tokio::test]
async fn slash_projection_cancellation_cannot_publish_recorded_input() {
    let runtime = Runtime::new(vec![], Arc::new(DenyAll)).unwrap();
    let cancel = CancellationToken::new();
    let armed = Arc::new(AtomicBool::new(false));
    let reference = ModePublicationGap {
        controller: runtime.permission_controller(),
        armed: armed.clone(),
        cancel: Some(cancel.clone()),
    };
    let session = crate::Session::builder_arc(Arc::new(CoherentInputModel::default()), runtime)
        .references(vec![crate::DynReference::new(reference).unwrap()])
        .build()
        .unwrap();
    session.start().await.unwrap();
    let before = session.state().last_turn_id;
    armed.store(true, Ordering::SeqCst);
    let result = session.execute_slash_directive(
        "record",
        "",
        crate::SlashTurnDirective::SettleDirect {
            output: "discard".into(),
            visibility: crate::TurnContextVisibility::Recorded,
            rejected: false,
        },
        cancel.clone(),
    ).await;
    assert!(cancel.is_cancelled());
    assert!(matches!(result, Err(Error::Cancelled)));
    assert_eq!(session.state().last_turn_id, before);
    assert!(session.messages().is_empty());
    session.close().await.unwrap();
}
