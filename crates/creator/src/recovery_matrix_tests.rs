//! Deterministic v0.6.16 Recovery Matrix verified against both File and SQLite
//! CreatorJournal backends with double-restore checks and independent inspection.

use crate::DeclarativePermission;
use async_trait::async_trait;
use microcrab_agent_types::{AgentInfo, AgentMode, AgentRole, Hint, Rule, Variable};
use microcrab_auditor::{
    AuditBody, Auditor, AuditorError, BoxFuture, HookContext, HookPayload, Injection,
    LifecycleCollector, NoopAuditor, ObservingAuditor, VariableView, VariablesChange,
};
use microcrab_generate_transport::Content;
use microcrab_host_native::{NativeHost, ResourceLimits};
use microcrab_permission::{Action, Matcher, Permission, PermissionConfig};
use microcrab_protocol::{
    Moment, Response, ScopedVariableSet, ToolCall, ToolDefinition, Usage, VariablePersistence,
    VariableVisibility, VariablesChange as SessionVariablesChange,
};
use microcrab_session::{
    AgentWakeReceipt, ChildFactory, ChildSession, Children, Client, DelegateUsage, Error, Journal,
    Limits, OwnedDelegateExecutor, Recover, Session,
    context::ContentItem,
    runtime::{
        BuiltinTool, Runtime, ToolRegistration,
        execution::{ExecutionStatus, ToolOutput, process::ProcessControl},
        tool::{AllowTools, Tool, ToolContext},
    },
    state::communication::{
        AgentId,
        inbox::{AcceptedCarrier, DeliveryStatus, DurableInbox},
    },
};
use microcrab_storage::history::{CreatorJournal, FileJournal, RestorePoint, SqliteJournal};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug)]
enum DurableBackend {
    File,
    Sqlite,
}

impl DurableBackend {
    const ALL: [Self; 2] = [Self::File, Self::Sqlite];

    async fn open_journal(
        self,
        root: &Path,
        session_id: &str,
        restore: bool,
    ) -> (Arc<CreatorJournal>, Option<Recover>) {
        let (journal, recover) = match self {
            Self::File => CreatorJournal::open(
                root.to_str().expect("utf-8 test path"),
                session_id.to_owned(),
                true,
                restore,
            )
            .await
            .expect("open File CreatorJournal"),
            Self::Sqlite => CreatorJournal::open_sqlite(
                root.join("history.sqlite"),
                session_id.to_owned(),
                restore,
            )
            .await
            .expect("open SQLite CreatorJournal"),
        };
        (Arc::new(journal), recover)
    }

    async fn inspect_head(self, root: &Path, session_id: &str) -> RestorePoint {
        match self {
            Self::File => FileJournal::inspect_head(root)
                .await
                .expect("inspect FileJournal head")
                .expect("FileJournal head exists"),
            Self::Sqlite => {
                SqliteJournal::inspect_head(root.join("history.sqlite"), session_id.to_owned())
                    .await
                    .expect("inspect SqliteJournal head")
                    .expect("SqliteJournal head exists")
            }
        }
    }

    async fn inspect_communication(
        self,
        root: &Path,
        session_id: &str,
        agent_id: &AgentId,
    ) -> DurableInbox {
        match self {
            Self::File => {
                FileJournal::inspect_communication(root, session_id.to_owned(), agent_id.clone())
                    .await
                    .expect("inspect File communication")
                    .expect("File communication exists")
            }
            Self::Sqlite => SqliteJournal::inspect_communication(
                root.join("history.sqlite"),
                session_id.to_owned(),
                agent_id.clone(),
            )
            .await
            .expect("inspect SQLite communication")
            .expect("SQLite communication exists"),
        }
    }
}

#[derive(Clone)]
enum PlannedTurn {
    Text(String),
    TransportError,
    ToolCalls(Vec<ToolCall>),
}

struct MatrixClient {
    plans: Mutex<VecDeque<PlannedTurn>>,
    requests: Mutex<Vec<Content>>,
}

impl MatrixClient {
    fn new(plans: impl IntoIterator<Item = PlannedTurn>) -> Self {
        Self {
            plans: Mutex::new(plans.into_iter().collect()),
            requests: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl Client for MatrixClient {
    async fn complete(
        &self,
        content: &Content,
        auditor: &dyn Auditor,
        variables: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        self.requests.lock().unwrap().push(content.clone());
        let _ = auditor
            .intervene(
                Moment::RequestPrepared,
                HookContext {
                    epoch: content.epoch,
                    subagent: content.subagent.clone(),
                    turn: content.turn_id,
                    round: content.round,
                    call_id: None,
                    request_body: None,
                    max_request_bytes: Some(content.max_bytes),
                    variables,
                    payload: HookPayload::None,
                },
            )
            .await;
        match self.plans.lock().unwrap().pop_front() {
            Some(PlannedTurn::TransportError) => Err(microcrab_generate_transport::Error::Transport),
            Some(PlannedTurn::ToolCalls(calls)) => Ok(Response {
                provider_metadata: None,
                content: String::new(),
                tool_calls: calls,
                usage: Usage::default(),
            }),
            Some(PlannedTurn::Text(text)) => Ok(Response {
                provider_metadata: None,
                content: text,
                tool_calls: vec![],
                usage: Usage::default(),
            }),
            None => Ok(Response {
                provider_metadata: None,
                content: "ok".into(),
                tool_calls: vec![],
                usage: Usage::default(),
            }),
        }
    }
}

fn empty_tool_def(name: &str, description: &str) -> ToolDefinition {
    ToolDefinition {
        name: name.to_owned(),
        description: description.to_owned(),
        parameters: json!({"type": "object"}),
        attachment_types: Vec::new(),
    }
}

fn matrix_agent(hint: &str, tool_names: &[&str]) -> AgentInfo {
    let tools = tool_names
        .iter()
        .map(|name| empty_tool_def(name, &format!("matrix tool {name}")))
        .collect();
    let mut variables = Variable::default();
    variables.inject("description", "matrix agent").unwrap();
    variables
        .inject(
            "rules",
            vec![Rule {
                name: "matrix_rule".into(),
                description: "Preserve epochs across identical restore".into(),
            }],
        )
        .unwrap();
    variables
        .inject(
            "hints",
            vec![Hint {
                name: "matrix_hint".into(),
                description: hint.to_owned(),
            }],
        )
        .unwrap();
    AgentInfo {
        name: "matrix-agent".into(),
        modes: vec![AgentMode {
            name: "build".into(),
            description: "build mode".into(),
            prompt: "You are a build mode agent.".into(),
            role: AgentRole::Both,
            permissions: vec![],
        }],
        tools,
        variables,
        prompt_overrides: None,
        lifecycle_events: vec![],
        round_hooks: vec![],
        collaboration_events: vec![],
    }
}

struct DummyEchoTool(&'static str);

#[async_trait]
impl Tool for DummyEchoTool {
    fn definition(&self) -> ToolDefinition {
        empty_tool_def(self.0, "echo")
    }

    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        Ok(ToolOutput::text("ok"))
    }
}

#[tokio::test]
async fn matrix_row1_resolve_fork_refresh_and_epoch_commit_file_and_sqlite() {
    for backend in DurableBackend::ALL {
        let dir = tempfile::tempdir().unwrap();
        let source_root = dir.path().join("source");
        let fork_root = dir.path().join("fork");
        std::fs::create_dir_all(&source_root).unwrap();
        std::fs::create_dir_all(&fork_root).unwrap();

        let source_id = "matrix-row1-source";
        let initial_agent = matrix_agent("initial-hint", &["alpha"]);

        let (journal, initial_recover) = backend.open_journal(&source_root, source_id, false).await;
        assert!(initial_recover.is_none());
        let host = Arc::new(NativeHost::new(&source_root, ResourceLimits::default()).unwrap());
        let runtime = Runtime::new(
            vec![ToolRegistration::External(Arc::new(DummyEchoTool("alpha")))],
            Arc::new(AllowTools::new(["alpha"])),
        )
        .unwrap();
        let session = Session::builder(
            MatrixClient::new([PlannedTurn::Text("turn-1".into())]),
            runtime,
        )
        .session_id(source_id)
        .host(host.clone())
        .agent(initial_agent.clone())
        .journal_arc(journal.clone())
        .build()
        .unwrap();
        session.start().await.unwrap();
        session
            .state_handle()
            .change(SessionVariablesChange {
                scoped_set: vec![
                    ScopedVariableSet {
                        name: "visible_var".into(),
                        value: json!("v1"),
                        editors: None,
                        visibility: VariableVisibility::Visible,
                        persistence: VariablePersistence::Persisted,
                    },
                    ScopedVariableSet {
                        name: "hidden_var".into(),
                        value: json!(99),
                        editors: None,
                        visibility: VariableVisibility::Invisible,
                        persistence: VariablePersistence::Persisted,
                    },
                ],
                ..Default::default()
            })
            .await
            .unwrap();
        session.submit("hello row1").await.unwrap();
        let source_snap = session.context_snapshot().unwrap();
        let source_msgs = session.messages();
        assert!(source_msgs.len() >= 2);
        let initial_epoch = source_snap.epoch;
        session.close().await.unwrap();
        drop(journal);

        let independent_head = backend.inspect_head(&source_root, source_id).await;
        assert_eq!(independent_head.cursor.epoch, initial_epoch);

        // Double restore with identical Agent projection preserves Epoch and history.
        for pass in 1..=2 {
            let (r_journal, recover) = backend.open_journal(&source_root, source_id, true).await;
            let recover = recover.expect("persisted recover must exist");
            let r_runtime = Runtime::new(
                vec![ToolRegistration::External(Arc::new(DummyEchoTool("alpha")))],
                Arc::new(AllowTools::new(["alpha"])),
            )
            .unwrap();
            let restored = Session::restore(
                Session::builder(MatrixClient::new([]), r_runtime)
                    .session_id(source_id)
                    .host(host.clone())
                    .agent(initial_agent.clone())
                    .journal_arc(r_journal.clone()),
                recover,
            )
            .await
            .unwrap();
            restored.start().await.unwrap();
            let snap = restored.context_snapshot().unwrap();
            assert_eq!(snap.epoch, initial_epoch, "{backend:?} pass {pass}");
            assert!(!snap.pending_epoch, "{backend:?} pass {pass}");
            assert_eq!(snap.system, source_snap.system);
            assert_eq!(snap.tools, source_snap.tools);
            assert_eq!(
                restored.state().variables.get("visible_var"),
                Some(&json!("v1"))
            );
            assert_eq!(
                restored.state().variables.get_all("hidden_var"),
                Some(&json!(99))
            );
            assert_eq!(restored.messages(), source_msgs);
            restored.close().await.unwrap();
            drop(r_journal);
        }

        // Fork to destination with updated Agent hint & tool catalog commits a single Epoch bump
        // while keeping source journal untouched.
        let (r_journal, recover) = backend.open_journal(&source_root, source_id, true).await;
        let r_runtime = Runtime::new(
            vec![ToolRegistration::External(Arc::new(DummyEchoTool("alpha")))],
            Arc::new(AllowTools::new(["alpha"])),
        )
        .unwrap();
        let source_reopened = Session::restore(
            Session::builder(MatrixClient::new([]), r_runtime)
                .session_id(source_id)
                .host(host.clone())
                .agent(initial_agent.clone())
                .journal_arc(r_journal.clone()),
            recover.unwrap(),
        )
        .await
        .unwrap();

        let fork_id = "matrix-row1-fork";
        let (fork_journal, _) = backend.open_journal(&fork_root, fork_id, false).await;
        let fork_runtime = Runtime::new(
            vec![ToolRegistration::External(Arc::new(DummyEchoTool("alpha")))],
            Arc::new(AllowTools::new(["alpha", "beta"])),
        )
        .unwrap();
        let forked = source_reopened
            .fork(
                Session::builder(
                    MatrixClient::new([PlannedTurn::Text("forked-reply".into())]),
                    fork_runtime,
                )
                .session_id(fork_id)
                .host(host.clone())
                .agent(initial_agent.clone())
                .journal_arc(fork_journal.clone()),
            )
            .await
            .unwrap();
        forked.start().await.unwrap();
        assert!(!forked.context_snapshot().unwrap().pending_epoch);
        assert_eq!(forked.context_snapshot().unwrap().epoch, initial_epoch);
        assert_eq!(forked.messages(), source_msgs);
        forked
            .replace_external_tools(vec![
                Arc::new(DummyEchoTool("alpha")),
                Arc::new(DummyEchoTool("beta")),
            ])
            .await
            .unwrap();
        forked.submit("fork turn").await.unwrap();
        let fork_snap = forked.context_snapshot().unwrap();
        assert_eq!(fork_snap.epoch, initial_epoch + 1);
        assert!(!fork_snap.pending_epoch);
        assert!(fork_snap.tools.iter().any(|t| t.name == "beta"));
        assert!(forked.messages().len() >= source_msgs.len() + 2);
        forked.close().await.unwrap();
        source_reopened.close().await.unwrap();
        drop(fork_journal);
        drop(r_journal);

        let src_after = backend.inspect_head(&source_root, source_id).await;
        assert_eq!(src_after.cursor, independent_head.cursor);
        let fork_head = backend.inspect_head(&fork_root, fork_id).await;
        assert_eq!(fork_head.cursor.epoch, initial_epoch + 1);
    }
}

#[derive(Default)]
struct InjectPromptAuditor {
    request_prepared: AtomicUsize,
    round_completed: AtomicUsize,
}

impl Auditor for InjectPromptAuditor {
    fn is_enabled(&self) -> bool {
        true
    }

    fn publish(&self, _: Moment, _: AuditBody) {}

    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> BoxFuture<'a, Result<Injection, AuditorError>> {
        Box::pin(async move {
            let mut injection = Injection::default();
            if moment == Moment::RequestPrepared
                && context.variables.get("auditor_injected").is_none()
            {
                self.request_prepared.fetch_add(1, Ordering::SeqCst);
                injection.variables = VariablesChange {
                    scoped_set: vec![ScopedVariableSet {
                        name: "auditor_injected".into(),
                        value: json!("patched_once"),
                        editors: None,
                        visibility: VariableVisibility::Visible,
                        persistence: VariablePersistence::Persisted,
                    }],
                    ..Default::default()
                };
            } else if moment == Moment::RoundCompleted {
                self.round_completed.fetch_add(1, Ordering::SeqCst);
            }
            Ok(injection)
        })
    }
}

#[tokio::test]
async fn matrix_row2_round_continuation_auditor_replacement_and_disconnect_file_and_sqlite() {
    for backend in DurableBackend::ALL {
        let dir = tempfile::tempdir().unwrap();
        let session_id = "matrix-row2";
        let (journal, _) = backend.open_journal(dir.path(), session_id, false).await;
        let auditor = Arc::new(InjectPromptAuditor::default());

        let client = Arc::new(MatrixClient::new([
            PlannedTurn::TransportError,
            PlannedTurn::Text("recovered-assistant".into()),
        ]));
        let runtime =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let session = Session::builder_arc(client.clone(), runtime)
            .session_id(session_id)
            .auditor(auditor.clone())
            .journal_arc(journal.clone())
            .build()
            .unwrap();
        session.start().await.unwrap();

        let err = session.submit("single user prompt").await.unwrap_err();
        assert!(matches!(err, Error::Transport), "{backend:?}: {err}");
        assert!(session.retry_ready());
        assert_eq!(auditor.request_prepared.load(Ordering::SeqCst), 1);
        assert_eq!(auditor.round_completed.load(Ordering::SeqCst), 0);
        session.close().await.unwrap();
        drop(journal);

        // Simulated disconnect: inspect persisted RoundContinuation independently,
        // then restore and resume once without duplicating RequestPrepared, user input, or response.
        let before_resume = backend.inspect_head(dir.path(), session_id).await;
        assert!(
            before_resume.checkpoint.recover.continuation.is_some(),
            "{backend:?} must persist RoundContinuation after transport failure"
        );

        let (resume_journal, recover) = backend.open_journal(dir.path(), session_id, true).await;
        let resume_runtime =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let resumed = Session::restore(
            Session::builder_arc(client.clone(), resume_runtime)
                .session_id(session_id)
                .auditor(auditor.clone())
                .journal_arc(resume_journal.clone()),
            recover.unwrap(),
        )
        .await
        .unwrap();
        resumed.start().await.unwrap();
        assert!(resumed.retry_ready());
        let outcome = resumed.resume().await.unwrap();
        assert_eq!(outcome.content, "recovered-assistant");
        assert!(!resumed.retry_ready());
        assert_eq!(auditor.request_prepared.load(Ordering::SeqCst), 1);
        assert_eq!(auditor.round_completed.load(Ordering::SeqCst), 1);
        assert_eq!(
            resumed.state().variables.get("auditor_injected"),
            Some(&json!("patched_once"))
        );
        let settled_msgs = resumed.messages();
        assert!(settled_msgs.len() >= 2);
        assert_eq!(client.requests.lock().unwrap().len(), 2);
        resumed.close().await.unwrap();
        drop(resume_journal);

        // Double restore verifies continuation stays cleared and nothing duplicates.
        let after_resume = backend.inspect_head(dir.path(), session_id).await;
        assert!(after_resume.checkpoint.recover.continuation.is_none());
        for pass in 1..=2 {
            let (r_journal, recover) = backend.open_journal(dir.path(), session_id, true).await;
            let r_runtime =
                Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
            let check_client = Arc::new(MatrixClient::new([]));
            let restored = Session::restore(
                Session::builder_arc(check_client.clone(), r_runtime)
                    .session_id(session_id)
                    .auditor(auditor.clone())
                    .journal_arc(r_journal.clone()),
                recover.unwrap(),
            )
            .await
            .unwrap();
            restored.start().await.unwrap();
            assert!(!restored.retry_ready(), "{backend:?} pass {pass}");
            assert_eq!(restored.messages(), settled_msgs);
            assert_eq!(
                restored.state().variables.get("auditor_injected"),
                Some(&json!("patched_once"))
            );
            assert!(check_client.requests.lock().unwrap().is_empty());
            restored.close().await.unwrap();
            drop(r_journal);
        }
    }
}

struct FastWriteTool {
    path: std::path::PathBuf,
    runs: Arc<AtomicUsize>,
    done: Arc<Notify>,
}

#[async_trait]
impl Tool for FastWriteTool {
    fn definition(&self) -> ToolDefinition {
        empty_tool_def("fast_write", "writes one receipt file")
    }

    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        let count = self.runs.fetch_add(1, Ordering::SeqCst) + 1;
        std::fs::write(&self.path, format!("run-{count}")).unwrap();
        self.done.notify_one();
        Ok(ToolOutput::text("fast_ok"))
    }
}

struct SlowBlockedTool {
    entered: Arc<Notify>,
    runs: Arc<AtomicUsize>,
}

#[async_trait]
impl Tool for SlowBlockedTool {
    fn definition(&self) -> ToolDefinition {
        empty_tool_def("slow_blocked", "waits until cancelled")
    }

    async fn execute(&self, _: Value, ctx: ToolContext) -> Result<ToolOutput, Error> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        self.entered.notify_one();
        ctx.cancellation.cancelled().await;
        Err(Error::Cancelled)
    }
}

struct DeniedCountedTool(Arc<AtomicUsize>);

#[async_trait]
impl Tool for DeniedCountedTool {
    fn definition(&self) -> ToolDefinition {
        empty_tool_def("denied_tool", "must stay unstarted")
    }

    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::text("should never run"))
    }
}

#[tokio::test]
async fn matrix_row3_parallel_tools_cancellation_and_effect_distinction_file_and_sqlite() {
    for backend in DurableBackend::ALL {
        let dir = tempfile::tempdir().unwrap();
        let receipt_path = dir.path().join("effect.txt");
        let fast_runs = Arc::new(AtomicUsize::new(0));
        let slow_runs = Arc::new(AtomicUsize::new(0));
        let denied_runs = Arc::new(AtomicUsize::new(0));
        let fast_done = Arc::new(Notify::new());
        let slow_entered = Arc::new(Notify::new());

        let make_runtime = || {
            Runtime::new(
                vec![
                    ToolRegistration::External(Arc::new(FastWriteTool {
                        path: receipt_path.clone(),
                        runs: fast_runs.clone(),
                        done: fast_done.clone(),
                    })),
                    ToolRegistration::External(Arc::new(SlowBlockedTool {
                        entered: slow_entered.clone(),
                        runs: slow_runs.clone(),
                    })),
                    ToolRegistration::External(Arc::new(DeniedCountedTool(denied_runs.clone()))),
                ],
                Arc::new(DeclarativePermission),
            )
            .unwrap()
        };

        let permissions = PermissionConfig {
            overrides: vec![
                Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("fast_write".into())),
                    args: vec![],
                    action: Action::Allow,
                },
                Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("slow_blocked".into())),
                    args: vec![],
                    action: Action::Allow,
                },
                Permission {
                    agent: None,
                    mode: None,
                    tool: Some(Matcher::Exact("denied_tool".into())),
                    args: vec![],
                    action: Action::Deny,
                },
            ],
            ..Default::default()
        };

        let session_id = "matrix-row3";
        let (journal, _) = backend.open_journal(dir.path(), session_id, false).await;
        let client = Arc::new(MatrixClient::new([PlannedTurn::ToolCalls(vec![
            ToolCall {
                provider_metadata: None,
                id: "c-fast".into(),
                name: "fast_write".into(),
                arguments: json!({}),
            },
            ToolCall {
                provider_metadata: None,
                id: "c-slow".into(),
                name: "slow_blocked".into(),
                arguments: json!({}),
            },
            ToolCall {
                provider_metadata: None,
                id: "c-denied".into(),
                name: "denied_tool".into(),
                arguments: json!({}),
            },
        ])]));
        let session = Session::builder_arc(client, make_runtime())
            .session_id(session_id)
            .permissions(permissions.clone())
            .journal_arc(journal.clone())
            .build()
            .unwrap();
        session.start().await.unwrap();

        let running = tokio::spawn({
            let session = session.clone();
            async move { session.submit("run parallel").await }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            fast_done.notified().await;
            slow_entered.notified().await;
        })
        .await
        .expect("parallel tools must enter before interrupt");
        session.interrupt();
        let outcome = tokio::time::timeout(Duration::from_secs(5), running)
            .await
            .expect("submit settles after interrupt")
            .unwrap();
        assert!(matches!(outcome, Err(Error::Cancelled)), "{outcome:?}");
        assert_eq!(fast_runs.load(Ordering::SeqCst), 1);
        assert_eq!(slow_runs.load(Ordering::SeqCst), 1);
        assert_eq!(denied_runs.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read_to_string(&receipt_path).unwrap(), "run-1");

        let execs = session.execution_snapshots();
        assert!(
            execs
                .iter()
                .any(|r| r.tool == "fast_write" && r.status == ExecutionStatus::Succeeded)
        );
        assert!(
            execs
                .iter()
                .any(|r| r.tool == "slow_blocked" && r.status == ExecutionStatus::Cancelled)
        );
        session.close().await.unwrap();
        drop(journal);

        let head = backend.inspect_head(dir.path(), session_id).await;
        assert!(head.checkpoint.recover.continuation.is_none());

        // Double restore never replays fast_write, slow_blocked, or denied_tool.
        for pass in 1..=2 {
            let (r_journal, recover) = backend.open_journal(dir.path(), session_id, true).await;
            let restored = Session::restore(
                Session::builder_arc(Arc::new(MatrixClient::new([])), make_runtime())
                    .session_id(session_id)
                    .permissions(permissions.clone())
                    .journal_arc(r_journal.clone()),
                recover.unwrap(),
            )
            .await
            .unwrap();
            restored.start().await.unwrap();
            assert_eq!(fast_runs.load(Ordering::SeqCst), 1, "{backend:?} pass {pass}");
            assert_eq!(slow_runs.load(Ordering::SeqCst), 1, "{backend:?} pass {pass}");
            assert_eq!(
                denied_runs.load(Ordering::SeqCst),
                0,
                "{backend:?} pass {pass}"
            );
            assert_eq!(std::fs::read_to_string(&receipt_path).unwrap(), "run-1");
            restored.close().await.unwrap();
            drop(r_journal);
        }
    }
}

#[tokio::test]
async fn matrix_row4_settlement_inbox_and_bounded_wake_priority_file_and_sqlite() {
    for backend in DurableBackend::ALL {
        let dir = tempfile::tempdir().unwrap();
        let session_id = "matrix-row4";
        let limits = Limits {
            max_consecutive_agent_wakes: 2,
            ..Limits::default()
        };
        let (journal, _) = backend.open_journal(dir.path(), session_id, false).await;
        let runtime =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let session = Session::builder_arc(
            Arc::new(MatrixClient::new([PlannedTurn::Text("settled-1".into())])),
            runtime,
        )
        .session_id(session_id)
        .limits(limits.clone())
        .journal_arc(journal.clone())
        .build()
        .unwrap();
        session.start().await.unwrap();
        session.submit("initial turn").await.unwrap();
        let mut recover = session.checkpoint().await.unwrap();
        session.close().await.unwrap();
        drop(journal);

        // Persist a synthetic prior AgentWakeReceipt into the durable backend to simulate
        // restart recovery right after bounded autonomous wake settlement.
        recover.state.consecutive_agent_wakes = 2;
        recover.state.last_agent_wake = Some(AgentWakeReceipt {
            epoch_id: 0,
            turn_id: 2,
            operation_id: "prior-wake".into(),
        });
        let (seed_journal, _) = backend.open_journal(dir.path(), session_id, true).await;
        seed_journal.commit(recover).await.unwrap();
        Journal::close(&*seed_journal).await.unwrap();
        drop(seed_journal);

        let before = backend.inspect_head(dir.path(), session_id).await;
        assert_eq!(before.checkpoint.recover.state.consecutive_agent_wakes, 2);
        assert!(before.checkpoint.recover.state.last_agent_wake.is_some());

        // Restore #1 preserves wake count bound (2) without re-triggering wake, and user submit resets it to 0.
        let (r1_journal, rec1) = backend.open_journal(dir.path(), session_id, true).await;
        let c1 = Arc::new(MatrixClient::new([PlannedTurn::Text(
            "user-priority-reply".into(),
        )]));
        let r1 = Session::restore(
            Session::builder_arc(
                c1.clone(),
                Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap(),
            )
            .session_id(session_id)
            .limits(limits.clone())
            .journal_arc(r1_journal.clone()),
            rec1.unwrap(),
        )
        .await
        .unwrap();
        r1.start().await.unwrap();
        assert_eq!(r1.state().consecutive_agent_wakes, 2);
        assert!(r1.state().last_agent_wake.is_some());
        assert_eq!(c1.requests.lock().unwrap().len(), 0);
        assert!(r1.inbox_snapshot().items.is_empty());

        let before_user_len = r1.messages().len();
        let out = r1.submit("priority user follow-up").await.unwrap();
        assert_eq!(out.content, "user-priority-reply");
        assert_eq!(r1.state().consecutive_agent_wakes, 0);
        let after_user_msgs = r1.messages();
        assert!(after_user_msgs.len() >= before_user_len + 2);
        r1.close().await.unwrap();
        drop(r1_journal);

        // Restore #2 observes settled state and stays quiescent without duplicate wakes.
        let (r2_journal, rec2) = backend.open_journal(dir.path(), session_id, true).await;
        let c2 = Arc::new(MatrixClient::new([]));
        let r2 = Session::restore(
            Session::builder_arc(
                c2.clone(),
                Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap(),
            )
            .session_id(session_id)
            .limits(limits)
            .journal_arc(r2_journal.clone()),
            rec2.unwrap(),
        )
        .await
        .unwrap();
        r2.start().await.unwrap();
        assert_eq!(r2.state().consecutive_agent_wakes, 0);
        assert!(r2.state().last_agent_wake.is_some());
        assert_eq!(r2.messages(), after_user_msgs);
        assert_eq!(c2.requests.lock().unwrap().len(), 0);
        r2.close().await.unwrap();
        drop(r2_journal);

        let after_head = backend.inspect_head(dir.path(), session_id).await;
        assert_eq!(
            after_head.checkpoint.recover.state.consecutive_agent_wakes,
            0
        );
    }
}

fn sample_inbox(agent_id: &AgentId, consumed: bool) -> DurableInbox {
    let carrier: AcceptedCarrier = serde_json::from_value(json!({
        "operation_id": "op-msg-1",
        "ordinal": 1,
        "body": "scoped child message",
        "source": {"external": {"identity": format!("child_{}", agent_id.as_str())}},
        "speaker": {"identity": format!("child_{}", agent_id.as_str())}
    }))
    .unwrap();
    let digest = format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&(
                &carrier.source,
                &carrier.body,
                &carrier.correspondent,
                &carrier.speaker
            ))
            .unwrap()
        )
    );
    let (revision, pending, status) = if consumed {
        (2, Vec::<AcceptedCarrier>::new(), "consumed")
    } else {
        (1, vec![carrier], "queued")
    };
    serde_json::from_value(json!({
        "revision": revision,
        "next_ordinal": 1,
        "pending": pending,
        "receipts": [{
            "receipt": {"operation_id": "op-msg-1", "ordinal": 1, "status": status},
            "digest": digest
        }]
    }))
    .unwrap()
}

struct CollabUsageView;

impl DelegateUsage for CollabUsageView {
    fn total(&self) -> Usage {
        Usage::default()
    }
}

fn worker_agent() -> AgentInfo {
    AgentInfo {
        name: "worker".into(),
        modes: vec![AgentMode {
            name: "worker".into(),
            description: String::new(),
            prompt: String::new(),
            role: AgentRole::SubAgent,
            permissions: vec![],
        }],
        tools: vec![],
        variables: Variable::default(),
        prompt_overrides: None,
        lifecycle_events: vec![],
        round_hooks: vec![],
        collaboration_events: vec![],
    }
}

struct CollabChildFactory {
    spawned: Option<tokio::sync::mpsc::UnboundedSender<Session>>,
}

#[async_trait]
impl ChildFactory for CollabChildFactory {
    async fn create(
        &self,
        _: Option<&str>,
        _: &str,
        _: Option<&str>,
        _: &str,
        processes: Arc<dyn ProcessControl>,
    ) -> Result<ChildSession, Error> {
        let runtime =
            Runtime::new(vec![], Arc::new(AllowTools::new(Vec::<String>::new()))).unwrap();
        let session = Session::builder(
            MatrixClient::new([PlannedTurn::Text("child settled reply".into())]),
            runtime,
        )
        .is_main(false)
        .session_id("child-owned-1")
        .agent(worker_agent())
        .processes_parent(processes)
        .build()
        .unwrap();
        if let Some(tx) = &self.spawned {
            let _ = tx.send(session.clone());
        }
        Ok(ChildSession {
            id: "child-owned-1".into(),
            session,
            mode: "worker".into(),
            ledger: Arc::new(CollabUsageView),
            auditor: Arc::new(NoopAuditor),
        })
    }
}

#[tokio::test]
async fn matrix_row5_collaboration_child_completion_ack_and_unlink_file_and_sqlite() {
    for backend in DurableBackend::ALL {
        let dir = tempfile::tempdir().unwrap();
        let parent_id = "matrix-row5-parent";
        let foreign_agent = AgentId::try_from("agt_fedcba9876543210".to_owned()).unwrap();

        let (journal, _) = backend.open_journal(dir.path(), parent_id, false).await;
        let children = Children::default();
        let (child_tx, mut child_rx) = tokio::sync::mpsc::unbounded_channel();
        let make_runtime = || {
            Runtime::new(
                vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
                Arc::new(AllowTools::new(["delegate"])),
            )
            .unwrap()
            .with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
                children.clone(),
                Arc::new(CollabChildFactory {
                    spawned: Some(child_tx.clone()),
                }),
            )))
        };

        // 1) Deliver child completion through Delegate and persist consumed communication sidecar.
        let parent_client = Arc::new(MatrixClient::new([
            PlannedTurn::ToolCalls(vec![ToolCall {
                provider_metadata: None,
                id: "call-delegate".into(),
                name: "delegate".into(),
                arguments: json!({"target": "worker", "mode": "worker", "input": "finish task"}),
            }]),
            PlannedTurn::Text("parent saw child completion".into()),
        ]));
        let parent_catalog = vec![worker_agent()];

        let parent = Session::builder_arc(parent_client, make_runtime())
            .session_id(parent_id)
            .catalog(parent_catalog.clone())
            .journal_arc(journal.clone())
            .build()
            .unwrap();
        parent.start().await.unwrap();
        let owner_agent = parent
            .state()
            .communication
            .as_ref()
            .expect("parent communication identity")
            .identity
            .agent_id
            .clone();
        let reply = parent.submit("run child").await.unwrap();
        assert_eq!(reply.content, "parent saw child completion");
        let child = tokio::time::timeout(Duration::from_secs(5), child_rx.recv())
            .await
            .unwrap()
            .expect("child session should be spawned");
        let mut activity = child.subscribe_activity();
        tokio::time::timeout(Duration::from_secs(5), async {
            while activity.borrow().outcome_sequence < 1 {
                activity.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert!(
            child.messages().iter().any(|item| matches!(
                item,
                ContentItem::Assistant { content, .. } if content == "child settled reply"
            )),
            "child delegate settled reply must be recorded before close"
        );
        parent.close_child("child-owned-1", "worker").await.unwrap();
        assert!(parent.inspect_child("child-owned-1", "worker").is_err());

        let queued = sample_inbox(&owner_agent, false);
        journal.commit_communication(&owner_agent, queued).await.unwrap();
        let consumed = sample_inbox(&owner_agent, true);
        journal
            .commit_communication(&owner_agent, consumed)
            .await
            .unwrap();
        assert!(journal.load_communication(&foreign_agent).await.is_err());

        parent.close().await.unwrap();
        children.close().await.unwrap();
        drop(journal);

        // 2) Double restore across File / SQLite verifies recipient scope, empty pending queue,
        // non-redelivery, and exact independent journal inspection.
        for pass in 1..=2 {
            let (r_journal, recover) = backend.open_journal(dir.path(), parent_id, true).await;
            let loaded_comm = r_journal
                .load_communication(&owner_agent)
                .await
                .unwrap()
                .expect("consumed communication must persist");
            assert!(loaded_comm.pending.is_empty(), "{backend:?} pass {pass}");
            assert_eq!(
                loaded_comm.receipts[0].receipt.status,
                DeliveryStatus::Consumed
            );
            let inspected = backend
                .inspect_communication(dir.path(), parent_id, &owner_agent)
                .await;
            assert_eq!(inspected, loaded_comm);

            let child_pool = Children::default();
            let runtime = Runtime::new(
                vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
                Arc::new(AllowTools::new(["delegate"])),
            )
            .unwrap()
            .with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
                child_pool.clone(),
                Arc::new(CollabChildFactory { spawned: None }),
            )));
            let check_client = Arc::new(MatrixClient::new([]));
            let restored = Session::restore(
                Session::builder_arc(check_client.clone(), runtime)
                    .session_id(parent_id)
                    .catalog(parent_catalog.clone())
                    .journal_arc(r_journal.clone()),
                recover.unwrap(),
            )
            .await
            .unwrap();
            restored.start().await.unwrap();
            assert!(check_client.requests.lock().unwrap().is_empty());
            assert!(restored.inspect_child("child-owned-1", "worker").is_err());
            restored.close().await.unwrap();
            child_pool.close().await.unwrap();
            drop(r_journal);
        }
    }
}

#[tokio::test]
async fn matrix_row6_slow_collector_non_blocking_file_and_sqlite() {
    for backend in DurableBackend::ALL {
        let dir = tempfile::tempdir().unwrap();
        let session_id = "matrix-row6";
        let (collector, _unpolled_rx) = LifecycleCollector::new(1);
        let auditor: Arc<dyn Auditor> =
            Arc::new(ObservingAuditor::new(Arc::new(NoopAuditor), collector.clone()));

        let (journal, _) = backend.open_journal(dir.path(), session_id, false).await;
        let client = Arc::new(MatrixClient::new([
            PlannedTurn::ToolCalls(vec![ToolCall {
                provider_metadata: None,
                id: "c1".into(),
                name: "ping".into(),
                arguments: json!({}),
            }]),
            PlannedTurn::Text("turn-1-ok".into()),
            PlannedTurn::ToolCalls(vec![ToolCall {
                provider_metadata: None,
                id: "c2".into(),
                name: "ping".into(),
                arguments: json!({}),
            }]),
            PlannedTurn::Text("turn-2-ok".into()),
            PlannedTurn::ToolCalls(vec![ToolCall {
                provider_metadata: None,
                id: "c3".into(),
                name: "ping".into(),
                arguments: json!({}),
            }]),
            PlannedTurn::Text("turn-3-ok".into()),
            PlannedTurn::Text("turn-4-ok".into()),
        ]));
        let make_runtime = || {
            Runtime::new(
                vec![ToolRegistration::External(Arc::new(DummyEchoTool("ping")))],
                Arc::new(AllowTools::new(["ping"])),
            )
            .unwrap()
        };
        let session = Session::builder_arc(client, make_runtime())
            .session_id(session_id)
            .auditor(auditor.clone())
            .journal_arc(journal.clone())
            .build()
            .unwrap();
        session.start().await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            for idx in 1..=4 {
                let reply = session.submit(format!("turn {idx}")).await.unwrap();
                assert_eq!(reply.content, format!("turn-{idx}-ok"));
            }
        })
        .await
        .expect("slow unpolled lifecycle collector must never stall execution");

        assert!(
            collector.metrics().dropped_full > 0,
            "{backend:?}: full collector must exercise non-blocking drops"
        );
        let expected_msgs = session.messages();
        session.close().await.unwrap();
        drop(journal);

        let head = backend.inspect_head(dir.path(), session_id).await;
        assert_eq!(head.checkpoint.recover.state.last_turn_id(), 4);

        for pass in 1..=2 {
            let (r_journal, recover) = backend.open_journal(dir.path(), session_id, true).await;
            let restored = Session::restore(
                Session::builder_arc(Arc::new(MatrixClient::new([])), make_runtime())
                    .session_id(session_id)
                    .auditor(auditor.clone())
                    .journal_arc(r_journal.clone()),
                recover.unwrap(),
            )
            .await
            .unwrap();
            restored.start().await.unwrap();
            assert_eq!(restored.messages(), expected_msgs, "{backend:?} pass {pass}");
            restored.close().await.unwrap();
            drop(r_journal);
        }
    }
}
