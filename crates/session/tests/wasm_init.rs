#![cfg(feature = "wasm")]
//! Init is an independently admitted lifecycle invocation, fenced by the Journal.
use crate::typed_agent_fixture::{READY_INIT_BODY, resolved_component};
use microcrab_protocol::{Response, ToolCall, Usage};
use microcrab_session::{
    Auditor, Client, Error, Session, SessionBuilder,
    context::{Content, ContentItem},
    policy::{Action, InvocationSubject, PermissionConfig},
    runtime::{
        Runtime, ToolRegistration,
        journal::{AgentInitStatus, Journal, MemoryJournal, Recover},
        tool::AllowTools,
        wasm::{WasmAgent, WasmLimits},
    },
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Model {
    calls: AtomicUsize,
    fail_first_request: bool,
    invoke: bool,
    prefix: String,
    outputs: Mutex<Vec<String>>,
    captured: Mutex<std::collections::BTreeSet<String>>,
}
#[async_trait::async_trait]
impl Client for Model {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        for item in &content.items {
            if let ContentItem::Tool {
                call_id, content, ..
            } = item
                && call_id.starts_with(&format!("{}-", self.prefix))
                && self.captured.lock().unwrap().insert(call_id.clone())
            {
                self.outputs.lock().unwrap().push(content.clone());
            }
        }
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_first_request && call == 0 {
            return Err(microcrab_generate_transport::Error::Transport);
        }
        Ok(Response {
            provider_metadata: None,
            content: "done".into(),
            tool_calls: if self.invoke && call.is_multiple_of(2) {
                vec![ToolCall {
                    provider_metadata: None,
                    id: format!("{}-{call}", self.prefix),
                    name: "echo".into(),
                    arguments: serde_json::json!({}),
                }]
            } else {
                vec![]
            },
            usage: Usage::default(),
        })
    }
}
#[derive(Default)]
struct RecordingJournal {
    memory: MemoryJournal,
    commits: Mutex<Vec<Recover>>,
    initial_epochs: Mutex<Vec<u64>>,
    interrupt_after_commit: Mutex<Option<Session>>,
}
#[async_trait::async_trait]
impl Journal for RecordingJournal {
    async fn commit_boundary(
        &self,
        recover: Recover,
        boundary: microcrab_session::NavigationBoundary,
    ) -> Result<(), Error> {
        if boundary == microcrab_session::NavigationBoundary::EpochInitial {
            assert!(!recover.context.pending_epoch);
            assert!(!recover.state.agent_initialization_pending);
            self.initial_epochs
                .lock()
                .unwrap()
                .push(recover.context.epoch);
        }
        self.commit(recover).await
    }

    async fn commit(&self, recover: Recover) -> Result<(), Error> {
        self.memory.commit(recover.clone()).await?;
        self.commits.lock().unwrap().push(recover);
        if let Some(session) = self.interrupt_after_commit.lock().unwrap().take() {
            session.interrupt();
        }
        Ok(())
    }
}
fn bytes(init: &str) -> Vec<u8> {
    bytes_with_invoke_guard(init, "")
}

fn bytes_with_invoke_guard(init: &str, guard: &str) -> Vec<u8> {
    let catalog = r#"[{"name":"init-fixture","modes":[{"name":"execute","role":"both"}],"variables":{},"tools":[{"name":"echo","description":"fixture","parameters":{"type":"object"}}]}]"#;
    resolved_component(&fixture_source(catalog, guard), init, catalog)
}

fn fixture_source(catalog: &str, guard: &str) -> String {
    let escaped: String = catalog
        .bytes()
        .map(|byte| format!("\\{byte:02x}"))
        .collect();
    format!(
        r#"(component
      (core module $m
        (memory (export "memory") 2)
        (global $heap (mut i32) (i32.const 4096))
        (global $counter (mut i32) (i32.const 0))
        (data (i32.const 128) "{escaped}")
        (data (i32.const 2048) "missing_feature")
        (data (i32.const 2080) "Host lacks required setup")
        (func (export "realloc") (param i32 i32 i32 i32) (result i32)
          (local $old i32)
          global.get $heap
          local.get 2 i32.const 1 i32.sub i32.add
          i32.const 0 local.get 2 i32.sub i32.and
          local.tee $old
          local.get 3 i32.add global.set $heap local.get $old)
        (func (export "describe") (param i32 i32) (result i32)
          ;; The alternate test Host supplies a long description.
          i32.const 12 local.get 1 i32.const 1024 i32.gt_u i32.store
          i32.const 0 i32.const 0 i32.store
          i32.const 4 i32.const 128 i32.store
          i32.const 8 i32.const {length} i32.store i32.const 0)
        (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32)
          global.get $counter i32.const 1 i32.add global.set $counter
          {guard}
          i32.const 3072 global.get $counter i32.const 48 i32.add i32.store8
          i32.const 16 i32.const 0 i32.store
          i32.const 20 i32.const 3072 i32.store
          i32.const 24 i32.const 1 i32.store i32.const 16))
      (core instance $i (instantiate $m))
      (func (export "describe") (param "host-info" string) (result (result string (error string)))
        (canon lift (core func $i "describe") (memory (core memory $i "memory")) (realloc (core func $i "realloc"))))
      (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
        (result (result string (error string)))
        (canon lift (core func $i "invoke") (memory (core memory $i "memory")) (realloc (core func $i "realloc")))))"#,
        length = catalog.len()
    )
}
fn builder(bytes: &[u8], model: Arc<Model>, journal: Arc<RecordingJournal>) -> SessionBuilder {
    projected_builder(bytes, model, journal, true)
}

fn projected_builder(
    bytes: &[u8],
    model: Arc<Model>,
    journal: Arc<RecordingJournal>,
    expose: bool,
) -> SessionBuilder {
    let host = Arc::new(
        microcrab_host_native::NativeHost::new_filesystem(
            std::env::current_dir().unwrap(),
            Default::default(),
        )
        .unwrap(),
    );
    let agent = WasmAgent::load(bytes, WasmLimits::default(), host).unwrap();
    let permission: Arc<dyn microcrab_session::policy::SessionPermission> =
        Arc::new(AllowTools::new(["echo"]));
    let permissions = PermissionConfig {
        overrides: permission.initial_overrides(),
        ..Default::default()
    };
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .filter(|_| expose)
            .map(ToolRegistration::Wasm)
            .collect(),
        permission,
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    Session::builder_arc(model, runtime)
        .permissions(permissions)
        .journal_arc(journal)
}

#[tokio::test]
async fn interruption_after_startup_checkpoint_resumes_only_before_intent() {
    let journal = Arc::new(RecordingJournal::default());
    let session = builder(
        &bytes(READY_INIT_BODY),
        Arc::new(Model::default()),
        journal.clone(),
    )
    .session_id("cancel-before-intent")
    .build()
    .unwrap();
    *journal.interrupt_after_commit.lock().unwrap() = Some(session.clone());
    assert!(matches!(session.start().await, Err(Error::Cancelled)));
    assert!(session.state().agent_init.is_empty());
    assert!(journal.initial_epochs.lock().unwrap().is_empty());
    session.start().await.unwrap();
    session.start().await.unwrap();
    assert_eq!(session.state().agent_init[0].attempt, 1);
    assert_eq!(journal.initial_epochs.lock().unwrap().len(), 1);
    session.close().await.unwrap();
}

#[tokio::test]
async fn intent_precedes_ready_and_repeated_start_does_not_repeat_init() {
    let journal = Arc::new(RecordingJournal::default());
    let model = Arc::new(Model::default());
    let session = builder(&bytes(READY_INIT_BODY), model.clone(), journal.clone())
        .build()
        .unwrap();
    session.start().await.unwrap();
    session.start().await.unwrap();
    {
        let commits = journal.commits.lock().unwrap();
        let evidence: Vec<_> = commits
            .iter()
            .filter_map(|recover| recover.state.agent_init.first())
            .collect();
        assert!(matches!(evidence[0].status, AgentInitStatus::Intent));
        assert!(matches!(
            evidence.last().unwrap().status,
            AgentInitStatus::Ready
        ));
        assert!(evidence.iter().all(|record| record.attempt == 1));
    }
    let rows = session.execution_snapshots();
    assert_eq!(rows.len(), 1);
    assert!(matches!(
        rows[0].subject,
        InvocationSubject::AgentInit { attempt: 1, .. }
    ));
    assert!(rows[0].tool.is_empty());
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);
    session.close().await.unwrap();
}

#[tokio::test]
async fn typed_failure_blocks_model_and_automatic_retry() {
    let body = r#"
      i32.const 0 i32.const 1 i32.store
      i32.const 4 i32.const 2048 i32.store
      i32.const 8 i32.const 15 i32.store
      i32.const 12 i32.const 2080 i32.store
      i32.const 16 i32.const 25 i32.store
      i32.const 0"#;
    let model = Arc::new(Model::default());
    let session = builder(
        &bytes(body),
        model.clone(),
        Arc::new(RecordingJournal::default()),
    )
    .build()
    .unwrap();
    for _ in 0..2 {
        let Error::ToolFailure(failure) = session.start().await.unwrap_err() else {
            panic!("typed init failure")
        };
        assert_eq!(failure.code, "missing_feature");
        assert_eq!(failure.message, "Host lacks required setup");
    }
    let failure = session
        .prepare_fork(None)
        .await
        .err()
        .expect("failed creation cannot fork");
    assert!(failure.to_string().contains("source Agent initialization"));
    assert!(session.submit("must not reach the model").await.is_err());
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);
    assert_eq!(session.state().agent_init[0].attempt, 1);
    assert!(session.retry_agent_init().await.is_err());
    assert_eq!(session.state().agent_init[0].attempt, 2);
    session.close().await.unwrap();
}

#[tokio::test]
async fn recovered_unknown_intent_requires_explicit_retry() {
    let component = bytes(READY_INIT_BODY);
    let journal = Arc::new(RecordingJournal::default());
    let original = builder(&component, Arc::new(Model::default()), journal.clone())
        .build()
        .unwrap();
    original.start().await.unwrap();
    let mut recover = journal.memory.latest().unwrap();
    recover.state.agent_init[0].status = AgentInitStatus::Intent;
    original.close().await.unwrap();
    let model = Arc::new(Model::default());
    let restored = Session::restore(
        builder(
            &component,
            model.clone(),
            Arc::new(RecordingJournal::default()),
        ),
        recover,
    )
    .await
    .unwrap();
    let Error::ToolFailure(failure) = restored.start().await.unwrap_err() else {
        panic!("unknown init must block")
    };
    assert_eq!(failure.code, "init_outcome_unknown");
    assert_eq!(restored.state().agent_init[0].attempt, 1);
    restored.retry_agent_init().await.unwrap();
    assert_eq!(restored.state().agent_init[0].attempt, 2);
    assert!(matches!(
        restored.state().agent_init[0].status,
        AgentInitStatus::Ready
    ));
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);
    restored.close().await.unwrap();
}

#[tokio::test]
async fn trapped_init_is_failed_and_cannot_be_reentered_automatically() {
    let session = builder(
        &bytes("unreachable"),
        Arc::new(Model::default()),
        Arc::new(RecordingJournal::default()),
    )
    .build()
    .unwrap();
    assert!(session.start().await.is_err());
    assert!(matches!(
        session.state().agent_init[0].status,
        AgentInitStatus::Failed { .. }
    ));
    assert!(session.start().await.is_err());
    assert_eq!(session.state().agent_init[0].attempt, 1);
    session.close().await.unwrap();
}

fn counting_init() -> String {
    READY_INIT_BODY.replacen(
        "(local $result i32)",
        "(local $result i32) i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 call $invoke drop",
        1,
    )
}
fn invoking_model() -> Arc<Model> {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    Arc::new(Model {
        invoke: true,
        prefix: format!("fixture-{}", NEXT.fetch_add(1, Ordering::SeqCst)),
        ..Model::default()
    })
}
#[tokio::test]
async fn creation_origin_distinguishes_new_and_cold_fork_owners() {
    // Increment once for New and twice for Fork. The first ordinary invocation
    // returns the next number.
    let body = READY_INIT_BODY.replacen(
        "(local $result i32)",
        r#"(local $result i32)
        loop $again
          i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 i32.const 0 call $invoke drop
          local.get $origin i32.const 1 i32.sub local.tee $origin
          i32.const 0 i32.ge_s br_if $again
        end"#,
        1,
    );
    let component = bytes(&body);
    let make = |id: &str, model| {
        builder(&component, model, Arc::new(RecordingJournal::default())).session_id(id.to_owned())
    };
    let model = invoking_model();
    let source = make("origin-source", model.clone()).build().unwrap();
    source.submit("new owner").await.unwrap();
    assert_eq!(*model.outputs.lock().unwrap(), ["2"]);
    let fork = source
        .fork(make("origin-fork", invoking_model()))
        .await
        .unwrap();
    let saved = fork.checkpoint().await.unwrap();
    fork.close().await.unwrap();
    let model = invoking_model();
    let reopened = Session::restore(make("origin-fork", model.clone()), saved)
        .await
        .unwrap();
    reopened.submit("fork owner").await.unwrap();
    assert_eq!(*model.outputs.lock().unwrap(), ["3"]);
    reopened.close().await.unwrap();
    source.close().await.unwrap();
}

#[tokio::test]
async fn wasm_recovery_never_reenters_the_creation_callback() {
    let component = bytes_with_invoke_guard(
        &counting_init(),
        "global.get $counter i32.const 3 i32.eq if unreachable end",
    );
    let model = invoking_model();
    let session = builder(
        &component,
        model.clone(),
        Arc::new(RecordingJournal::default()),
    )
    .build()
    .unwrap();
    session
        .submit("initialized Store returns two")
        .await
        .unwrap();
    let epoch = session.state().epoch_id;
    session.submit("trap on the third increment").await.unwrap();
    session
        .submit("replacement Store starts from zero without reentering init")
        .await
        .unwrap();
    let outputs = model.outputs.lock().unwrap().clone();
    assert_eq!(outputs[0], "2");
    let trap: serde_json::Value = serde_json::from_str(&outputs[1]).unwrap();
    assert_eq!(trap["diagnostic"]["code"], "wasm_trap");
    assert_eq!(outputs[2], "1");
    assert_eq!(session.state().epoch_id, epoch);
    assert_eq!(session.state().agent_init[0].attempt, 1);
    assert_eq!(
        session
            .execution_snapshots()
            .iter()
            .filter(|row| matches!(row.subject, InvocationSubject::AgentInit { .. }))
            .count(),
        1
    );
    session.close().await.unwrap();
}

#[tokio::test]
async fn fork_certifies_only_a_materialized_destination_epoch_before_first_input() {
    let component = bytes(READY_INIT_BODY);
    let make = |journal| builder(&component, Arc::new(Model::default()), journal);
    let source = make(Arc::new(RecordingJournal::default()))
        .session_id("origin")
        .build()
        .unwrap();
    source.start().await.unwrap();
    source.submit("source input").await.unwrap();
    for pending in [false, true] {
        if pending {
            source
                .compact("summary", serde_json::json!({}))
                .await
                .unwrap();
        }
        let journal = Arc::new(RecordingJournal::default());
        let fork = source
            .fork(make(journal.clone()).session_id("destination"))
            .await
            .unwrap();
        assert_eq!(fork.context_snapshot().unwrap().pending_epoch, pending);
        fork.start().await.unwrap();
        assert_eq!(
            journal.initial_epochs.lock().unwrap().len(),
            usize::from(!pending)
        );
        fork.submit("first destination input").await.unwrap();
        assert_eq!(
            *journal.initial_epochs.lock().unwrap(),
            vec![fork.state().epoch_id]
        );
        fork.close().await.unwrap();
    }
    source.close().await.unwrap();
}

#[tokio::test]
async fn historical_exclusions_cannot_override_frozen_tool_ownership() {
    let component = bytes(READY_INIT_BODY);
    let make = || {
        builder(
            &component,
            Arc::new(Model::default()),
            Arc::new(RecordingJournal::default()),
        )
    };
    let source = make().build().unwrap();
    source.start().await.unwrap();
    let mut checkpoint = source.checkpoint().await.unwrap();
    let epoch = checkpoint.context.epoch;
    checkpoint.state.agent_init[0].excluded_tools = vec!["echo".into()];
    let wire = serde_json::to_vec(&checkpoint).unwrap();
    source.close().await.unwrap();

    let restored = Session::restore(make(), serde_json::from_slice(&wire).unwrap())
        .await
        .unwrap();
    restored.start().await.unwrap();
    let live = restored.checkpoint().await.unwrap();
    assert_eq!(live.context.epoch, epoch);
    assert!(live.context.tools.iter().any(|tool| tool.name == "echo"));
    assert_eq!(live.state.agent_init[0].excluded_tools, ["echo"]);
    assert_eq!(live.state.agent_init[0].attempt, 1);
    restored.close().await.unwrap();
}

#[tokio::test]
#[ignore = "requires MICROCRAB_UNIVERSAL_WASM"]
async fn maintained_universal_reconciles_host_projection_before_fork_and_restore() {
    use microcrab_host_api::Host;
    let component = std::fs::read(std::env::var_os("MICROCRAB_UNIVERSAL_WASM").unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let make = |process: bool| {
        let host: Arc<dyn Host> = if process {
            Arc::new(
                microcrab_host_native::NativeHost::new(root.path(), Default::default()).unwrap(),
            )
        } else {
            Arc::new(
                microcrab_host_native::NativeHost::new_filesystem(root.path(), Default::default())
                    .unwrap(),
            )
        };
        let agent = WasmAgent::load(&component, WasmLimits::default(), host.clone()).unwrap();
        let info = agent.agents()[0].clone();
        assert_eq!(!info.tools.is_empty(), process);
        assert_eq!(!info.modes[0].permissions.is_empty(), process);
        let runtime = Runtime::new(
            agent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(AllowTools::new(["send_message"])),
        )
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
        Session::builder(Model::default(), runtime)
            .agent(info)
            .host(host)
            .permissions(PermissionConfig {
                ..Default::default()
            })
            .journal_arc(Arc::new(RecordingJournal::default()))
    };
    let source = make(true).session_id("full-host").build().unwrap();
    source.submit("retained request").await.unwrap();
    let before = source.checkpoint().await.unwrap();
    let name = before.agent.as_ref().unwrap().current().unwrap().tools[0]
        .name
        .clone();
    let fork = source
        .fork(make(false).session_id("restricted-host"))
        .await
        .unwrap();
    fork.start().await.unwrap();
    let pending = fork.context_snapshot().unwrap();
    assert!(pending.pending_epoch);
    assert!(!pending.tools.iter().any(|tool| tool.name == name));
    assert!(pending.system.contains("Shell execution is unavailable"));
    assert_ne!(pending.system, before.context.system);
    fork.submit("keep talking").await.unwrap();
    let restricted = fork.checkpoint().await.unwrap();
    assert_eq!(restricted.context.epoch, before.context.epoch + 1);
    assert!(
        restricted.agent.as_ref().unwrap().current().unwrap().modes[0]
            .permissions
            .is_empty()
    );
    fork.close().await.unwrap();
    let same = Session::restore(make(false).session_id("restricted-host"), restricted)
        .await
        .unwrap();
    same.start().await.unwrap();
    let unchanged = same.checkpoint().await.unwrap();
    assert!(!unchanged.context.pending_epoch);
    assert_eq!(unchanged.context.epoch, before.context.epoch + 1);
    same.close().await.unwrap();
    let restored = Session::restore(make(true).session_id("restricted-host"), unchanged)
        .await
        .unwrap();
    restored.submit("back on full host").await.unwrap();
    let after = restored.checkpoint().await.unwrap();
    assert_eq!(after.context.epoch, before.context.epoch + 2);
    assert_eq!(after.context.system, before.context.system);
    assert_eq!(after.context.tools, before.context.tools);
    assert_eq!(after.state.agent_init[0].attempt, 1);
    assert_eq!(
        source.context_snapshot().unwrap().system,
        before.context.system
    );
    restored.close().await.unwrap();
    source.close().await.unwrap();
}

#[tokio::test]
#[ignore = "requires MICROCRAB_COMUX_WASM and a NativeHost with a supported shell or multiplexer"]
async fn maintained_comux_projects_only_the_backend_selected_at_creation() {
    use crate::typed_agent_fixture::resolve_guest;
    use microcrab_host_api::ProcessApi;
    use microcrab_session::runtime::tool::DenyAll;
    use std::collections::BTreeSet;
    let component = std::fs::read(std::env::var_os("MICROCRAB_COMUX_WASM").unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let host =
        Arc::new(microcrab_host_native::NativeHost::new(root.path(), Default::default()).unwrap());
    let agent = resolve_guest(&component, host.clone(), "comux", "collab", None).await;
    let runtime = Runtime::new(
        agent
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(DenyAll),
    )
    .unwrap()
    .with_agent_binding(agent.lifecycle())
    .unwrap();
    let session = Session::builder(Model::default(), runtime)
        .session_id("comux-startup")
        .agent(agent.agents()[0].clone())
        .host(host.clone())
        .build()
        .unwrap();
    session.select_mode("collab").await.unwrap();
    session.start().await.unwrap();
    let env = session.state_handle().extract("comux_env").unwrap();
    let mut expected = match env["backend"].as_str().unwrap() {
        "degraded_shell" => {
            assert_eq!(env["degraded"], true);
            BTreeSet::from([env["tool"].as_str().unwrap()])
        }
        "zellij" | "rmux" | "tmux" => {
            assert_eq!(env["degraded"], false);
            BTreeSet::from([
                "mux_create_session",
                "mux_close_session",
                "mux_list_panes",
                "mux_snapshot",
                "mux_run_command",
                "mux_send_input",
                "mux_wait_for",
                "mux_manage_layout",
            ])
        }
        other => panic!("unexpected CoMux backend {other}"),
    };
    let projected = agent.agents()[0]
        .tools
        .iter()
        .map(|tool| tool.name.as_str());
    assert_eq!(projected.collect::<BTreeSet<_>>(), expected);
    // Interactive Sessions also advertise the native communication tool.
    expected.insert("send_message");
    let tools = session.context_snapshot().unwrap().tools;
    let advertised = tools.iter().map(|tool| tool.name.as_str());
    assert_eq!(advertised.collect::<BTreeSet<_>>(), expected);
    session.close().await.unwrap();
    assert!(!ProcessApi::has_running_processes(host.as_ref()));
}

struct ProbeHost(std::sync::atomic::AtomicBool);
impl microcrab_host_api::ProcessApi for ProbeHost {}
impl microcrab_host_api::FsApi for ProbeHost {}
impl microcrab_host_api::NetApi for ProbeHost {}
impl microcrab_host_api::ShellApi for ProbeHost {}
impl microcrab_host_api::HostAPI for ProbeHost {}
#[async_trait::async_trait]
impl microcrab_host_api::Host for ProbeHost {
    fn info(&self) -> Result<microcrab_host_api::HostInfo, microcrab_host_api::ToolError> {
        Ok(microcrab_host_api::HostInfo {
            os_family: microcrab_host_api::OsFamily::Other,
            os: "probe".into(),
            arch: "wasm32".into(),
            shell: String::new(),
            path_separator: "/".into(),
            newline: "\n".into(),
            capabilities: vec![],
            resources: None,
            virtual_shell: None,
            description: self.0.load(Ordering::SeqCst).then(|| "x".repeat(1024)),
        })
    }
}

#[tokio::test]
async fn restored_resolve_receives_only_persisted_visible_values_under_the_exact_pin() {
    use microcrab_protocol::{
        ScopedVariableSet, VariablePersistence, VariableVisibility, VariablesChange,
    };
    use microcrab_session::runtime::wasm::ResolveBootstrap;
    use serde_json::json;
    let catalog = r#"[{"name":"init-fixture","modes":[{"name":"execute","role":"both"}],"variables":{},"tools":[]}]"#;
    let expected = r#"{"probe":42}"#;
    let checks: String = expected.bytes().enumerate().map(|(i, byte)| format!(
        "(if (i32.ne (i32.load8_u offset={i} (local.get 4)) (i32.const {byte})) (then unreachable))\n"
    )).collect();
    let text = crate::typed_agent_fixture::resolved_text(
        &fixture_source(catalog, ""),
        READY_INIT_BODY,
        catalog,
        0,
        true,
    );
    let body = format!(
        r#"
        call $probe local.set $result
        (if (i32.load 1 offset=12 (local.get $result)) (then
          (if (i32.ne (local.get 5) (i32.const {})) (then unreachable))
          {checks}
        ) (else (if (i32.ne (local.get 5) (i32.const 2)) (then unreachable))))
        local.get $result"#,
        expected.len()
    );
    assert!(text.contains("call $probe local.tee $result"));
    let text = text.replacen("call $probe local.tee $result", &body, 1);
    let component = wat::parse_str(text).unwrap();
    let host = Arc::new(ProbeHost(false.into()));
    let guest = WasmAgent::load(&component, WasmLimits::default(), host.clone()).unwrap();
    let runtime = Runtime::new(vec![], Arc::new(AllowTools::new(["echo"])))
        .unwrap()
        .with_agent_binding(guest.lifecycle())
        .unwrap();
    let session = Session::builder(Model::default(), runtime)
        .agent(guest.agents()[0].clone())
        .host(host.clone())
        .journal(RecordingJournal::default())
        .permissions(PermissionConfig {
            ..Default::default()
        })
        .build()
        .unwrap();
    session.start().await.unwrap();
    let state = session.state_handle();
    state.inject("probe", json!(42)).await.unwrap();
    state
        .change(VariablesChange {
            scoped_set: vec![
                ScopedVariableSet {
                    name: "private_note".into(),
                    value: json!("not for Resolve"),
                    editors: None,
                    visibility: VariableVisibility::Invisible,
                    persistence: VariablePersistence::Persisted,
                },
                ScopedVariableSet {
                    name: "transient".into(),
                    value: json!(1),
                    editors: None,
                    visibility: VariableVisibility::Invisible,
                    persistence: VariablePersistence::Ephemeral,
                },
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    state
        .prepare_secret_write(std::collections::BTreeMap::from([(
            "test_secret".into(),
            "fixture-only".into(),
        )]))
        .await
        .unwrap()
        .commit()
        .unwrap();
    let recover = session.checkpoint().await.unwrap();
    assert!(recover.state.variables.get_all("private_note").is_some());
    let view = ResolveBootstrap::from_recover(&recover).unwrap();
    let load = |bytes: &[u8], mode: &str, limits| {
        WasmAgent::load_restored(
            bytes,
            limits,
            Arc::new(ProbeHost(true.into())),
            "init-fixture",
            mode,
            &view,
        )
    };
    load(&component, "execute", WasmLimits::default()).unwrap();
    let destination = Arc::new(ProbeHost(true.into()));
    let prepared = WasmAgent::prepare_restored(
        &component,
        WasmLimits::default(),
        destination.clone(),
        "init-fixture",
        "execute",
        &view,
    )
    .unwrap();
    let mut invocation = microcrab_session::runtime::tool::ToolContext::detached(
        microcrab_session::SessionState::new(Default::default()),
        Default::default(),
    );
    invocation.session_id = "restore-fixture".into();
    invocation.processes = microcrab_session::execution::process::ProcessRegistry::new(
        invocation.session_id.clone(),
        Some(destination),
        Default::default(),
    );
    invocation.agent = "init-fixture".into();
    invocation.mode = Some("execute".into());
    invocation.subject = prepared.resolution_subject();
    invocation.call_id = "restore-resolve".into();
    invocation.ensure_detached_execution().unwrap();
    let destination_runtime =
        Runtime::new(vec![], Arc::new(microcrab_session::runtime::tool::DenyAll)).unwrap();
    let resolved = prepared
        .resolve(&destination_runtime, invocation.clone())
        .await
        .unwrap();
    assert_eq!(resolved.agents()[0].name, "init-fixture");
    invocation
        .complete_detached_output(&microcrab_session::runtime::execution::ToolOutput::text(
            "resolved",
        ))
        .await
        .unwrap();
    for (bytes, mode) in [(&component[..], "other"), (&[1, 2, 3][..], "execute")] {
        let err = load(bytes, mode, WasmLimits::default()).err().unwrap();
        assert!(
            err.to_string().contains("exact retained component"),
            "{err}"
        );
    }
    let limits = WasmLimits {
        max_input_bytes: expected.len() - 1,
        ..Default::default()
    };
    assert!(matches!(
        load(&component, "execute", limits),
        Err(Error::Limit(_))
    ));
    let capture = session.prepare_fork(Some("execute")).await.unwrap();
    state.inject("probe", json!(99)).await.unwrap();
    let fork_host = Arc::new(ProbeHost(true.into()));
    let fork_guest = WasmAgent::load_restored(
        &component,
        WasmLimits::default(),
        fork_host.clone(),
        "init-fixture",
        "execute",
        &capture.resolve_bootstrap().unwrap(),
    )
    .unwrap();
    let fork_runtime = Runtime::new(vec![], Arc::new(AllowTools::new(["echo"])))
        .unwrap()
        .with_agent_binding(fork_guest.lifecycle())
        .unwrap();
    let fork = capture
        .build(
            Session::builder(Model::default(), fork_runtime)
                .agent(fork_guest.agents()[0].clone())
                .session_id("snapshot-fork")
                .host(fork_host)
                .journal(RecordingJournal::default())
                .permissions(PermissionConfig {
                    ..Default::default()
                }),
        )
        .await
        .unwrap();
    assert!(fork.state().unstarted_agent_fork());
    fork.start().await.unwrap();
    assert_eq!(fork.state_handle().extract("probe"), Some(json!(42)));
    assert_eq!(state.extract("probe"), Some(json!(99)));
    assert!(fork.state().variables.get_all("test_secret").is_none());
    assert!(fork.state().variables.get_all("transient").is_none());
    assert_eq!(fork.state().agent_init[0].attempt, 1);
    fork.close().await.unwrap();
    session.close().await.unwrap();
}

#[tokio::test]
async fn native_mode_switch_patches_permissions_without_replacing_the_prefix() {
    use microcrab_generate_transport::StateFrame;
    use microcrab_session::policy::SessionPermission;
    use microcrab_session::runtime::{BuiltinTool, execution::ExecutionStatus};
    use serde_json::json;

    #[derive(Default)]
    struct Switch(Mutex<Vec<Content>>);
    #[async_trait::async_trait]
    impl Client for Switch {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn microcrab_auditor::VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            let mut requests = self.0.lock().unwrap();
            requests.push(content.clone());
            let call = |id: &str, name: &str, arguments| ToolCall {
                provider_metadata: None,
                id: id.into(),
                name: name.into(),
                arguments,
            };
            let tool_calls = match requests.len() {
                1 => vec![
                    call("switch", "switch_mode", json!({"mode":"plan"})),
                    call("before", "echo", json!({})),
                ],
                2 => vec![call("after", "echo", json!({}))],
                _ => vec![],
            };
            Ok(Response {
                provider_metadata: None,
                content: "done".into(),
                tool_calls,
                usage: Usage::default(),
            })
        }
    }

    let catalog = json!([{
        "name":"init-fixture", "variables":{},
        "modes":[
            {"name":"build","role":"both","prompt":"Implement","permissions":[{"action":"allow"}]},
            {"name":"plan","role":"both","prompt":"Review","permissions":[{"action":"deny"}]}
        ],
        "tools":[{"name":"echo","description":"fixture","parameters":{"type":"object"}}]
    }])
    .to_string();
    // Trap only in Resolve after the Host changes. Identical output alone
    // cannot prove that a mode switch did not silently repeat preparation.
    let text = crate::typed_agent_fixture::resolved_text(
        &fixture_source(&catalog, ""),
        READY_INIT_BODY,
        &catalog,
        0,
        true,
    );
    let component = wat::parse_str(text.replacen(
        "call $probe local.tee $result",
        "call $probe local.set $result (if (i32.load 1 offset=12 (local.get $result)) (then unreachable)) local.get $result",
        1,
    )).unwrap();
    let host = Arc::new(ProbeHost(false.into()));
    let guest = WasmAgent::load_selected(
        &component,
        WasmLimits::default(),
        host.clone(),
        "init-fixture",
        "build",
    )
    .unwrap();
    let mut registrations = vec![ToolRegistration::Builtin(BuiltinTool::SwitchMode)];
    registrations.extend(guest.tools().into_iter().map(ToolRegistration::Wasm));
    let policy = Arc::new(AllowTools::new(["switch_mode"]));
    let runtime = Runtime::new(registrations, policy.clone())
        .unwrap()
        .with_agent_binding(guest.lifecycle())
        .unwrap();
    let model = Arc::new(Switch::default());
    let journal = Arc::new(RecordingJournal::default());
    let session = Session::builder_arc(model.clone(), runtime)
        .agent(guest.agents()[0].clone())
        .host(host.clone())
        .journal_arc(journal.clone())
        .permissions(PermissionConfig {
            overrides: policy.initial_overrides(),
            ..Default::default()
        })
        .build()
        .unwrap();
    host.0.store(true, Ordering::SeqCst);
    session.submit("switch and compare").await.unwrap();
    let rows = session.execution_snapshots();
    for (call, mode, status) in [
        ("before", "build", ExecutionStatus::Succeeded),
        ("after", "plan", ExecutionStatus::Failed),
    ] {
        let row = rows.iter().find(|row| row.call_id == call).unwrap();
        assert_eq!(row.mode.as_deref(), Some(mode));
        assert_eq!(row.status, status, "{call}");
        if call == "after" {
            assert_eq!(
                row.diagnostic.as_ref().unwrap().code,
                microcrab_session::observation::diagnostics::DiagnosticCode::PermissionDenied
            );
        }
    }
    session.submit("same projection").await.unwrap();
    {
        let requests = model.0.lock().unwrap();
        assert_eq!(requests.len(), 4);
        for request in &requests[1..] {
            assert_eq!(request.epoch, requests[0].epoch);
            assert_eq!(request.system, requests[0].system);
            assert_eq!(request.tools, requests[0].tools);
        }
        assert_eq!(requests[1].turn_id, requests[0].turn_id);
        let delta = &requests[1].items[requests[0].items.len()..];
        assert!(delta.iter().any(|item| matches!(item,
            ContentItem::State(StateFrame::StatePatch { set, .. })
                if set.get("mode") == Some(&json!("plan")) && set.get("mode_prompt") == Some(&json!("Review"))
                    && set.get("permission").and_then(|p| p.as_array()).is_some_and(|groups| groups.iter().any(|group|
                        group["action"] == "deny" && group["tools"].as_array().unwrap().contains(&json!("echo"))))
        )));
        assert_eq!(
            journal.initial_epochs.lock().unwrap().as_slice(),
            &[requests[0].epoch]
        );
    }
    let before = session.context_snapshot().unwrap();
    session.replace_external_tools(vec![]).await.unwrap();
    session
        .submit("explicit refresh must probe")
        .await
        .unwrap_err();
    assert_eq!(model.0.lock().unwrap().len(), 4);
    assert_eq!(session.selected_mode().as_deref(), Some("plan"));
    assert_eq!(
        serde_json::to_value(session.context_snapshot().unwrap()).unwrap(),
        serde_json::to_value(&before).unwrap()
    );
    host.0.store(false, Ordering::SeqCst);
    session.submit("retry explicit refresh").await.unwrap();
    assert_eq!(model.0.lock().unwrap().len(), 5);
    assert_eq!(session.state().epoch_id, before.epoch);
    let saved = session.checkpoint().await.unwrap();
    session.close().await.unwrap();
    let stale = WasmAgent::load_selected(
        &component,
        WasmLimits::default(),
        host.clone(),
        "init-fixture",
        "build",
    )
    .unwrap();
    let runtime = Runtime::new(vec![], policy)
        .unwrap()
        .with_agent_binding(stale.lifecycle())
        .unwrap();
    let restore = Session::builder_arc(model, runtime)
        .agent(stale.agents()[0].clone())
        .host(host);
    let failure = Session::restore(restore, saved)
        .await
        .err()
        .expect("stale mode");
    assert!(
        failure.to_string().contains("Resolved Agent mode"),
        "{failure}"
    );
}

#[tokio::test]
async fn live_refresh_publishes_host_info_only_to_the_selected_session() {
    let catalog = r#"[{"name":"init-fixture","variables":{},"modes":[{"name":"execute","role":"both","permissions":[{"action":"allow"}]}],"tools":[{"name":"echo","description":"fixture","parameters":{"type":"object"}}]}]"#;
    // The fixture adapter passes the current host-info import as the first string.
    let source = fixture_source(
        catalog,
        "local.get 1 i32.const 1024 i32.gt_u global.set $counter",
    );
    let bytes = crate::typed_agent_fixture::varying_component(&source, catalog, catalog);
    let host = Arc::new(ProbeHost(false.into()));
    let guest = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let make = |id: &str| {
        let runtime = Runtime::new(
            guest
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(AllowTools::new(Vec::<String>::new())),
        )
        .unwrap()
        .with_agent_binding(guest.lifecycle())
        .unwrap();
        let model = Arc::new(Model {
            invoke: true,
            ..Default::default()
        });
        let session = Session::builder_arc(model.clone(), runtime)
            .session_id(id.to_owned())
            .host(host.clone())
            .permissions(PermissionConfig::default())
            .journal_arc(Arc::new(RecordingJournal::default()))
            .build()
            .unwrap();
        (session, model)
    };
    let (selected, model) = make("selected");
    let (sibling, other) = make("sibling");
    selected.submit("before").await.unwrap();
    sibling.submit("before").await.unwrap();
    let generation = guest
        .lifecycle()
        .generation(&selected.state_handle())
        .unwrap();
    let before = selected.context_snapshot().unwrap();
    host.0.store(true, Ordering::SeqCst);
    selected.replace_external_tools(vec![]).await.unwrap();
    selected.submit("refreshed").await.unwrap();
    sibling.submit("not refreshed").await.unwrap();
    assert_eq!(other.outputs.lock().unwrap().as_slice(), ["0", "0"]);
    assert_eq!(model.outputs.lock().unwrap().as_slice(), ["0", "1"]);
    assert_eq!(
        guest
            .lifecycle()
            .generation(&selected.state_handle())
            .unwrap(),
        generation
    );
    assert_eq!(selected.context_snapshot().unwrap().epoch, before.epoch);
    assert_eq!(selected.state().agent_init[0].attempt, 1);
    selected.close().await.unwrap();
    sibling.close().await.unwrap();
}

#[tokio::test]
async fn live_permission_refresh_keeps_epoch_and_initialized_guest() {
    use serde_json::json;
    let catalog = |action: &str| {
        json!([{
            "name":"init-fixture", "variables":{},
            "modes":[{"name":"execute","role":"both","permissions":[{"action":action}]}],
            "tools":[{"name":"echo","description":"fixture","parameters":{"type":"object"}}]
        }])
        .to_string()
    };
    let base = catalog("allow");
    let bytes = crate::typed_agent_fixture::varying_component(
        &fixture_source(&base, ""),
        &base,
        &catalog("deny"),
    );
    let host = Arc::new(ProbeHost(false.into()));
    let guest = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let runtime = Runtime::new(
        guest
            .tools()
            .into_iter()
            .map(ToolRegistration::Wasm)
            .collect(),
        Arc::new(AllowTools::new(Vec::<String>::new())),
    )
    .unwrap()
    .with_agent_binding(guest.lifecycle())
    .unwrap();
    let journal = Arc::new(RecordingJournal::default());
    let session = Session::builder(
        Model {
            invoke: true,
            ..Default::default()
        },
        runtime,
    )
    .host(host.clone())
    .agent(guest.agents()[0].clone())
    .journal_arc(journal.clone())
    .permissions(PermissionConfig {
        ..Default::default()
    })
    .build()
    .unwrap();
    session.submit("before").await.unwrap();
    let original = session.context_snapshot().unwrap();
    let generation = guest
        .lifecycle()
        .generation(&session.state_handle())
        .unwrap();
    host.0.store(true, Ordering::SeqCst);
    session.replace_external_tools(vec![]).await.unwrap();
    session.submit("after").await.unwrap();
    let after = session.checkpoint().await.unwrap();
    assert_eq!(after.context.epoch, original.epoch);
    assert_eq!(after.context.system, original.system);
    assert_eq!(after.context.tools, original.tools);
    assert_eq!(
        guest
            .lifecycle()
            .generation(&session.state_handle())
            .unwrap(),
        generation
    );
    assert_eq!(
        journal.initial_epochs.lock().unwrap().as_slice(),
        &[original.epoch]
    );
    assert_eq!(
        after.agent.as_ref().unwrap().current().unwrap().modes[0].permissions[0].action,
        Action::Deny
    );
    let rows = session.execution_snapshots();
    use microcrab_session::runtime::execution::ExecutionStatus;
    for (id, status) in [
        ("-0", ExecutionStatus::Succeeded),
        ("-2", ExecutionStatus::Failed),
    ] {
        let row = rows.iter().find(|row| row.call_id == id).unwrap();
        assert_eq!(row.status, status);
        if id == "-2" {
            assert_eq!(
                row.diagnostic.as_ref().unwrap().code,
                microcrab_session::observation::diagnostics::DiagnosticCode::PermissionDenied
            );
        }
    }
    session
        .recover_with_external_tools(after, vec![])
        .await
        .unwrap();
    let policy = session.permission_controller().snapshot().unwrap();
    assert_eq!(policy.config.provider_defaults[0].action, Action::Deny);
    assert_eq!(session.context_snapshot().unwrap().epoch, original.epoch);
    session.close().await.unwrap();
}

#[tokio::test]
async fn resolved_epoch_distinguishes_rules_hints_schema_and_diagnostics() {
    use serde_json::json;
    for change in ["rules", "hints", "schema", "diagnostic", "permissions"] {
        let base = json!([{
            "name":"init-fixture", "modes":[{"name":"execute","role":"both"}],
            "variables":{"rules":[],"hints":[]},
            "tools":[{"name":"echo","description":"fixture","parameters":{"type":"object"}}]
        }]);
        let mut changed = base.clone();
        match change {
            "permissions" => changed[0]["modes"][0]["permissions"] = json!([{"action":"deny"}]),
            "schema" => {
                changed[0]["tools"][0]["parameters"]["properties"] =
                    json!({"text":{"type":"string"}})
            }
            "diagnostic" => changed[0]["variables"]["probe_diagnostic"] = json!("probe-detail"),
            key => {
                changed[0]["variables"][key] =
                    json!([{"name":"probe-rule","description":"probe-detail"}])
            }
        }
        let base = base.to_string();
        let component = crate::typed_agent_fixture::varying_component(
            &fixture_source(&base, ""),
            &base,
            &changed.to_string(),
        );
        let make = |alternate: bool, fail_first_request: bool| {
            let host = Arc::new(ProbeHost(alternate.into()));
            let agent = WasmAgent::load(&component, WasmLimits::default(), host.clone()).unwrap();
            let info = agent.agents()[0].clone();
            if alternate && change == "diagnostic" {
                assert_eq!(
                    info.variables.get("probe_diagnostic"),
                    Some(&json!("probe-detail"))
                );
            }
            let runtime = Runtime::new(
                agent
                    .tools()
                    .into_iter()
                    .map(ToolRegistration::Wasm)
                    .collect(),
                Arc::new(AllowTools::new(["echo"])),
            )
            .unwrap()
            .with_agent_binding(agent.lifecycle())
            .unwrap();
            Session::builder(
                Model {
                    fail_first_request,
                    ..Default::default()
                },
                runtime,
            )
            .agent(info)
            .host(host)
            .session_id(change)
            .permissions(PermissionConfig {
                ..Default::default()
            })
            .journal(RecordingJournal::default())
        };
        if change == "permissions" {
            let journal = Arc::new(RecordingJournal::default());
            let suspended = make(false, true)
                .journal_arc(journal.clone())
                .build()
                .unwrap();
            assert!(matches!(
                suspended.submit("retry me").await,
                Err(Error::Transport)
            ));
            let retry = journal.memory.latest().unwrap();
            assert!(retry.continuation.is_some());
            suspended.close().await.unwrap();
            let error = Session::restore(make(true, false), retry)
                .await
                .err()
                .expect("changed authority");
            assert!(
                error.to_string().contains("during a suspended turn"),
                "{error}"
            );
        }
        let source = make(false, false).build().unwrap();
        source.submit("retain this conversation").await.unwrap();
        let before = source.checkpoint().await.unwrap();
        source.close().await.unwrap();
        let restored = Session::restore(make(true, false), before.clone())
            .await
            .unwrap();
        restored.start().await.unwrap();
        let pending = restored.context_snapshot().unwrap();
        let refresh = matches!(change, "rules" | "hints" | "schema");
        assert_eq!(pending.pending_epoch, refresh, "{change}");
        assert_eq!(
            pending.system.contains("probe-detail"),
            matches!(change, "rules" | "hints"),
            "{change}"
        );
        assert_eq!(
            pending.tools != before.context.tools,
            change == "schema",
            "{change}"
        );
        restored.submit("resume").await.unwrap();
        let after = restored.checkpoint().await.unwrap();
        assert_eq!(
            after.context.epoch,
            before.context.epoch + u64::from(refresh),
            "{change}"
        );
        if change == "permissions" {
            assert_eq!(after.context.system, before.context.system);
            assert_eq!(after.context.tools, before.context.tools);
            let policy = restored.permission_controller().snapshot().unwrap();
            assert_eq!(policy.config.provider_defaults[0].action, Action::Deny);
            assert_eq!(
                after.agent.as_ref().unwrap().current().unwrap().modes[0].permissions[0].action,
                Action::Deny
            );
        }
        assert_eq!(after.state.agent_init[0].attempt, 1);
        assert!(
            serde_json::to_string(&after.context)
                .unwrap()
                .contains("retain this conversation")
        );
        restored.close().await.unwrap();
        let same = Session::restore(make(true, false), after.clone())
            .await
            .unwrap();
        same.start().await.unwrap();
        let stable = same.context_snapshot().unwrap();
        assert!(!stable.pending_epoch, "{change}");
        assert_eq!(stable.epoch, after.context.epoch);
        assert_eq!(stable.system, after.context.system);
        same.close().await.unwrap();
    }
}

#[tokio::test]
async fn suspended_request_cannot_resume_under_a_replacement_guest_projection() {
    let component = bytes(READY_INIT_BODY);
    let journal = Arc::new(RecordingJournal::default());
    let source = builder(
        &component,
        Arc::new(Model {
            fail_first_request: true,
            ..Default::default()
        }),
        journal.clone(),
    )
    .session_id("suspended")
    .build()
    .unwrap();
    source
        .state_handle()
        .inject("retained", serde_json::json!(42))
        .await
        .unwrap();
    assert!(matches!(
        source.submit("retain me").await,
        Err(Error::Transport)
    ));
    let suspended = journal.memory.latest().unwrap();
    assert!(suspended.continuation.is_some());
    source.close().await.unwrap();

    let model = Arc::new(Model::default());
    let destination = Arc::new(RecordingJournal::default());
    let make = |expose| {
        projected_builder(&component, model.clone(), destination.clone(), expose)
            .session_id("suspended")
    };
    let error = Session::restore(make(false), suspended.clone())
        .await
        .err()
        .expect("changed projection");
    assert!(
        error.to_string().contains("during a suspended turn"),
        "{error}"
    );
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);
    assert!(destination.commits.lock().unwrap().is_empty());

    let resumed = Session::restore(make(true), suspended.clone())
        .await
        .unwrap();
    resumed.start().await.unwrap();
    assert!(resumed.retry_ready());
    assert_eq!(
        resumed.state_handle().extract("retained"),
        Some(serde_json::json!(42))
    );
    resumed.resume().await.unwrap();
    let settled = resumed.checkpoint().await.unwrap();
    assert!(settled.continuation.is_none());
    assert_eq!(settled.context.epoch, suspended.context.epoch);
    assert_eq!(settled.context.tools, suspended.context.tools);
    assert_eq!(settled.context.system, suspended.context.system);
    assert_eq!(settled.state.agent_init[0].attempt, 1);
    assert_eq!(model.calls.load(Ordering::SeqCst), 1);
    resumed.close().await.unwrap();
}

#[tokio::test]
async fn changed_guest_projection_preserves_history_and_refreshes_only_once() {
    let component = bytes(READY_INIT_BODY);
    let make = |expose| {
        projected_builder(
            &component,
            Arc::new(Model::default()),
            Arc::new(RecordingJournal::default()),
            expose,
        )
    };
    let source = make(true).build().unwrap();
    source.start().await.unwrap();
    source.submit("retain this input").await.unwrap();
    let original = source.checkpoint().await.unwrap();
    let epoch = original.context.epoch;
    assert!(!original.context.pending_epoch);
    let fork = source
        .fork(make(false).session_id("hidden-fork"))
        .await
        .unwrap();
    let pending = fork.checkpoint().await.unwrap();
    assert!(pending.context.pending_epoch);
    assert!(!pending.context.tools.iter().any(|tool| tool.name == "echo"));
    fork.close().await.unwrap();
    let reopened = Session::restore(make(false).session_id("hidden-fork"), pending)
        .await
        .unwrap();
    reopened.start().await.unwrap();
    assert!(
        !reopened
            .context_snapshot()
            .unwrap()
            .tools
            .iter()
            .any(|tool| tool.name == "echo")
    );
    reopened.submit("after fork").await.unwrap();
    let settled = reopened.checkpoint().await.unwrap();
    assert_eq!(settled.context.epoch, epoch + 1);
    assert!(
        serde_json::to_string(&settled.context)
            .unwrap()
            .contains("retain this input")
    );
    assert!(!settled.context.pending_epoch);
    reopened.close().await.unwrap();
    let same = Session::restore(make(false).session_id("hidden-fork"), settled)
        .await
        .unwrap();
    same.start().await.unwrap();
    same.replace_external_tools(vec![]).await.unwrap();
    same.submit("unchanged").await.unwrap();
    let stable = same.checkpoint().await.unwrap();
    assert!(!stable.context.tools.iter().any(|tool| tool.name == "echo"));
    assert_eq!(stable.context.epoch, epoch + 1);
    same.close().await.unwrap();
    let restored = Session::restore(make(true).session_id("hidden-fork"), stable)
        .await
        .unwrap();
    restored.start().await.unwrap();
    assert!(restored.context_snapshot().unwrap().pending_epoch);
    restored.submit("available again").await.unwrap();
    let changed = restored.checkpoint().await.unwrap();
    assert_eq!(changed.context.epoch, epoch + 2);
    assert!(changed.context.tools.iter().any(|tool| tool.name == "echo"));
    assert_eq!(changed.state.agent_init[0].attempt, 1);
    assert_eq!(source.checkpoint().await.unwrap().context.epoch, epoch);
    restored.close().await.unwrap();
    source.close().await.unwrap();
}

#[tokio::test]
async fn pending_fork_reopens_with_the_exact_frozen_guest_without_source_grants() {
    let component = bytes(READY_INIT_BODY);
    let make = |bytes: &[u8]| {
        builder(
            bytes,
            Arc::new(Model::default()),
            Arc::new(RecordingJournal::default()),
        )
    };
    let source = make(&component)
        .session_id("projection-source")
        .build()
        .unwrap();
    source.start().await.unwrap();
    let original = source.checkpoint().await.unwrap();
    let mut projected = original.clone();
    projected.context.tools.retain(|tool| tool.name != "echo");
    assert!(
        projected.validate().is_err(),
        "missing tool without projection evidence"
    );
    let mut wire = serde_json::to_value(&projected).unwrap();
    wire["state"]["agent_tools"] = serde_json::json!([]);
    let projected = serde_json::from_value::<Recover>(wire).unwrap();
    let hidden = || {
        projected_builder(
            &component,
            Arc::new(Model::default()),
            Arc::new(RecordingJournal::default()),
            false,
        )
    };
    let projected_source = Session::restore(hidden().session_id("projected"), projected)
        .await
        .unwrap();
    projected_source.start().await.unwrap();
    let fork = projected_source
        .fork(hidden().session_id("pending-fork"))
        .await
        .unwrap();
    let error = fork.checkpoint_navigation().await.unwrap_err();
    assert!(
        error.to_string().contains("completed Agent initialization"),
        "{error}"
    );
    let checkpoint = fork.checkpoint().await.unwrap();
    assert!(checkpoint.state.agent_init.is_empty());
    assert!(checkpoint.state.agent_initialization_pending);
    let serialized = serde_json::to_vec(&checkpoint).unwrap();
    let reopen = || serde_json::from_slice::<Recover>(&serialized).unwrap();
    let mut inconsistent = reopen();
    inconsistent.state.agent_initialization_pending = false;
    assert!(inconsistent.validate().is_err());
    let mut interrupted = reopen();
    let mut intent = original.state.agent_init[0].clone();
    intent.status = AgentInitStatus::Intent;
    interrupted.state.agent_init.push(intent);
    let fenced = Session::restore(make(&component).session_id("interrupted-fork"), interrupted)
        .await
        .unwrap();
    let Error::ToolFailure(failure) = fenced.start().await.unwrap_err() else {
        panic!("An interrupted fork must not repeat its initial attempt");
    };
    assert_eq!(failure.code, "init_outcome_unknown");
    assert!(matches!(
        fenced.state().agent_init[0].status,
        AgentInitStatus::Intent
    ));
    fenced.close().await.unwrap();
    let mut unproven = serde_json::to_value(&checkpoint).unwrap();
    unproven["state"]
        .as_object_mut()
        .unwrap()
        .remove("agent_fork_pending");
    let unknown = Session::restore(
        make(&component).session_id("unknown-start"),
        serde_json::from_value(unproven).unwrap(),
    )
    .await
    .unwrap();
    let Error::ToolFailure(failure) = unknown.start().await.unwrap_err() else {
        panic!("Missing creation evidence must not authorize automatic setup");
    };
    assert_eq!(failure.code, "init_outcome_unknown");
    assert!(unknown.state().agent_init.is_empty());
    unknown.close().await.unwrap();
    let mut unexpected = reopen();
    unexpected.context.tools = original.context.tools;
    assert!(
        Session::restore(make(&component), unexpected)
            .await
            .is_err()
    );
    let mut wrong_owner = serde_json::from_slice::<serde_json::Value>(&serialized).unwrap();
    wrong_owner["state"]["agent_tools"] = serde_json::json!(["send_message"]);
    let wrong_owner = serde_json::from_value::<Recover>(wrong_owner).unwrap();
    wrong_owner.validate().unwrap();
    let error = Session::restore(make(&component), wrong_owner)
        .await
        .err()
        .expect("builtin as Guest");
    assert!(
        error.to_string().contains("original Guest owner"),
        "{error}"
    );
    let replacement = bytes(&counting_init());
    let error = Session::restore(make(&replacement).session_id("wrong-component"), reopen())
        .await
        .err()
        .expect("different component with identical metadata");
    assert!(
        error.to_string().contains("exact frozen Agent component"),
        "{error}"
    );
    let resumed = Session::restore(make(&component).session_id("pending-fork"), reopen())
        .await
        .unwrap();
    resumed.refresh_references().await.unwrap();
    assert!(resumed.state().unstarted_agent_fork());
    assert!(resumed.state().agent_init.is_empty());
    assert!(!resumed.agent_initialization_complete());
    assert!(resumed.context_snapshot().unwrap().pending_epoch);
    assert!(
        resumed
            .context_snapshot()
            .unwrap()
            .tools
            .iter()
            .any(|tool| tool.name == "echo")
    );
    resumed.start().await.unwrap();
    resumed.start().await.unwrap();
    assert!(resumed.agent_initialization_complete());
    let settled = resumed.checkpoint().await.unwrap();
    assert!(
        serde_json::to_value(&settled).unwrap()["state"]
            .get("agent_fork_pending")
            .is_none()
    );
    assert_eq!(resumed.state().agent_init[0].attempt, 1);
    assert!(
        resumed
            .context_snapshot()
            .unwrap()
            .tools
            .iter()
            .any(|tool| tool.name == "echo")
    );
    resumed.close().await.unwrap();
    fork.close().await.unwrap();
    projected_source.close().await.unwrap();
    source.close().await.unwrap();
}

#[tokio::test]
async fn init_runs_once_for_session_not_epoch_recovery_or_restore_but_fork_is_new() {
    let component = bytes(&counting_init());
    let model = invoking_model();
    let journal = Arc::new(RecordingJournal::default());
    let source = builder(&component, model.clone(), journal.clone())
        .session_id("init-source")
        .build()
        .unwrap();
    source.start().await.unwrap();
    source.submit("initial instance").await.unwrap();
    let saved = source.checkpoint().await.unwrap();
    for field in [
        "agent_tools",
        "agent_component",
        "agent_initialization_pending",
    ] {
        let mut wire = serde_json::to_value(&saved).unwrap();
        if field == "agent_initialization_pending" {
            wire["state"][field] = serde_json::json!(true);
            wire["state"]["agent_init"] = serde_json::json!([]);
        } else {
            wire["state"]
                .as_object_mut()
                .unwrap()
                .remove(field)
                .unwrap();
        }
        let incomplete: Recover = serde_json::from_value(wire).unwrap();
        assert!(
            source.recover(incomplete).await.is_err(),
            "accepted {field} drift"
        );
        assert!(source.agent_initialization_complete());
    }
    source
        .compact("compacted conversation", serde_json::json!({}))
        .await
        .unwrap();
    source
        .submit("new epoch without repeated setup")
        .await
        .unwrap();
    source.recover(saved.clone()).await.unwrap();
    source
        .submit("history selection without repeated setup")
        .await
        .unwrap();
    assert_eq!(*model.outputs.lock().unwrap(), vec!["2", "1", "1"]);
    assert_eq!(source.state().agent_init[0].attempt, 1);

    let restored_model = invoking_model();
    let restored = Session::restore(
        builder(
            &component,
            restored_model.clone(),
            Arc::new(RecordingJournal::default()),
        )
        .session_id("init-restored"),
        saved,
    )
    .await
    .unwrap();
    restored.retry_agent_init().await.unwrap();
    restored.start().await.unwrap();
    restored
        .submit("restored session without repeated setup")
        .await
        .unwrap();
    assert_eq!(*restored_model.outputs.lock().unwrap(), vec!["1"]);
    assert_eq!(restored.state().agent_init[0].attempt, 1);

    let fork_model = invoking_model();
    let fork = source
        .fork(
            builder(
                &component,
                fork_model.clone(),
                Arc::new(RecordingJournal::default()),
            )
            .session_id("init-fork"),
        )
        .await
        .unwrap();
    assert!(fork.state().agent_init.is_empty());
    let fork_checkpoint = fork.checkpoint().await.unwrap();
    assert!(fork_checkpoint.state.agent_initialization_pending);
    fork.start().await.unwrap();
    assert!(!fork.state().agent_initialization_pending);
    fork.start().await.unwrap();
    fork.submit("destination Session owns its own setup")
        .await
        .unwrap();
    assert_eq!(*fork_model.outputs.lock().unwrap(), vec!["2"]);
    assert_eq!(fork.state().agent_init[0].attempt, 1);

    let mut empty = journal
        .commits
        .lock()
        .unwrap()
        .iter()
        .find(|recover| recover.state.agent_init.is_empty())
        .unwrap()
        .clone();
    empty.state.agent_initialization_pending = false;
    assert!(
        serde_json::to_value(&empty.state)
            .unwrap()
            .get("agent_initialization_pending")
            .is_none()
    );
    let old_model = invoking_model();
    let old = Session::restore(
        builder(
            &component,
            old_model.clone(),
            Arc::new(RecordingJournal::default()),
        )
        .session_id("init-old"),
        empty,
    )
    .await
    .unwrap();
    old.start().await.unwrap();
    old.submit("historical state without init evidence does not trigger replay")
        .await
        .unwrap();
    assert_eq!(*old_model.outputs.lock().unwrap(), vec!["1"]);
    assert!(old.state().agent_init.is_empty());
    old.close().await.unwrap();
    fork.close().await.unwrap();
    restored.close().await.unwrap();
    source.close().await.unwrap();
}
#[tokio::test]
async fn cold_explicit_retry_performs_one_initial_attempt() {
    let session = builder(
        &bytes("unreachable"),
        Arc::new(Model::default()),
        Arc::new(RecordingJournal::default()),
    )
    .build()
    .unwrap();
    assert!(session.retry_agent_init().await.is_err());
    assert_eq!(session.state().agent_init[0].attempt, 1);
    assert!(matches!(
        session.state().agent_init[0].status,
        AgentInitStatus::Failed { .. }
    ));
    session.close().await.unwrap();
}

#[tokio::test]
async fn checkpoint_before_first_component_intent_requires_explicit_retry_after_restore() {
    let component = bytes(&counting_init());
    let fresh = builder(
        &component,
        invoking_model(),
        Arc::new(RecordingJournal::default()),
    )
    .session_id("pending-source")
    .build()
    .unwrap();
    // Even checkpoint-before-start must retain the new initial setup obligation.
    assert!(!fresh.agent_initialization_complete());
    let initial = fresh.checkpoint().await.unwrap();
    assert!(initial.state.agent_initialization_pending);
    assert!(initial.state.agent_init.is_empty());
    let encoded = serde_json::to_value(&initial).unwrap();
    assert_eq!(encoded["state"]["agent_initialization_pending"], true);
    let initial: Recover = serde_json::from_value(encoded).unwrap();
    initial.validate().unwrap();
    fresh.close().await.unwrap();

    let model = invoking_model();
    let recovered = Session::restore(
        builder(
            &component,
            model.clone(),
            Arc::new(RecordingJournal::default()),
        )
        .session_id("pending-restored"),
        initial,
    )
    .await
    .unwrap();
    let Error::ToolFailure(failure) = recovered.start().await.unwrap_err() else {
        panic!("unfinished initial setup must block")
    };
    assert_eq!(failure.code, "init_outcome_unknown");
    assert!(
        recovered
            .submit("must not silently skip initial setup")
            .await
            .is_err()
    );
    assert_eq!(model.calls.load(Ordering::SeqCst), 0);
    assert!(
        recovered.state().agent_init.is_empty(),
        "ordinary restore must not enter guest init"
    );
    recovered.retry_agent_init().await.unwrap();
    assert!(!recovered.state().agent_initialization_pending);
    assert_eq!(recovered.state().agent_init[0].attempt, 1);
    recovered
        .submit("explicit initial setup ran exactly once")
        .await
        .unwrap();
    assert_eq!(*model.outputs.lock().unwrap(), vec!["2"]);
    let complete = recovered.checkpoint().await.unwrap();
    assert!(!complete.state.agent_initialization_pending);
    assert!(
        serde_json::to_value(&complete.state)
            .unwrap()
            .get("agent_initialization_pending")
            .is_none()
    );
    recovered.close().await.unwrap();

    let complete_model = invoking_model();
    let complete_restore = Session::restore(
        builder(
            &component,
            complete_model.clone(),
            Arc::new(RecordingJournal::default()),
        )
        .session_id("pending-complete"),
        complete.clone(),
    )
    .await
    .unwrap();
    complete_restore.start().await.unwrap();
    complete_restore
        .submit("completed initial setup is never replayed")
        .await
        .unwrap();
    assert_eq!(*complete_model.outputs.lock().unwrap(), vec!["1"]);
    complete_restore.close().await.unwrap();

    // A crash after all individual Ready records but before the batch completion
    // ACK is still unfinished. Retry settles the batch without replaying Ready.
    let mut unacknowledged_batch = complete;
    unacknowledged_batch.state.agent_initialization_pending = true;
    let batch_model = invoking_model();
    let batch = Session::restore(
        builder(
            &component,
            batch_model.clone(),
            Arc::new(RecordingJournal::default()),
        )
        .session_id("pending-batch"),
        unacknowledged_batch,
    )
    .await
    .unwrap();
    assert!(batch.start().await.is_err());
    batch.retry_agent_init().await.unwrap();
    assert!(!batch.state().agent_initialization_pending);
    assert_eq!(batch.state().agent_init[0].attempt, 1);
    batch
        .submit("settled Ready components do not run again")
        .await
        .unwrap();
    assert_eq!(*batch_model.outputs.lock().unwrap(), vec!["1"]);
    batch.close().await.unwrap();
}

#[tokio::test]
async fn interrupted_agent_startup_rejects_navigation_checkpoint() {
    let component = bytes(READY_INIT_BODY);
    let make = |id: &str| {
        builder(
            &component,
            Arc::new(Model::default()),
            Arc::new(RecordingJournal::default()),
        )
        .session_id(id)
    };
    let source = make("nav-guard-source").build().unwrap();
    source.start().await.unwrap();
    let published = source.checkpoint().await.unwrap();
    assert!(!published.state.agent_initialization_pending);
    source.close().await.unwrap();

    let mut intent = published.clone();
    intent.state.agent_init[0].status = AgentInitStatus::Intent;
    let restored_intent = Session::restore(make("nav-guard-intent"), intent)
        .await
        .unwrap();
    assert_eq!(
        restored_intent.state().agent_startup(),
        microcrab_session::state::AgentStartup::Interrupted { fork: false }
    );
    let error = restored_intent.checkpoint_navigation().await.unwrap_err();
    assert!(
        error.to_string().contains("completed Agent initialization"),
        "{error}"
    );
    restored_intent.close().await.unwrap();

    let mut failed = published;
    failed.state.agent_init[0].status = AgentInitStatus::Failed {
        failure: microcrab_session::runtime::execution::ToolFailure::failed(
            "init_failed",
            "interrupted earlier",
        ),
    };
    let restored_failed = Session::restore(make("nav-guard-failed"), failed)
        .await
        .unwrap();
    assert_eq!(
        restored_failed.state().agent_startup(),
        microcrab_session::state::AgentStartup::Interrupted { fork: false }
    );
    let error = restored_failed.checkpoint_navigation().await.unwrap_err();
    assert!(
        error.to_string().contains("completed Agent initialization"),
        "{error}"
    );
    restored_failed.close().await.unwrap();
}
