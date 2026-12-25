use super::*;
use microcrab_session::{
    VariableView,
    context::Content,
    protocol::{Response, ToolCall, Usage},
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio_util::sync::CancellationToken;
struct Answer;
#[async_trait]
impl Client for Answer {
    async fn complete(
        &self,
        _: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        Ok(Response {
            content: "child answer".into(),
            tool_calls: vec![],
            provider_metadata: None,
            usage: Usage::default(),
        })
    }
}
struct DelegateOnce(Mutex<bool>, AgentInfo);
#[async_trait]
impl Client for DelegateOnce {
    async fn complete(
        &self,
        _: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let first = std::mem::take(&mut *self.0.lock().unwrap());
        Ok(Response {
            content: "parent answer".into(),
            tool_calls: if first {
                vec![ToolCall {
                    id: "delegate".into(),
                    name: "delegate".into(),
                    arguments: json!({"target":self.1.name,"mode":self.1.modes[0].name,"input":"focused task"}),
                    provider_metadata: None,
                }]
            } else {
                vec![]
            },
            provider_metadata: None,
            usage: Usage::default(),
        })
    }
}
fn agent() -> AgentInfo {
    serde_json::from_value(
        json!({"name":"worker","tools":[],"variables":{},"modes":[{"name":"both","role":"both"}]}),
    )
    .unwrap()
}
fn make_factory(
    _root: &Path,
    host: Arc<dyn Host>,
    runtime: &Runtime,
    children: Children,
    guest: Option<&microcrab_session::runtime::wasm::WasmAgent>,
) -> Arc<NativeChildFactory> {
    Arc::new(NativeChildFactory::new(NativeDelegateConfig {
        children,
        aggregate: UsageLedger::memory().unwrap(),
        client: Arc::new(Answer),
        host,
        agent_binding: guest.map(|guest| guest.lifecycle()),
        wasm: vec![],
        external: vec![],
        catalog: guest
            .map(|guest| guest.selection_catalog())
            .unwrap_or_else(|| vec![agent()]),
        permissions: runtime.permission_controller(),
        limits: Limits::default(),
        lineage: ParentLineageScope::new("", "root-owner", "root-owner"),
        system: None,
        auditors: None,
        journals: None,
    }))
}
#[tokio::test]
async fn native_factory_restores_exact_selected_child_and_both_input_after_parent_restart() {
    exercise_child_restore(None).await;
}

#[tokio::test]
#[ignore = "requires MICROCRAB_UNIVERSAL_WASM"]
async fn maintained_universal_child_reconciles_changed_host_after_parent_restart() {
    let bytes = std::fs::read(std::env::var_os("MICROCRAB_UNIVERSAL_WASM").unwrap()).unwrap();
    exercise_child_restore(Some(bytes)).await;
}

#[tokio::test]
#[ignore = "requires delegation.wasm in MICROCRAB_TEST_SDK_COMPONENTS"]
async fn packaged_sdk_delegation_resolves_only_the_child_tool_and_mode() {
    use microcrab_session::policy::PermissionConfig;
    use microcrab_session::runtime::wasm::{WasmAgent, WasmLimits};
    let fixtures = PathBuf::from(std::env::var_os("MICROCRAB_TEST_SDK_COMPONENTS").unwrap());
    let bytes = std::fs::read(fixtures.join("delegation.wasm")).unwrap();
    let root = tempfile::tempdir().unwrap();
    let host: Arc<dyn Host> = Arc::new(
        microcrab_host_native::NativeHost::new_filesystem(root.path(), Default::default()).unwrap(),
    );
    let guest = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        host.clone(),
        "coordinator",
        "talk",
    )
    .unwrap();
    assert!(guest.tools().is_empty());
    let children = Children::default();
    let runtime = Runtime::new(
        vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
        Arc::new(microcrab_session::runtime::tool::AllowTools::new([
            "delegate",
        ])),
    )
    .unwrap()
    .with_agent_binding(guest.lifecycle())
    .unwrap();
    let factory = make_factory(
        root.path(),
        host.clone(),
        &runtime,
        children.clone(),
        Some(&guest),
    );
    let catalog = guest.selection_catalog();
    let target = catalog
        .iter()
        .find(|agent| agent.name == "greeter")
        .unwrap()
        .clone();
    assert!(target.tools.is_empty());
    assert!(target.modes[0].permissions.is_empty());
    assert!(select_child(&catalog, None, "coordinator", Some("talk")).is_err());
    let parent = Session::builder(
        DelegateOnce(Mutex::new(true), target.clone()),
        runtime.with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
            children.clone(),
            factory,
        ))),
    )
    .session_id("bound-parent")
    .host(host)
    .agent(guest.agents()[0].clone())
    .catalog(catalog)
    .permissions(PermissionConfig {
        ..Default::default()
    })
    .build()
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let (_, child) = start_child(&parent, &target).await;
        assert_eq!(parent.selected_mode().as_deref(), Some("talk"));
        assert_eq!(child.selected_mode().as_deref(), Some("welcome"));
        let parent_view = parent.context_snapshot().unwrap();
        let child_view = child.context_snapshot().unwrap();
        assert!(!parent_view.tools.iter().any(|tool| tool.name == "greet"));
        assert!(child_view.tools.iter().any(|tool| tool.name == "greet"));
        assert!(!child_view.tools.iter().any(|tool| tool.name == "delegate"));
        assert!(
            !parent
                .child_accepts_user_input(child.process_control().session_id())
                .unwrap()
        );
        let checkpoint = child.checkpoint().await.unwrap();
        let resolved = checkpoint.agent.unwrap().current().unwrap();
        assert_eq!(resolved.name, "greeter");
        assert_eq!(resolved.modes[0].permissions.len(), 1);
        assert_eq!(
            checkpoint.state.agent_component(),
            Some(guest.lifecycle().component())
        );
        children.close().await.unwrap();
        parent.close().await.unwrap();
    })
    .await
    .expect("bound delegation must settle");
}

async fn exercise_child_restore(component: Option<Vec<u8>>) {
    use microcrab_session::runtime::wasm::{WasmAgent, WasmLimits};
    let timeout = if component.is_some() { 45 } else { 5 };
    tokio::time::timeout(std::time::Duration::from_secs(timeout), async {
        let root = tempfile::tempdir().unwrap();
        let host: Arc<dyn Host> = Arc::new(
            microcrab_host_native::NativeHost::new(root.path(), Default::default()).unwrap(),
        );
        let children = Children::default();
        let runtime = Runtime::new(
            vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
            Arc::new(microcrab_session::runtime::tool::AllowTools::new([
                "delegate",
            ])),
        )
        .unwrap();
        let load = |host: Arc<dyn Host>| component.as_ref().map(|bytes| {
            WasmAgent::load(bytes, WasmLimits::default(), host).unwrap()
        });
        let guest = load(host.clone());
        let journals = Arc::new(crate::tests::TestJournals::default());
        let mut factory = make_factory(root.path(), host.clone(), &runtime, children.clone(), guest.as_ref());
        Arc::get_mut(&mut factory).unwrap().config.journals = Some(journals.clone());
        let target = factory.config.catalog[0].clone();
        let parent_journal=microcrab_session::runtime::journal::MemoryJournal::new();
        let parent = Session::builder(
            DelegateOnce(Mutex::new(true), target.clone()),
            runtime.with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
                children.clone(),
                factory.clone(),
            ))),
        )
        .session_id("root-owner")
        .journal(parent_journal.clone())
        .host(host.clone())
        .catalog(vec![target.clone()])
        .build()
        .unwrap();
        let (child_id, child) = start_child(&parent, &target).await;
        let old_identity = child.communication_identity().unwrap();
        children.close().await.unwrap();
        parent.close().await.unwrap();
        let recover=parent_journal.latest().unwrap();
        assert!(recover.state.communication.as_ref().unwrap().correspondents.iter().any(|row|row.agent_id==old_identity.agent_id),"normal child-first shutdown retains exact persistent lineage in the final parent checkpoint");
        assert!(parent.state_view().unwrap()["correspondents"].as_array().unwrap().is_empty(),"closed endpoints do not remain advertised as live addresses");
        drop(child);
        drop(parent);
        drop(factory);
        let children = Children::default();
        let runtime = Runtime::new(
            vec![ToolRegistration::Builtin(BuiltinTool::Delegate)],
            Arc::new(microcrab_session::runtime::tool::AllowTools::new([
                "delegate",
            ])),
        )
        .unwrap();
        let restore_gate = Arc::new(RestoreGate {
            entered: Default::default(),
            release: tokio::sync::Semaphore::new(0),
        });
        let host: Arc<dyn Host> = if component.is_some() {
            Arc::new(microcrab_host_native::NativeHost::new_filesystem(root.path(), Default::default()).unwrap())
        } else { host };
        // Parent authority reflects the current Host. Leave the factory with
        // the old projection so copying its handles cannot pass reattachment.
        let parent_catalog = load(host.clone())
            .map(|current| current.agents().to_vec())
            .unwrap_or_else(|| vec![agent()]);
        let restored_factory = Arc::new(
            make_factory(root.path(), host.clone(), &runtime, children.clone(), guest.as_ref())
                .as_ref()
                .clone()
                .with_child_configuration(restore_gate.clone()),
        );
        let parent = Session::restore(
            Session::builder(
                Answer,
                runtime.with_delegate_executor(Arc::new(OwnedDelegateExecutor::new(
                    children.clone(),
                    restored_factory.clone(),
                ))),
            )
            .session_id("root-owner")
            .host(host)
            .catalog(parent_catalog),
            recover,
        )
        .await
        .unwrap();
        let scope = ChildLineageScope {
            owner: String::new(),
            root_session: "root-owner".into(),
            parent_session: "root-owner".into(),
            child_session: child_id.clone(),
        };
        let journal = journals.reopen(&child_id).await;
        let frozen = journal.head_recover().await.unwrap().unwrap().context;
        let cursor = journal.cursor().await.unwrap();
        let initial = journal.clone();
        let restoring_factory = restored_factory.clone();
        let restoring_parent = parent.clone();
        let restoring_scope = scope.clone();
        let mut restoring = tokio::spawn(async move {
            restoring_factory
                .restore_child(&restoring_parent, &restoring_scope, initial)
                .await
        });
        tokio::select! {
            _ = restore_gate.entered.notified() => {}
            result = &mut restoring => panic!("restore ended before configuration: {:?}", result.unwrap().err()),
        }
        assert_eq!(journal.cursor().await.as_ref(), Some(&cursor));
        assert!(
            restored_factory
                .restore_child(&parent, &scope, journal.clone())
                .await
                .is_err(),
            "concurrent restoration is rejected before sharing process and Journal owners"
        );
        assert!(
            journal.head_recover().await.unwrap().is_some(),
            "rejected concurrent restore cannot close the active Journal"
        );
        restore_gate.release.add_permits(1);
        let child = restoring.await.unwrap().unwrap();
        assert!(
            restored_factory
                .restore_child(&parent, &scope, journal.clone())
                .await
                .is_err(),
            "already-bound child cannot be constructed twice"
        );
        assert_eq!(
            child.session.communication_identity().unwrap(),
            old_identity
        );
        let live = child.session.context_snapshot().unwrap();
        if component.is_some() {
            assert!(live.pending_epoch);
            assert_ne!(live.system, frozen.system);
            let shell = &target.tools[0].name;
            assert!(restored_factory.config.catalog[0].tools.iter().any(|tool| &tool.name == shell));
            assert!(frozen.tools.iter().any(|tool| &tool.name == shell));
            assert!(!live.tools.iter().any(|tool| &tool.name == shell));
            assert_eq!(child.session.state().agent_init[0].attempt, 1);
        } else {
            assert_eq!(serde_json::to_value(live).unwrap(), serde_json::to_value(&frozen).unwrap());
        }
        assert!(parent.child_accepts_user_input(&child_id).unwrap());
        assert!(
            !parent.executions().has_pending(),
            "the former delegate Job is interrupted, not revived"
        );
        parent
            .submit_child_user(&child_id, "explicit targeted user")
            .await
            .unwrap();
        assert_eq!(
            child.session.subscribe_activity().borrow().outcome_sequence,
            1
        );
        if component.is_some() {
            let admitted = child.session.checkpoint().await.unwrap();
            assert_eq!(admitted.context.epoch, frozen.epoch + 1);
            assert_eq!(admitted.state.agent_init[0].attempt, 1);
            let durable = journal.head_recover().await.unwrap().unwrap();
            assert_eq!(durable.context.epoch, admitted.context.epoch);
            assert_eq!(durable.context.tools, admitted.context.tools);
            parent.close().await.unwrap();
            children.close().await.unwrap();
            return;
        }
        let processes = child.session.process_control();
        let handle = processes
            .launch_shell(
                "native_restore_test",
                "owner_after_duplicate",
                microcrab_host_api::ShellRequest {
                    command: "echo restored-owner".into(),
                    cwd: None,
                    output_bytes: 1024,
                },
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(processes.owns_process(handle));
        processes
            .release_process(handle, CancellationToken::new())
            .await
            .unwrap();
        child.session.checkpoint().await.unwrap();
        assert!(
            journal.head_recover().await.unwrap().is_some(),
            "original child Journal remains writable after duplicate rejection"
        );
        parent.close().await.unwrap();
        children.close().await.unwrap();
    })
    .await
    .unwrap();
}

async fn start_child(parent: &Session, target: &AgentInfo) -> (String, Session) {
    parent.submit("start child").await.unwrap();
    let mut registry_changes = parent.executions().subscribe();
    let (child_id, child) = loop {
        let row = parent
            .execution_snapshots()
            .into_iter()
            .find(|row| row.tool == "delegate")
            .expect("delegate execution admitted");
        if let Some(binding) = &row.delegate_child
            && let Ok(child) = parent.inspect_child(&binding.session_id, &target.name)
        {
            break (binding.session_id.clone(), child);
        }
        assert!(
            row.status.is_pending(),
            "delegate settled before child publication: {:?}",
            row.failure
        );
        registry_changes.changed().await.unwrap();
    };
    let mut activity = child.subscribe_activity();
    while activity.borrow().outcome_sequence < 1 {
        activity.changed().await.unwrap();
    }
    (child_id, child)
}

struct RejectGuest;

#[async_trait]
impl ChildConfiguration for RejectGuest {
    fn validate_guest(&self, _: &microcrab_session::runtime::wasm::WasmAgent) -> Result<(), Error> {
        Err(Error::config("child projection rejected by embedding"))
    }

    async fn apply(&self, _: &Session) -> Result<(), Error> {
        panic!("rejected Guest must not reach Session configuration")
    }
}

#[tokio::test]
#[ignore = "requires MICROCRAB_UNIVERSAL_WASM"]
async fn maintained_universal_child_checks_embedding_before_journal_reservation() {
    use microcrab_session::runtime::wasm::{WasmAgent, WasmLimits};
    let bytes = std::fs::read(std::env::var_os("MICROCRAB_UNIVERSAL_WASM").unwrap()).unwrap();
    let root = tempfile::tempdir().unwrap();
    let host: Arc<dyn Host> =
        Arc::new(microcrab_host_native::NativeHost::new(root.path(), Default::default()).unwrap());
    let guest = WasmAgent::load(&bytes, WasmLimits::default(), host.clone()).unwrap();
    let runtime = Runtime::new(vec![], Arc::new(DeclarativePermission)).unwrap();
    let journals = Arc::new(crate::tests::TestJournals::default());
    let mut factory = make_factory(
        root.path(),
        host,
        &runtime,
        Children::default(),
        Some(&guest),
    );
    Arc::get_mut(&mut factory).unwrap().config.journals = Some(journals.clone());
    let mut factory = (*factory)
        .clone()
        .with_child_configuration(Arc::new(RejectGuest));
    let parent = Session::builder_arc(Arc::new(Answer), runtime)
        .build()
        .unwrap();
    let selected = &guest.agents()[0];
    let create = |factory: NativeChildFactory| {
        let processes = parent.process_control();
        async move {
            factory
                .create(
                    None,
                    &selected.name,
                    Some(&selected.modes[0].name),
                    "isolated",
                    processes,
                )
                .await
                .err()
                .expect("child must be rejected")
        }
    };
    assert!(
        create(factory.clone())
            .await
            .to_string()
            .contains("rejected by embedding")
    );
    factory.config.wasm = guest.tools();
    assert!(
        create(factory)
            .await
            .to_string()
            .contains("resolve their own Guest tools")
    );
    assert!(
        journals.is_empty(),
        "rejected child must not reserve a journal"
    );
    parent.close().await.unwrap();
}

struct RestoreGate {
    entered: tokio::sync::Notify,
    release: tokio::sync::Semaphore,
}
#[async_trait]
impl ChildConfiguration for RestoreGate {
    async fn apply(&self, _: &Session) -> Result<(), Error> {
        self.entered.notify_one();
        self.release
            .acquire()
            .await
            .map_err(|_| Error::Closed)?
            .forget();
        Ok(())
    }
}
