#![cfg(feature = "wasm")]
//! Metadata-only agents retain their modes without gaining Host execution ports.
use crate::typed_agent_fixture;
use async_trait::async_trait;
use microcrab_host_api::{Host, HostAPI, HostInfo, OsFamily, ToolError};
use microcrab_protocol::{Response, ToolCall, ToolDefinition};
use microcrab_session::{
    Auditor, Client, Error, Session, VariableView,
    context::{Content, ContentItem},
    runtime::{
        Runtime, ToolRegistration,
        execution::ToolOutput,
        tool::{AllowTools, Tool, ToolContext},
        wasm::{WasmAgent, WasmLimits},
    },
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;

struct Hostless;
impl microcrab_host_api::ProcessApi for Hostless {}
impl microcrab_host_api::ShellApi for Hostless {}
impl microcrab_host_api::FsApi for Hostless {}
impl microcrab_host_api::NetApi for Hostless {}
impl HostAPI for Hostless {}
#[async_trait]
impl Host for Hostless {
    fn info(&self) -> Result<HostInfo, ToolError> {
        Ok(HostInfo {
            os_family: OsFamily::Other,
            os: "hostless-fixture".into(),
            arch: "wasm32".into(),
            shell: String::new(),
            path_separator: "/".into(),
            newline: "\n".into(),
            capabilities: vec![],
            resources: None,
            virtual_shell: None,
            description: Some("No filesystem, process, shell or network execution ports.".into()),
        })
    }
}

fn catalog() -> Value {
    json!([{"name":"chat-agent", "modes":[{"name":"chat", "role":"both"}],
        "variables":{}, "tools":[]}])
}
fn component(catalog: &Value) -> Vec<u8> {
    component_with_tools(catalog, false)
}
fn component_with_tools(catalog: &Value, with_invoke: bool) -> Vec<u8> {
    fixture(catalog, with_invoke, 0, true)
}
fn fixture(catalog: &Value, with_invoke: bool, selected: usize, section: bool) -> Vec<u8> {
    wat::parse_str(fixture_text(catalog, with_invoke, selected, section)).unwrap()
}
fn fixture_text(catalog: &Value, with_invoke: bool, selected: usize, section: bool) -> String {
    let catalog = catalog.to_string();
    let escaped: String = catalog
        .bytes()
        .map(|byte| format!("\\{byte:02x}"))
        .collect();
    // Keep catalog data and canonical ABI allocation regions disjoint, including
    // fixtures at and above the tool-count bound. Invoke is never advertised.
    let text = format!(
        r#"(component
          (core module $m
            (memory (export "memory") 4)
            (global $heap (mut i32) (i32.const 65536))
            (data (i32.const 128) "{escaped}")
            (func (export "realloc") (param i32 i32 i32 i32) (result i32)
              (local $old i32) global.get $heap local.tee $old
              local.get 3 i32.add global.set $heap local.get $old)
            (func (export "describe") (param i32 i32) (result i32)
              i32.const 0 i32.const 0 i32.store
              i32.const 4 i32.const 128 i32.store
              i32.const 8 i32.const {length} i32.store i32.const 0)
            (func (export "invoke") (param i32 i32 i32 i32 i32 i32) (result i32) unreachable))
          (core instance $i (instantiate $m))
          (func (export "describe") (param "host-info" string) (result (result string (error string)))
            (canon lift (core func $i "describe") (memory (core memory $i "memory")) (realloc (core func $i "realloc"))))
          (func (export "invoke") (param "host-info" string) (param "name" string) (param "arguments" string)
            (result (result string (error string)))
            (canon lift (core func $i "invoke") (memory (core memory $i "memory")) (realloc (core func $i "realloc")))))"#,
        length = catalog.len()
    );
    let mut typed = typed_agent_fixture::resolved_text(
        &text,
        typed_agent_fixture::READY_INIT_BODY,
        &catalog,
        selected,
        section,
    );
    if !with_invoke {
        typed.truncate(
            typed
                .find("(func (export \"invoke\") (type $fixture_invoke_ty)")
                .unwrap(),
        );
        typed.push(')');
    }
    typed
}
fn load(catalog: &Value) -> Result<WasmAgent, Error> {
    WasmAgent::load(
        &component(catalog),
        WasmLimits::default(),
        Arc::new(Hostless),
    )
}

#[test]
#[ignore = "requires both packaged hello-guest variants in MICROCRAB_TEST_SDK_COMPONENTS"]
fn packaged_sdk_variants_match_static_identity_and_executable_tools() {
    use microcrab_agent_types::catalog::StaticCatalog;
    let root = std::path::PathBuf::from(
        std::env::var_os("MICROCRAB_TEST_SDK_COMPONENTS").expect("SDK component directory"),
    );
    let load = |bytes: &[u8]| WasmAgent::load(bytes, WasmLimits::default(), Arc::new(Hostless));
    for (file, name, mode, tools) in [
        ("chat.wasm", "hello-chat", "talk", vec![]),
        ("tools.wasm", "hello-guest", "default", vec!["greet"]),
    ] {
        let bytes = std::fs::read(root.join(file)).unwrap();
        let catalog = StaticCatalog::from_component(&bytes).unwrap();
        let loaded = load(&bytes).unwrap();
        catalog.verify_loaded(loaded.agents()).unwrap();
        let [agent] = loaded.agents() else {
            panic!("expected one SDK Agent");
        };
        assert_eq!(agent.name, name);
        assert_eq!(agent.modes[0].name, mode);
        assert_eq!(loaded.tools().len(), tools.len());
        let names: Vec<_> = agent.tools.iter().map(|tool| tool.name.as_str()).collect();
        assert_eq!(names, tools);
    }
    let mut mismatched = std::fs::read(root.join("tools.component.wasm")).unwrap();
    let chat = std::fs::read(root.join("chat.wasm")).unwrap();
    StaticCatalog::from_component(&chat)
        .unwrap()
        .append_to(&mut mismatched)
        .unwrap();
    let error = load(&mismatched)
        .err()
        .expect("wrong outer identity must be rejected");
    assert!(
        error
            .to_string()
            .contains("Selected Agent is not exported by this component"),
        "{error}"
    );
}

#[test]
#[ignore = "requires packaged delegation.wasm in MICROCRAB_TEST_SDK_COMPONENTS"]
fn packaged_sdk_probe_keeps_catalogs_separate_between_agents() {
    let root = std::path::PathBuf::from(
        std::env::var_os("MICROCRAB_TEST_SDK_COMPONENTS").expect("SDK component directory"),
    );
    let bytes = std::fs::read(root.join("delegation.wasm")).unwrap();
    let report = WasmAgent::probe(&bytes, WasmLimits::default(), Arc::new(Hostless));
    assert!(report.healthy, "{report:?}");
    let [parent, child] = report.agents.as_slice() else {
        panic!("expected one projection for each Agent");
    };
    assert_eq!(parent.name, "coordinator");
    assert!(parent.tools.is_empty());
    assert_eq!(child.name, "greeter");
    assert_eq!(child.tools.len(), 1);
    assert_eq!(child.tools[0].name, "greet");
}

#[test]
fn probe_requires_one_catalog_and_complete_mode_policies_per_agent() {
    let spec = json!([{
        "name":"shared", "variables":{},
        "modes":[
            {"name":"first", "role":"both", "permissions":[{"action":"allow"}]},
            {"name":"second", "role":"both", "permissions":[{"action":"deny"}]}
        ],
        "tools":[{"name":"echo", "description":"shared tool", "parameters":{"type":"object"}}]
    }]);
    let text = fixture_text(&spec, true, 0, true);
    let probe = |text: &str| {
        WasmAgent::probe(
            &wat::parse_str(text).unwrap(),
            WasmLimits::default(),
            Arc::new(Hostless),
        )
    };
    let valid = probe(&text);
    assert!(valid.healthy, "{valid:?}");
    assert_eq!(valid.agents.len(), 2);
    assert_ne!(
        valid.agents[0].modes[0].permissions,
        valid.agents[1].modes[0].permissions
    );

    // Mutate just the last projection payload, preserving the WAT data offsets.
    let escape = |value: &str| {
        value
            .bytes()
            .map(|byte| format!("\\{byte:02x}"))
            .collect::<String>()
    };
    for (before, after, reason) in [
        ("shared tool", "hidden tool", "definitions"),
        ("\"allow\"", "\"ask\"  ", "permissions"),
    ] {
        let (head, tail) = text.rsplit_once(&escape(before)).unwrap();
        let report = probe(&format!("{head}{}{tail}", escape(after)));
        assert!(!report.healthy, "{reason} changed across modes");
        assert_eq!(
            report.failure_phase.as_deref(),
            Some("project-tools"),
            "{report:?}"
        );
        assert_eq!(
            report.failure_code.as_deref(),
            Some("inconsistent_mode_projection")
        );
        assert!(
            report.diagnostic.as_deref().is_some_and(
                |message| message.contains("shared/second") && message.contains(reason)
            ),
            "{report:?}"
        );
        assert!(report.agents.is_empty());
    }
}

#[test]
#[ignore = "requires packaged multi.wasm in MICROCRAB_TEST_SDK_COMPONENTS"]
fn packaged_sdk_multi_mode_requires_selection_and_shares_the_agent_catalog() {
    let root = std::path::PathBuf::from(
        std::env::var_os("MICROCRAB_TEST_SDK_COMPONENTS").expect("SDK component directory"),
    );
    let bytes = std::fs::read(root.join("multi.wasm")).unwrap();
    let load = |mode| {
        WasmAgent::load_selected(
            &bytes,
            WasmLimits::default(),
            Arc::new(Hostless),
            "hello-guest",
            mode,
        )
    };
    let implicit = WasmAgent::load(&bytes, WasmLimits::default(), Arc::new(Hostless))
        .err()
        .expect("ambiguous automatic selection");
    assert!(
        implicit
            .to_string()
            .contains("Multiple modes require an explicit selection"),
        "{implicit}"
    );
    let report = WasmAgent::probe(&bytes, WasmLimits::default(), Arc::new(Hostless));
    assert!(
        report.healthy,
        "{:?}: {:?}",
        report.failure_code, report.diagnostic
    );
    assert_eq!(report.agents.len(), 2);
    for (projection, mode) in report.agents.iter().zip(["default", "talk"]) {
        assert_eq!(projection.name, "hello-guest");
        assert_eq!(projection.modes.len(), 1);
        assert_eq!(projection.modes[0].name, mode);
        assert_eq!(projection.tools.len(), 1);
    }
    let missing = load("missing")
        .err()
        .expect("no fallback for an unknown mode");
    assert!(
        missing.to_string().contains("Selected mode is absent"),
        "{missing}"
    );

    let greeting = load("default").unwrap();
    let chat = load("talk").unwrap();
    // Find the smallest per-selection budget without coupling to SDK JSON spelling.
    let mut low = 1;
    let mut high = WasmLimits::default().max_output_bytes;
    while low < high {
        let middle = low + (high - low) / 2;
        let limits = WasmLimits {
            max_output_bytes: middle,
            ..Default::default()
        };
        if ["default", "talk"].iter().all(|mode| {
            WasmAgent::load_selected(
                &bytes,
                limits.clone(),
                Arc::new(Hostless),
                "hello-guest",
                mode,
            )
            .is_ok()
        }) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    let limits = WasmLimits {
        max_output_bytes: high,
        ..Default::default()
    };
    for mode in ["default", "talk"] {
        WasmAgent::load_selected(
            &bytes,
            limits.clone(),
            Arc::new(Hostless),
            "hello-guest",
            mode,
        )
        .unwrap();
    }
    let limited = WasmAgent::probe(&bytes, limits, Arc::new(Hostless));
    assert!(!limited.healthy);
    assert!(limited.agents.is_empty());
    assert!(
        limited.failure_code.as_deref() == Some("probe_budget_exceeded")
            || limited
                .diagnostic
                .as_deref()
                .is_some_and(|reason| reason.contains("hello-guest/talk")),
        "{limited:?}"
    );
    assert_eq!(
        greeting.lifecycle().component(),
        chat.lifecycle().component()
    );
    assert_eq!(greeting.modes(), &["default", "talk"]);
    assert_eq!(chat.modes(), greeting.modes());
    assert_eq!(greeting.tools().len(), 1);
    assert_eq!(greeting.tools()[0].definition().name, "greet");
    assert_eq!(greeting.agents(), chat.agents());
    assert_eq!(chat.tools().len(), 1);
    use microcrab_session::policy::Action;
    for (mode, action) in chat.agents()[0]
        .modes
        .iter()
        .zip([Action::Allow, Action::Deny])
    {
        assert_eq!(mode.permissions.len(), 1);
        assert_eq!(mode.permissions[0].action, action);
    }

    let create = |user_mode: &str| {
        let runtime = Runtime::new(
            chat.tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(AllowTools::new(["client_echo"])),
        )
        .unwrap()
        .with_agent_binding(chat.lifecycle())
        .unwrap();
        Session::builder(Model(AtomicUsize::new(0)), runtime)
            .agent(chat.agents()[0].clone())
            .permissions(microcrab_session::policy::PermissionConfig {
                mode: user_mode.into(),
                ..Default::default()
            })
            .build()
    };
    for user_mode in ["", "talk", "default"] {
        let session = create(user_mode).unwrap();
        assert_eq!(session.selected_mode().as_deref(), Some("talk"));
    }
}

#[tokio::test]
#[ignore = "requires packaged multi.wasm in MICROCRAB_TEST_SDK_COMPONENTS"]
async fn packaged_sdk_live_mode_switch_keeps_definitions_and_applies_the_new_policy() {
    use microcrab_session::policy::SessionPermission;
    use microcrab_session::runtime::{BuiltinTool, execution::ExecutionStatus};
    struct Observe(Arc<std::sync::Mutex<Vec<Content>>>);
    #[async_trait]
    impl Client for Observe {
        async fn complete(
            &self,
            content: &Content,
            _: &dyn Auditor,
            _: &dyn VariableView,
            _: CancellationToken,
        ) -> Result<Response, microcrab_generate_transport::Error> {
            assert!(content.tools.iter().any(|tool| tool.name == "send_message"));
            let mut observed = self.0.lock().unwrap();
            assert!(content.tools.iter().any(|tool| tool.name == "greet"));
            observed.push(content.clone());
            let call = |id: &str, name: &str, arguments| ToolCall {
                provider_metadata: None,
                id: id.into(),
                name: name.into(),
                arguments,
            };
            let tool_calls = match observed.len() {
                2 => vec![
                    call("switch", "switch_mode", json!({"mode":"talk"})),
                    call("live-greet", "greet", json!({"name":"MicroCrab"})),
                ],
                3 => vec![call("denied", "greet", json!({"name":"MicroCrab"}))],
                _ => vec![],
            };
            if observed.len() == 3 {
                assert!(
                    content.items.iter().any(|item| matches!(item,
                        ContentItem::Tool { call_id, content, .. }
                            if call_id == "live-greet" && content.contains("Hello, MicroCrab!")
                    )),
                    "the current batch must retain default authority"
                );
            }
            Ok(Response {
                provider_metadata: None,
                content: if tool_calls.is_empty() {
                    "done".into()
                } else {
                    String::new()
                },
                tool_calls,
                usage: Default::default(),
            })
        }
    }
    let root = std::path::PathBuf::from(std::env::var_os("MICROCRAB_TEST_SDK_COMPONENTS").unwrap());
    let guest = WasmAgent::load_selected(
        &std::fs::read(root.join("multi.wasm")).unwrap(),
        WasmLimits::default(),
        Arc::new(Hostless),
        "hello-guest",
        "talk",
    )
    .unwrap();
    let mut registrations = vec![ToolRegistration::Builtin(BuiltinTool::SwitchMode)];
    registrations.extend(guest.tools().into_iter().map(ToolRegistration::Wasm));
    let policy = Arc::new(AllowTools::new(["switch_mode"]));
    let runtime = Runtime::new(registrations, policy.clone())
        .unwrap()
        .with_agent_binding(guest.lifecycle())
        .unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let session = Session::builder(Observe(observed.clone()), runtime)
        .agent(guest.agents()[0].clone())
        .host(Arc::new(Hostless))
        .permissions(microcrab_session::policy::PermissionConfig {
            overrides: policy.initial_overrides(),
            ..Default::default()
        })
        .journal_arc(Arc::new(
            microcrab_session::runtime::journal::MemoryJournal::default(),
        ))
        .build()
        .unwrap();
    session.submit("first").await.unwrap();
    let initial = session.state().epoch_id;
    assert_eq!(session.selected_mode().as_deref(), Some("talk"));
    session.select_mode("default").await.unwrap();
    session.submit("switch back").await.unwrap();
    let rows = session.execution_snapshots();
    let before = rows.iter().find(|row| row.call_id == "live-greet").unwrap();
    assert_eq!(before.mode.as_deref(), Some("default"));
    assert_eq!(before.status, ExecutionStatus::Succeeded);
    let after = rows.iter().find(|row| row.call_id == "denied").unwrap();
    assert_eq!(after.mode.as_deref(), Some("talk"));
    assert_eq!(after.status, ExecutionStatus::Failed);
    assert_eq!(
        after.diagnostic.as_ref().unwrap().code,
        microcrab_session::observation::diagnostics::DiagnosticCode::PermissionDenied
    );
    session.submit("continue").await.unwrap();
    let record = session.checkpoint().await.unwrap();
    assert_eq!(record.state.epoch_id, initial);
    assert_eq!(record.state.agent_init.len(), 1);
    assert_eq!(record.state.selected_mode.as_deref(), Some("talk"));
    assert_eq!(record.agent.unwrap().current().unwrap().tools.len(), 1);
    {
        let requests = observed.lock().unwrap();
        assert_eq!(requests.len(), 5);
        assert_eq!(requests[1].turn_id, requests[2].turn_id);
        for request in &requests[1..] {
            assert_eq!(request.epoch, requests[0].epoch);
            assert_eq!(request.system, requests[0].system);
            assert_eq!(request.tools, requests[0].tools);
        }
    }
    session.close().await.unwrap();
}

#[test]
fn retired_init_is_rejected_even_alongside_valid_resolve() {
    let text = fixture_text(&catalog(), false, 0, true);
    let legacy = text.replace(
        r#"(export "on-session-created") (type $fixture_init_ty)"#,
        r#"(export "init") (type $fixture_init_ty)"#,
    );
    let bytes = wat::parse_str(legacy).unwrap();
    let error = WasmAgent::load(&bytes, WasmLimits::default(), Arc::new(Hostless))
        .err()
        .expect("retired init must not be ignored");
    assert!(error.to_string().contains("retired init"), "{error}");
}

#[tokio::test]
async fn resolve_only_guest_settles_without_creation_or_tools() {
    let mut text = fixture_text(&catalog(), false, 0, true);
    let start = text.find("(type $fixture_init_ty (func async").unwrap();
    let end = text.find("(type $resolution_result (result").unwrap();
    // Retain the identity section emitted immediately before the Resolve types.
    let end = text[start..end]
        .find("(@custom")
        .map_or(end, |offset| start + offset);
    text.replace_range(start..end, "");
    let bytes = wat::parse_str(text).unwrap();
    let agent = WasmAgent::load(&bytes, WasmLimits::default(), Arc::new(Hostless)).unwrap();
    assert!(agent.tools().is_empty());
    let runtime = Runtime::new(vec![], Arc::new(AllowTools::new(["echo"])))
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
    let session = Session::builder(Model(AtomicUsize::new(0)), runtime)
        .agent(agent.agents()[0].clone())
        .permissions(microcrab_session::policy::PermissionConfig {
            ..Default::default()
        })
        .journal_arc(Arc::new(
            microcrab_session::runtime::journal::MemoryJournal::default(),
        ))
        .build()
        .unwrap();
    session.start().await.unwrap();
    session.start().await.unwrap();
    assert!(session.agent_initialization_complete());
    assert_eq!(session.state().agent_init.len(), 1);
    assert_eq!(session.state().agent_init[0].attempt, 1);
    session.close().await.unwrap();
}

#[test]
fn legacy_describe_cannot_execute_even_with_a_valid_outer_identity() {
    use microcrab_agent_types::catalog::StaticCatalog;
    let mut bytes = wat::parse_str(
        r#"(component
        (core module $m
          (memory (export "memory") 1)
          (func (export "describe") (result i32) unreachable))
        (core instance $i (instantiate $m))
        (func (export "describe") (result (result string (error string)))
          (canon lift (core func $i "describe") (memory (core memory $i "memory")))))"#,
    )
    .unwrap();
    let identity = StaticCatalog::from_component(&component(&catalog())).unwrap();
    identity.append_to(&mut bytes).unwrap();
    assert_eq!(StaticCatalog::from_component(&bytes).unwrap(), identity);
    let error = WasmAgent::load(&bytes, WasmLimits::default(), Arc::new(Hostless))
        .err()
        .expect("legacy execution must be rejected before calling describe");
    assert!(
        error
            .to_string()
            .contains("0.12.0 describe is not executable"),
        "{error}"
    );
}

#[test]
fn hostless_agent_keeps_validated_metadata_without_declared_tools() {
    let host = Hostless;
    assert!(host.tool_capabilities().is_empty());
    assert!(host.capabilities().supported_operations.is_empty());
    assert!(host.info().unwrap().capabilities.is_empty());
    let agent = load(&catalog()).unwrap();
    assert_eq!(agent.agents().len(), 1);
    assert_eq!(agent.agents()[0].name, "chat-agent");
    assert_eq!(agent.modes(), &["chat"]);
    assert!(agent.agents()[0].tools.is_empty());
    assert!(agent.tools().is_empty());
}

#[test]
fn binding_is_explicit_unique_and_scoped_to_one_loaded_instance() {
    let mut value = catalog();
    value[0]["tools"] = json!([{"name":"echo", "description":"", "parameters":{"type":"object"}}]);
    let bytes = component_with_tools(&value, true);
    let load = || WasmAgent::load(&bytes, WasmLimits::default(), Arc::new(Hostless)).unwrap();
    let agent = load();
    let other = load();
    assert_eq!(agent.lifecycle().component(), other.lifecycle().component());
    let runtime = || {
        Runtime::new(
            agent
                .tools()
                .into_iter()
                .map(ToolRegistration::Wasm)
                .collect(),
            Arc::new(AllowTools::new(["echo"])),
        )
        .unwrap()
    };
    let error = Session::builder(Model(AtomicUsize::new(0)), runtime())
        .agent(agent.agents()[0].clone())
        .build()
        .err()
        .expect("missing binding");
    assert!(
        error.to_string().contains("explicit Runtime Agent binding"),
        "{error}"
    );
    assert!(runtime().with_agent_binding(other.lifecycle()).is_err());
    let bound = runtime().with_agent_binding(agent.lifecycle()).unwrap();
    assert!(bound.with_agent_binding(agent.lifecycle()).is_err());
}

#[test]
fn zero_tool_binding_checks_session_metadata_and_requires_unambiguous_selection() {
    let build = |guest: &WasmAgent, selected: Option<microcrab_session::AgentInfo>| {
        let runtime = Runtime::new(vec![], Arc::new(AllowTools::new(["client_echo"])))
            .unwrap()
            .with_agent_binding(guest.lifecycle())
            .unwrap();
        let builder = Session::builder(Model(AtomicUsize::new(0)), runtime);
        match selected {
            Some(info) => builder.agent(info).build(),
            None => builder.build(),
        }
    };
    let guest = load(&catalog()).unwrap();
    let info = &guest.agents()[0];
    let mut child_only = catalog();
    child_only[0]["modes"][0]["role"] = json!("sub_agent");
    let child = load(&child_only).unwrap();
    let err = build(&child, None)
        .err()
        .expect("child-only mode on a root");
    assert!(err.to_string().contains("ineligible"), "{err}");
    assert_eq!(
        build(&guest, None).unwrap().selected_mode().as_deref(),
        Some("chat")
    );
    let selected = build(&guest, Some(info.clone())).unwrap();
    assert_eq!(selected.selected_mode().as_deref(), Some("chat"));
    for key in ["name", "role", "prompt", "description"] {
        let mut replaced = info.clone();
        match key {
            "name" => replaced.name = "another".into(),
            "role" => replaced.modes[0].role = microcrab_agent_types::AgentRole::MainAgent,
            "prompt" => replaced.modes[0].prompt = "other".into(),
            _ => replaced.modes[0].description = "other".into(),
        }
        let err = build(&guest, Some(replaced))
            .err()
            .expect("changed metadata");
        assert!(err.to_string().contains("metadata differs"), "{key}: {err}");
    }
    let mut multiple = catalog();
    let mut second = multiple[0].clone();
    second["name"] = json!("second");
    multiple.as_array_mut().unwrap().push(second);
    let err = load(&multiple).err().expect("ambiguous selection");
    assert!(
        err.to_string()
            .contains("Multiple Agents require an explicit selection"),
        "{err}"
    );
    let first_only = fixture(&multiple, false, 0, true);
    WasmAgent::load_selected(
        &first_only,
        WasmLimits::default(),
        Arc::new(Hostless),
        "chat-agent",
        "chat",
    )
    .unwrap();
    let report = WasmAgent::probe(&first_only, WasmLimits::default(), Arc::new(Hostless));
    assert!(!report.healthy);
    assert_eq!(report.failure_phase.as_deref(), Some("resolve"));
    assert!(
        report
            .diagnostic
            .as_deref()
            .unwrap()
            .starts_with("second/chat:"),
        "{report:?}"
    );
    assert!(report.agents.is_empty());
    let bytes = fixture(&multiple, false, 1, true);
    let guest = WasmAgent::load_selected(
        &bytes,
        WasmLimits::default(),
        Arc::new(Hostless),
        "second",
        "chat",
    )
    .unwrap();
    assert_eq!(guest.agents().len(), 1);
    assert_eq!(guest.agents()[0].name, "second");
    let selectable = guest.selection_catalog();
    assert_eq!(selectable.len(), 2);
    assert_eq!(selectable[0].name, "chat-agent");
    assert!(selectable[0].tools.is_empty());
    assert!(selectable[0].modes[0].permissions.is_empty());
    assert_eq!(selectable[1], guest.agents()[0]);
    assert!(build(&guest, Some(guest.agents()[0].clone())).is_ok());
}

#[test]
fn zero_tool_binding_cannot_install_agent_dispatch_on_one_shot() {
    let guest = load(&catalog()).unwrap();
    let runtime = Runtime::new(vec![], Arc::new(AllowTools::new(["client_echo"])))
        .unwrap()
        .with_agent_binding(guest.lifecycle())
        .unwrap();
    let error = Session::builder(Model(AtomicUsize::new(0)), runtime)
        .kind(microcrab_session::SessionKind::OneShot)
        .build()
        .err()
        .expect("one-shot accepted a bound Guest");
    assert!(
        error.to_string().contains("one-shot functional Sessions"),
        "{error}"
    );
}

#[test]
fn static_identity_is_checked_against_the_executing_zero_tool_guest() {
    use microcrab_agent_types::catalog::StaticCatalog;

    let mut declaration = json!([{"name":"chat-agent", "modes":[{
        "name":"chat", "role":"both", "description":"", "prompt":""
    }]}]);
    let with_identity = |value: &Value| {
        let mut bytes = fixture(&catalog(), false, 0, false);
        StaticCatalog::from_json(&serde_json::to_vec(value).unwrap())
            .unwrap()
            .append_to(&mut bytes)
            .unwrap();
        bytes
    };
    let bytes = with_identity(&declaration);
    let loaded = WasmAgent::load(&bytes, WasmLimits::default(), Arc::new(Hostless)).unwrap();
    assert!(loaded.tools().is_empty());
    for (key, changed) in [
        ("role", "main_agent"),
        ("name", "other"),
        ("description", "other"),
        ("prompt", "other"),
    ] {
        let saved = declaration[0]["modes"][0][key].take();
        declaration[0]["modes"][0][key] = json!(changed);
        let bytes = with_identity(&declaration);
        let probe = WasmAgent::probe(&bytes, WasmLimits::default(), Arc::new(Hostless));
        assert_eq!(probe.failure_code.as_deref(), Some("resolve_failed"));
        assert!(
            probe
                .diagnostic
                .as_deref()
                .unwrap()
                .contains("differs from the selected static identity")
        );
        assert!(probe.agents.is_empty());
        assert!(WasmAgent::load(&bytes, WasmLimits::default(), Arc::new(Hostless)).is_err());
        declaration[0]["modes"][0][key] = saved;
    }
}

#[test]
fn projection_failures_preserve_phase_and_charge_error_payloads() {
    let mut value = catalog();
    value[0]["tools"] = json!([{
        "name":"echo", "description":"x".repeat(800), "parameters":{"type":"object"}
    }]);
    let text = fixture_text(&value, true, 0, true);
    let project = r#"(func (export "project") (result i32)"#;
    assert!(text.contains(project));
    let altered = |body: &str| {
        wat::parse_str(text.replacen(project, &format!("{project} {body}"), 1)).unwrap()
    };
    let trap = altered("unreachable");
    let rejected = altered("i32.const 0 i32.const 1 i32.store");
    let valid = wat::parse_str(&text).unwrap();
    assert!(WasmAgent::probe(&valid, WasmLimits::default(), Arc::new(Hostless)).healthy);
    for bytes in [&trap, &rejected] {
        let report = WasmAgent::probe(bytes, WasmLimits::default(), Arc::new(Hostless));
        assert_eq!(report.failure_phase.as_deref(), Some("project-tools"));
        assert_eq!(report.failure_code.as_deref(), Some("project_tools_failed"));
        assert!(report.agents.is_empty());
    }
    for bytes in [&valid, &rejected] {
        let limits = WasmLimits {
            max_output_bytes: 1024,
            ..Default::default()
        };
        let report = WasmAgent::probe(bytes, limits.clone(), Arc::new(Hostless));
        assert_eq!(report.failure_phase.as_deref(), Some("project-tools"));
        let error = WasmAgent::load(bytes, limits, Arc::new(Hostless))
            .err()
            .unwrap();
        assert!(
            matches!(error, Error::Limit(limit) if limit.kind == microcrab_session::LimitKind::ToolOutput)
        );
    }
}

fn rejected(catalog: &Value, reason: &str) {
    let error = load(catalog).err().expect("malformed catalog must fail");
    assert!(error.to_string().contains(reason), "{error}");
}
#[test]
fn zero_tools_does_not_remove_agent_mode_name_schema_or_count_validation() {
    rejected(&json!([]), "1..=32 agents");
    let too_many_agents = Value::Array(
        (0..33)
            .map(|index| {
                let mut agent = catalog()[0].clone();
                agent["name"] = json!(format!("agent_{index}"));
                agent
            })
            .collect(),
    );
    rejected(&too_many_agents, "1..=32 agents");
    let mut invalid = catalog();
    invalid[0]["modes"] = Value::Array(
        (0..33)
            .map(|index| json!({"name":format!("mode_{index}"),"role":"both"}))
            .collect(),
    );
    rejected(&invalid, "1..=32 modes");
    invalid = catalog();
    invalid[0]["modes"] = json!([]);
    rejected(&invalid, "1..=32 modes");
    invalid = catalog();
    invalid[0]["name"] = json!("");
    rejected(&invalid, "catalog agent name must match");
    invalid = catalog();
    invalid[0]["modes"][0]["name"] = json!("");
    rejected(&invalid, "catalog mode name must match");
    invalid = catalog();
    let duplicate = invalid[0].clone();
    invalid.as_array_mut().unwrap().push(duplicate);
    rejected(&invalid, "duplicate agent name in catalog");
    invalid = catalog();
    invalid[0]["modes"] = json!([{"name":"chat","role":"both"},{"name":"chat","role":"both"}]);
    rejected(&invalid, "duplicate mode name in catalog agent");
    invalid = catalog();
    invalid[0]["tools"] =
        json!([{"name":"bad name", "description":"", "parameters":{"type":"object"}}]);
    rejected(&invalid, "invalid or duplicate catalog tool name");
    invalid[0]["tools"][0]["name"] = json!("valid");
    invalid[0]["tools"][0]["parameters"] = json!({"type":"string"});
    rejected(&invalid, "tool parameters must declare type object");
    invalid[0]["tools"][0]["parameters"] =
        json!({"type":"object", "properties":{"bad":{"type":"not-a-json-type"}}});
    rejected(&invalid, "invalid tool schema");

    let mut bounded = catalog();
    bounded[0]["tools"] = Value::Array(
        (0..128)
            .map(|index| {
                json!({
                    "name":format!("tool_{index}"), "description":"", "parameters":{"type":"object"}
                })
            })
            .collect(),
    );
    rejected(&bounded, "declares tools without invoke");
    let executable = component_with_tools(&bounded, true);
    let agent = WasmAgent::load(&executable, WasmLimits::default(), Arc::new(Hostless)).unwrap();
    assert_eq!(agent.tools().len(), 128);
    bounded[0]["tools"].as_array_mut().unwrap().push(json!({
        "name":"too_many", "description":"", "parameters":{"type":"object"}
    }));
    rejected(&bounded, "agent tool declaration count exceeds 128");
}

pub(super) struct ClientTool(pub(super) Arc<AtomicUsize>);
#[async_trait]
impl Tool for ClientTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            attachment_types: Vec::new(),
            name: "client_echo".into(),
            description: "External client tool".into(),
            parameters: json!({"type":"object", "properties":{}, "additionalProperties":false}),
        }
    }
    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::text("client-result"))
    }
}
struct Model(AtomicUsize);
#[async_trait]
impl Client for Model {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        assert_eq!(
            content.tools,
            vec![
                ClientTool(Arc::new(AtomicUsize::new(0))).definition(),
                microcrab_session::runtime::BuiltinTool::SendMessage.definition(),
            ]
        );
        let mut state = json!({});
        for item in &content.items {
            if let ContentItem::State(frame) = item {
                microcrab_generate_transport::apply_state_patch(&mut state, frame).unwrap();
            }
        }
        let groups = state["permission"].as_array().unwrap();
        let communication = groups
            .iter()
            .filter(|group| {
                group["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|tool| tool == "send_message")
            })
            .collect::<Vec<_>>();
        assert_eq!(communication.len(), 1);
        assert_eq!(communication[0]["tools"], json!(["send_message"]));
        let mut policy = communication[0].clone();
        policy.as_object_mut().unwrap().remove("tools");
        policy.as_object_mut().unwrap().remove("owners");
        let policy: microcrab_permission::CompiledToolPolicy =
            serde_json::from_value(policy).unwrap();
        assert_eq!(
            microcrab_permission::evaluate_compiled(&policy, &json!({"intent":"send"})).unwrap(),
            microcrab_permission::Action::Ask
        );
        assert_eq!(
            microcrab_permission::evaluate_compiled(&policy, &json!({"intent":"reply"})).unwrap(),
            microcrab_permission::Action::Allow
        );
        let first = self.0.fetch_add(1, Ordering::SeqCst) == 0;
        if !first {
            assert!(content.items.iter().any(|item| matches!(item,
                ContentItem::Tool { call_id, content, .. } if call_id == "client-call" && content == "client-result")));
        }
        Ok(Response {
            provider_metadata: None,
            content: if first { String::new() } else { "done".into() },
            tool_calls: if first {
                vec![ToolCall {
                    provider_metadata: None,
                    id: "client-call".into(),
                    name: "client_echo".into(),
                    arguments: json!({}),
                }]
            } else {
                vec![]
            },
            usage: Default::default(),
        })
    }
}

#[tokio::test]
async fn zero_declared_host_tools_preserve_external_tool_registration_and_execution() {
    let agent = load(&catalog()).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut registrations: Vec<_> = agent
        .tools()
        .into_iter()
        .map(ToolRegistration::Wasm)
        .collect();
    registrations.push(ToolRegistration::External(Arc::new(ClientTool(
        calls.clone(),
    ))));
    let runtime = Runtime::new(registrations, Arc::new(AllowTools::new(["client_echo"])))
        .unwrap()
        .with_agent_binding(agent.lifecycle())
        .unwrap();
    let session = Session::builder(Model(AtomicUsize::new(0)), runtime)
        .host(Arc::new(Hostless))
        .agent(agent.agents()[0].clone())
        .build()
        .unwrap();
    assert!(session.state().agent_initialization_pending);
    session.select_mode("chat").await.unwrap();
    session.submit("Use the allowed client tool").await.unwrap();
    assert!(session.agent_initialization_complete());
    assert_eq!(session.state().agent_init.len(), 1);
    assert_eq!(
        session.state().agent_init[0].component,
        agent.lifecycle().component()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        session
            .context_snapshot()
            .unwrap()
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        vec!["client_echo", "send_message"]
    );
    session.close().await.unwrap();
}
