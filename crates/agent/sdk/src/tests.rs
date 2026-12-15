use crate::{
    Action, AgentInfo, AgentToolError, AgentToolOutput, AgentTools, HostInfo, Matcher,
    MicroCrabAgent, OsFamily, Permission, Resolution, ToolCallContext, ToolDefinition,
    dispatch_invoke, dispatch_resolve, json,
};
use serde::Deserialize;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

#[derive(Default)]
struct EchoAgent;

#[derive(Deserialize)]
struct EchoArgs {
    message: String,
}

impl MicroCrabAgent for EchoAgent {
    const CATALOG: &'static [u8] = br#"[{"name":"echo","modes":[{"name":"default",
        "description":"Echo tool","prompt":"Return the message verbatim.","role":"both"}]}]"#;

    fn resolve(
        &self,
        _host: &HostInfo,
        _mode: &str,
        _bootstrap: &crate::Variable,
        mut agent: AgentInfo,
    ) -> Resolution {
        agent.modes[0].permissions = vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("echo".into())),
            args: Vec::new(),
            action: Action::Allow,
        }];
        agent.tools = vec![ToolDefinition {
            name: "echo".into(),
            description: "Echo input text.".into(),
            parameters: json!({
                "type": "object",
                "properties": { "message": { "type": "string" } },
                "required": ["message"]
            }),
            attachment_types: Vec::new(),
        }];
        Resolution::Ready(agent)
    }
}

impl AgentTools for EchoAgent {
    async fn invoke(&self, call: ToolCallContext) -> Result<AgentToolOutput, AgentToolError> {
        match call.name() {
            "echo" => {
                let args: EchoArgs = call.parse_args()?;
                Ok(AgentToolOutput::text(args.message))
            }
            other => Err(AgentToolError::invalid_argument(format!(
                "unknown tool {other}"
            ))),
        }
    }
}

fn block_ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("sync SDK test future unexpectedly pended"),
    }
}

fn sample_host_json() -> String {
    serde_json::to_string(&HostInfo {
        os_family: OsFamily::Unix,
        os: "linux".into(),
        arch: "x86_64".into(),
        shell: "bash".into(),
        path_separator: "/".into(),
        newline: "\n".into(),
        capabilities: Vec::new(),
        resources: None,
        virtual_shell: None,
        description: None,
    })
    .unwrap()
}

#[test]
fn resolution_rejects_unknown_selections_before_work_and_checks_guest_identity() {
    let host = serde_json::from_str(&sample_host_json()).unwrap();
    let (resolved, tools) =
        dispatch_resolve(&EchoAgent, &host, "echo", "default", &Default::default()).unwrap();
    assert_eq!(resolved.availability, crate::Availability::Ready);
    assert_eq!(tools.tools[0].name, "echo");
    let catalog = crate::StaticCatalog::from_json(EchoAgent::CATALOG).unwrap();
    for (agent, mode) in [("missing", "default"), ("echo", "missing")] {
        let result = catalog.resolve(agent, mode, |_| panic!("invalid selection reached Guest"));
        assert!(result.is_err());
    }
    let changed = catalog.resolve("echo", "default", |mut agent| {
        agent.modes[0].prompt.clear();
        Resolution::Degraded(agent)
    });
    assert!(changed.is_err());
    let (degraded, tools) = catalog
        .resolve("echo", "default", Resolution::Degraded)
        .unwrap();
    assert_eq!(degraded.availability, crate::Availability::Degraded);
    assert!(tools.tools.is_empty() && tools.permissions.is_empty());
}

#[test]
fn chat_defaults_to_ready_for_each_selected_mode_without_an_invoker() {
    #[derive(Default)]
    struct Chat;
    impl MicroCrabAgent for Chat {
        const CATALOG: &'static [u8] = br#"[{"name":"chat","modes":[
            {"name":"talk","description":"Talk","prompt":"Talk.","role":"main_agent"},
            {"name":"reply","description":"Reply","prompt":"Reply.","role":"sub_agent"}
        ]}]"#;
    }

    let host = serde_json::from_str(&sample_host_json()).unwrap();
    for mode in ["talk", "reply"] {
        let (agent, tools) =
            dispatch_resolve(&Chat, &host, "chat", mode, &Default::default()).unwrap();
        assert_eq!(agent.availability, crate::Availability::Ready);
        assert_eq!(agent.mode, mode);
        assert_eq!(tools.mode, mode);
        assert!(tools.tools.is_empty() && tools.permissions.is_empty());
    }
    assert!(dispatch_resolve(&Chat, &host, "chat", "missing", &Default::default()).is_err());
}

#[test]
fn projection_is_one_shot_and_failures_clear_prior_results() {
    let host = serde_json::from_str(&sample_host_json()).unwrap();
    let prepare =
        |view: &crate::Variable| dispatch_resolve(&EchoAgent, &host, "echo", "default", view);
    let mut pending = microcrab_agent_types::resolution::PendingProjection::default();
    assert!(pending.take().is_err());
    let metadata = pending.prepare("{}", true, prepare).unwrap();
    let resolved: crate::ResolvedAgent = serde_json::from_str(&metadata).unwrap();
    assert_eq!(resolved.identity.name, "echo");
    let tools: crate::ToolProjection = serde_json::from_str(&pending.take().unwrap()).unwrap();
    assert_eq!(tools.tools[0].name, "echo");
    assert!(pending.take().is_err());
    pending.prepare("{}", true, prepare).unwrap();
    assert!(pending.prepare("[]", true, prepare).is_err());
    assert!(pending.take().is_err());
    pending.prepare("{}", true, prepare).unwrap();
    assert!(
        pending
            .prepare("{}", true, |_| Err("missing Host".into()))
            .is_err()
    );
    assert!(pending.take().is_err());
    assert!(pending.prepare("{}", false, prepare).is_err());
    assert!(pending.take().is_err());
}

#[test]
fn dispatch_invoke_decodes_args_and_maps_unknown_tools() {
    let agent = EchoAgent;
    let out = block_ready(dispatch_invoke(&agent, "echo", r#"{"message":"hi"}"#)).unwrap();
    assert_eq!(out.content, "hi");
    assert!(out.failure.is_none());

    let bad_json = block_ready(dispatch_invoke(&agent, "echo", "{not-json")).unwrap_err();
    assert_eq!(bad_json.code, "invalid_argument");

    let unknown = block_ready(dispatch_invoke(&agent, "missing", "{}")).unwrap_err();
    assert_eq!(unknown.code, "invalid_argument");
    assert!(!AgentToolError::retryable("busy", "later").cancelled);
    assert!(AgentToolError::cancelled("stopped").cancelled);
}

#[test]
fn dispatch_round_delivers_event_and_maps_error() {
    #[derive(Default)]
    struct RoundAgent;

    impl MicroCrabAgent for RoundAgent {
        const CATALOG: &'static [u8] = br#"[{"name":"rounder","modes":[{"name":"default","description":"","prompt":"","role":"main_agent"}]}]"#;
    }

    impl crate::AgentRoundHooks for RoundAgent {
        async fn on_round(&self, event: crate::RoundEvent) -> Result<(), crate::AgentRoundError> {
            if event.edge == crate::RoundEdge::BeforeRound && event.revision == 1 {
                Ok(())
            } else {
                Err(crate::AgentRoundError::new("rejected", "unexpected edge"))
            }
        }
    }

    let ok_ev = crate::RoundEvent {
        session_id: "sess".into(),
        epoch_id: 1,
        turn_id: 2,
        round_id: 3,
        edge: crate::RoundEdge::BeforeRound,
        revision: 1,
    };
    block_ready(crate::dispatch_round(&RoundAgent, ok_ev)).unwrap();

    let err_ev = crate::RoundEvent {
        session_id: "sess".into(),
        epoch_id: 1,
        turn_id: 2,
        round_id: 3,
        edge: crate::RoundEdge::AfterRound,
        revision: 1,
    };
    let err = block_ready(crate::dispatch_round(&RoundAgent, err_ev)).unwrap_err();
    assert_eq!(err.code, "rejected");
    assert_eq!(err.message, "unexpected edge");
}

#[test]
fn dispatch_collaboration_delivers_events_and_maps_error() {
    #[derive(Default)]
    struct CollabAgent;

    impl MicroCrabAgent for CollabAgent {
        const CATALOG: &'static [u8] = br#"[{"name":"orch","modes":[{"name":"default","description":"","prompt":"","role":"main_agent"}]}]"#;
    }

    impl crate::AgentCollaborationHooks for CollabAgent {
        async fn on_collaboration(
            &self,
            event: crate::CollaborationEvent,
        ) -> Result<(), crate::AgentCollaborationError> {
            match event {
                crate::CollaborationEvent::ChildCreated { target_agent, .. }
                    if target_agent == "coder" =>
                {
                    Ok(())
                }
                _ => Err(crate::AgentCollaborationError::new(
                    "ignored",
                    "unexpected event",
                )),
            }
        }
    }

    block_ready(crate::dispatch_collaboration(
        &CollabAgent,
        crate::CollaborationEvent::ChildCreated {
            operation_id: "op-1".into(),
            child_session_id: "child-1".into(),
            child_agent_id: Some("agent-1".into()),
            target_agent: "coder".into(),
            mode: Some("build".into()),
            interaction: "persistent".into(),
        },
    ))
    .unwrap();

    let err = block_ready(crate::dispatch_collaboration(
        &CollabAgent,
        crate::CollaborationEvent::PeerEdgeChanged {
            operation_id: "op-2".into(),
            source_agent_id: "a".into(),
            peer_agent_id: "b".into(),
            connected: true,
            bidirectional: false,
        },
    ))
    .unwrap_err();
    assert_eq!(err.code, "ignored");
    assert_eq!(err.message, "unexpected event");
}
