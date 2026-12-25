use super::*;
use crate::policy::{
    Action, AskReply, Decision, PermissionError, PermissionFeatures, PermissionRequest,
    PolicySnapshot, SessionPermission,
};
use crate::runtime::tool::{ToolContext, ToolOutput};
use crate::state::communication::CorrespondentRelation;
use std::sync::atomic::{AtomicUsize, Ordering};
#[derive(Default)]
struct Approver(AtomicUsize);
#[async_trait::async_trait]
impl SessionPermission for Approver {
    async fn evaluate(
        &self,
        policy: &PolicySnapshot,
        request: &PermissionRequest,
    ) -> Result<Decision, PermissionError> {
        crate::policy::evaluate(policy, request)
            .map_err(|error| PermissionError::InvalidConfiguration(error.to_string()))
    }
    fn features(&self) -> PermissionFeatures {
        PermissionFeatures {
            interactive_ask: true,
            ..Default::default()
        }
    }
    async fn ask(&self, _: &PermissionRequest) -> Result<AskReply, PermissionError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(AskReply {
            action: Action::Allow,
            reason: "explicit fixture approval".into(),
            user_reason: None,
        })
    }
}
fn endpoint(approver: Arc<Approver>, derived: bool) -> crate::Session {
    let runtime = Runtime::new(vec![], approver).unwrap();
    let builder = crate::Session::builder(NoCalls, runtime).system("fixed");
    let session = if derived {
        builder.agent(modes()).kind(crate::SessionKind::Delegated)
    } else {
        builder
    }
    .build()
    .unwrap();
    session.inner.inbox.state.lock().unwrap().paused = true;
    session
}
async fn call(
    session: &crate::Session,
    call_id: &str,
    tool: &str,
    args: serde_json::Value,
) -> Result<crate::state::communication::inbox::QueuedReceipt, Error> {
    let mut context = ToolContext::new(
        session.state_handle(),
        session.process_control(),
        CancellationToken::new(),
        call_id.into(),
        tool.into(),
        session.process_control().session_id().into(),
        session
            .inner
            .agent
            .as_ref()
            .map(|agent| agent.name.clone())
            .unwrap_or_default(),
        session.state().selected_mode,
    );
    let row = crate::runtime::execution::ExecutionSnapshot::new(
        context.session_id.clone(),
        context.call_id.clone(),
        context.tool.clone(),
        context.agent.clone(),
        context.mode.clone(),
    );
    context.execution_id = Some(
        context
            .state
            .executions()
            .admit_detached(row, context.cancellation.clone())?,
    );
    let issuer = session.inner.context.lock().unwrap().content(32)?;
    session
        .inner
        .runtime
        .admit_invocation(
            &microcrab_protocol::ToolCall {
                id: call_id.into(),
                name: tool.into(),
                arguments: args.clone(),
                provider_metadata: None,
            },
            &mut context,
            &issuer,
        )
        .await
        .map_err(|error| error.into_runtime_error())?;
    context
        .begin_dispatch(None)
        .map_err(|error| error.into_runtime_error())?;
    let result = if tool == "report" {
        session.inner.report_owned(args, context.clone()).await
    } else {
        session
            .inner
            .send_message_owned(args, context.clone())
            .await
    };
    let execution_id = context.execution_id.expect("test reserved execution");
    match &result {
        Ok(receipt) => {
            let ToolOutput::Final(output) = ToolOutput::text(serde_json::to_string(receipt)?)
            else {
                unreachable!()
            };
            context
                .state
                .executions()
                .complete_detached(execution_id, output)
                .await?;
        }
        Err(error) => {
            context
                .state
                .executions()
                .finish_error(execution_id, error)
                .await
        }
    }
    result
}
#[tokio::test]
async fn directed_exchanges_reply_once_reverse_pair_independent_and_caller_asks() {
    let root_asks = Arc::new(Approver::default());
    let child_asks = Arc::new(Approver::default());
    let root = endpoint(root_asks.clone(), false);
    let child = endpoint(child_asks.clone(), true);
    root.inner.bind_child_communication(&child).unwrap();
    let root_id = root.communication_identity().unwrap().agent_id;
    let child_id = child.communication_identity().unwrap().agent_id;
    call(
        &root,
        "send-one",
        "send_message",
        json!({"agent_id":child_id,"intent":"send","body":"first"}),
    )
    .await
    .unwrap();
    assert_eq!(root_asks.0.load(Ordering::SeqCst), 1);
    assert_eq!(child_asks.0.load(Ordering::SeqCst), 0);
    assert!(
        call(
            &root,
            "duplicate-pair",
            "send_message",
            json!({"agent_id":child_id,"intent":"send","body":"denied"})
        )
        .await
        .is_err()
    );
    call(
        &child,
        "reverse-independent",
        "send_message",
        json!({"agent_id":root_id,"intent":"send","body":"reverse"}),
    )
    .await
    .unwrap();
    assert_eq!(child_asks.0.load(Ordering::SeqCst), 1);
    let exchange = child.state().communication.unwrap().inbox.pending[0]
        .source
        .clone();
    let microcrab_generate_transport::UserSource::Agent {
        exchange: Some(exchange),
        ..
    } = exchange
    else {
        panic!("trusted exchange witness")
    };
    call(&child,"reply-once","send_message",json!({"agent_id":root_id,"intent":"reply","exchange_id":exchange.exchange_id,"body":"answer"})).await.unwrap();
    assert_eq!(
        child_asks.0.load(Ordering::SeqCst),
        1,
        "reply needs no new proactive approval"
    );
    assert!(call(&child,"reply-again","send_message",json!({"agent_id":root_id,"intent":"reply","exchange_id":exchange.exchange_id,"body":"denied"})).await.is_err());
    assert!(
        call(
            &root,
            "self-send",
            "send_message",
            json!({"agent_id":root_id,"intent":"send","body":"denied"})
        )
        .await
        .is_err()
    );
    let source = &root.state().communication.unwrap().inbox.pending[1];
    assert_eq!(
        source.correspondent.as_ref().unwrap().relation,
        CorrespondentRelation::Child
    );
    call(&child, "reporting", "report", json!({"body":"one way"}))
        .await
        .unwrap();
    assert_eq!(
        child_asks.0.load(Ordering::SeqCst),
        1,
        "report is allowed by default"
    );
    assert!(matches!(
        &root
            .state()
            .communication
            .unwrap()
            .inbox
            .pending
            .last()
            .unwrap()
            .source,
        microcrab_generate_transport::UserSource::Agent { exchange: None, .. }
    ));
}

#[tokio::test]
async fn sibling_peer_messaging_with_references_and_delegate_auto_allow() {
    assert!(
        crate::runtime::tool::delegate::parse_auto_allow(&json!({
            "auto_allow": [{"tool": "send_message"}]
        }))
        .is_ok()
    );
    assert!(
        crate::runtime::tool::delegate::parse_auto_allow(&json!({
            "auto_allow": [{"tool": "delegate"}]
        }))
        .is_err()
    );
    assert!(
        crate::runtime::tool::delegate::parse_auto_allow(&json!({
            "auto_allow": [{"tool": "escalate"}]
        }))
        .is_err()
    );

    let root = endpoint(Arc::new(Approver::default()), false);
    let coder = endpoint(Arc::new(Approver::default()), true);
    let reviewer = endpoint(Arc::new(Approver::default()), true);
    coder.inner.state.update(|s| {
        if let Some(c) = &mut s.communication {
            c.role = Some("coder".into());
        }
    });
    reviewer.inner.state.update(|s| {
        if let Some(c) = &mut s.communication {
            c.role = Some("reviewer".into());
        }
    });
    root.inner.bind_child_communication(&coder).unwrap();
    root.inner.bind_child_communication(&reviewer).unwrap();

    root.inner.delegation.children.lock().unwrap().insert(
        coder.process_control().session_id().into(),
        crate::inner::delegation::ChildRecord {
            target: "agent".into(),
            child: coder.clone(),
        },
    );
    root.inner.delegation.children.lock().unwrap().insert(
        reviewer.process_control().session_id().into(),
        crate::inner::delegation::ChildRecord {
            target: "agent".into(),
            child: reviewer.clone(),
        },
    );

    let coder_id = coder.communication_identity().unwrap().agent_id;
    let reviewer_id = reviewer.communication_identity().unwrap().agent_id;
    root.inner
        .apply_peer_link(
            None,
            Some(coder_id.as_str()),
            reviewer_id.as_str(),
            "bidirectional",
            true,
        )
        .unwrap();

    coder
        .inner
        .state
        .install_focused_references(vec![
            crate::state::reference::focus::FocusSnapshot::capture(
                microcrab_host_api::ReferenceInfo {
                    id: "spec-1".into(),
                    title: "Spec".into(),
                    location: "spec.md".into(),
                    description: "task spec".into(),
                },
                "peer-shared-spec".into(),
            ),
        ])
        .unwrap();
    coder
        .inner
        .state
        .load_references(CancellationToken::new())
        .await
        .unwrap();
    coder.inner.state.refresh_reference_projection().unwrap();

    let receipt = call(
        &coder,
        "peer-send",
        "send_message",
        json!({
            "agent_id": reviewer_id,
            "intent": "send",
            "body": "please review spec-1",
            "references": [{"ref_id": "spec-1"}]
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        receipt.status,
        crate::state::communication::inbox::DeliveryStatus::Queued
    );
    let pending = &reviewer.state().communication.unwrap().inbox.pending[0];
    let peer_correspondent = pending.correspondent.as_ref().unwrap();
    assert_eq!(peer_correspondent.relation, CorrespondentRelation::Peer);
    assert_eq!(peer_correspondent.role.as_deref(), Some("coder"));
    assert_eq!(
        reviewer
            .inner
            .state
            .read_reference_async("spec-1", CancellationToken::new())
            .await
            .unwrap()
            .as_text(),
        Some("peer-shared-spec")
    );

    let exchange = match &pending.source {
        microcrab_generate_transport::UserSource::Agent {
            exchange: Some(ex), ..
        } => ex.clone(),
        _ => panic!("expected peer exchange"),
    };
    call(
        &reviewer,
        "peer-reply",
        "send_message",
        json!({
            "agent_id": coder_id,
            "intent": "reply",
            "exchange_id": exchange.exchange_id,
            "body": "looks good"
        }),
    )
    .await
    .unwrap();

    root.inner
        .apply_peer_link(
            None,
            Some(coder_id.as_str()),
            reviewer_id.as_str(),
            "bidirectional",
            false,
        )
        .unwrap();
    assert!(
        call(
            &coder,
            "after-unlink",
            "send_message",
            json!({"agent_id": reviewer_id, "intent": "send", "body": "should fail"})
        )
        .await
        .is_err()
    );
}
