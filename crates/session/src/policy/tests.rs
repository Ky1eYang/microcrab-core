//! Whole-chain invocation policy regressions and review routing coverage.
use super::*;
use serde_json::json;
mod admission;
mod concurrency;
struct WaitingAsk;
#[async_trait]
impl SessionPermission for WaitingAsk {
    async fn evaluate(
        &self,
        policy: &PolicySnapshot,
        request: &PermissionRequest,
    ) -> Result<Decision, PermissionError> {
        evaluate(policy, request).map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))
    }
    fn features(&self) -> PermissionFeatures {
        PermissionFeatures {
            interactive_ask: true,
            ..Default::default()
        }
    }
    async fn ask(&self, _: &PermissionRequest) -> Result<AskReply, PermissionError> {
        std::future::pending().await
    }
}
use admission::{batch_rule, invocation, issuer, request, reserve};
struct ReviewProbe {
    code: &'static str,
    calls: std::sync::atomic::AtomicUsize,
}
#[async_trait]
impl crate::runtime::subagents::ActionReviewEvaluator for ReviewProbe {
    async fn evaluate(
        &self,
        request: &microcrab_decision_transport::DecisionRequest,
        _: &CancellationToken,
    ) -> Result<microcrab_decision_transport::DecisionResponse, crate::Error> {
        request
            .validate()
            .map_err(|e| crate::Error::config_with_private("invalid decision request", e.to_string()))?;
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(microcrab_decision_transport::DecisionResponse {
            model: Some("decision-probe".into()),
            backend: Some(microcrab_decision_transport::DecisionBackendKind::Generated),
            answers: std::collections::BTreeMap::from([(
                crate::runtime::subagents::action_review::QUESTION_ID.into(),
                microcrab_decision_transport::DecisionAnswer::Choice {
                    selected: self.code.into(),
                    probabilities: Default::default(),
                    confidence: Some(0.95),
                },
            )]),
            usage: None,
        })
    }
}
fn review_probe(action: Action) -> Arc<ReviewProbe> {
    let code = match action {
        Action::Allow => "allow_once",
        Action::Deny => "deny_unexpected_mutation",
        Action::Ask => "ask_uncertain",
    };
    Arc::new(ReviewProbe {
        code,
        calls: std::sync::atomic::AtomicUsize::new(0),
    })
}
struct DelayedReview(Arc<ReviewProbe>);
#[async_trait]
impl crate::runtime::subagents::ActionReviewEvaluator for DelayedReview {
    async fn evaluate(
        &self,
        request: &microcrab_decision_transport::DecisionRequest,
        cancellation: &CancellationToken,
    ) -> Result<microcrab_decision_transport::DecisionResponse, crate::Error> {
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        self.0.evaluate(request, cancellation).await
    }
}

#[tokio::test(start_paused = true)]
async fn review_wait_exceeds_tool_budget_and_preserves_complete_user_grace() {
    let controller = Arc::new(PermissionController::new(Arc::new(WaitingAsk)));
    let before = controller.snapshot().unwrap();
    let mut config = before.config;
    config.review = true;
    config.overrides = vec![batch_rule(Action::Ask)];
    controller.replace(before.revision, config).unwrap();
    let probe = review_probe(Action::Allow);
    controller
        .bind_decision_evaluator(
            Arc::new(DelayedReview(probe.clone())),
            crate::context::system::PromptConfig::default(),
        )
        .unwrap();
    let context = invocation();
    let started = tokio::time::Instant::now();
    let request = request(&controller, &context, json!({}));
    controller
        .admit(&request, &context, &issuer(), None)
        .await
        .unwrap();
    assert!(started.elapsed() >= std::time::Duration::from_secs(11));
    assert_eq!(probe.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn retired_review_model_is_rejected_and_review_applies_only_to_single_invocation() {
    let controller = Arc::new(PermissionController::new(Arc::new(WaitingAsk)));
    let probe = review_probe(Action::Allow);
    controller
        .bind_decision_evaluator(
            probe.clone(),
            crate::context::system::PromptConfig::default(),
        )
        .unwrap();
    let before = controller.snapshot().unwrap();
    let mut config = before.config.clone();
    config.overrides = vec![batch_rule(Action::Ask)];
    let policy = controller.replace_user(before.revision, config).unwrap();

    let state = crate::State::new(Default::default());
    let issuer_content = issuer();
    let original = issuer_content.clone();
    let req1 = PermissionRequest {
        subject: Default::default(),
        session_id: "s".into(),
        call_id: "c1".into(),
        agent: String::new(),
        mode: String::new(),
        tool: "job".into(),
        arguments: json!({"cmd": "cargo test"}),
        revision: policy.revision,
        confirmation: None,
    };
    let req2 = PermissionRequest {
        call_id: "c2".into(),
        ..req1.clone()
    };
    let cancellation = CancellationToken::new();
    assert_eq!(
        controller
            .resolve_ask(&policy, &req1, None, &state, &issuer_content, &cancellation)
            .await
            .unwrap()
            .0,
        Action::Allow
    );
    // Second identical invocation receives zero carried-over grant authority.
    assert_eq!(
        controller
            .resolve_ask(&policy, &req2, None, &state, &issuer_content, &cancellation)
            .await
            .unwrap()
            .0,
        Action::Allow
    );
    assert_eq!(probe.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(controller.snapshot().unwrap().config.overrides.len(), 1);
    assert_eq!(issuer_content.items, original.items);
    assert_eq!(issuer_content.system, original.system);

    let err = serde_json::from_value::<PermissionConfig>(json!({
        "review": true,
        "review_model": {"provider_id": "p", "model": "m"}
    }))
    .unwrap_err()
    .to_string();
    assert!(err.contains("functional_decision"), "got: {err}");
}

#[tokio::test]
async fn user_denial_reason_is_redacted_and_isolated_in_diagnostic() {
    struct ReasonDenier;
    #[async_trait::async_trait]
    impl SessionPermission for ReasonDenier {
        async fn evaluate(
            &self,
            _: &PolicySnapshot,
            _: &PermissionRequest,
        ) -> Result<Decision, PermissionError> {
            Ok(Decision::new(Action::Ask, "fixture", "test"))
        }
        fn features(&self) -> PermissionFeatures {
            PermissionFeatures {
                interactive_ask: true,
                remembered_grants: false,
                live_edit: false,
            }
        }
        async fn ask(&self, _: &PermissionRequest) -> Result<AskReply, PermissionError> {
            Ok(AskReply {
                action: Action::Deny,
                reason: "user_once".into(),
                user_reason: Some("do not touch prod-secret-token-12345".into()),
            })
        }
    }

    let controller = Arc::new(PermissionController::new(Arc::new(ReasonDenier)));
    let ctx = invocation();
    let (client_state, _endpoint) = crate::State::new(Default::default()).bind_writer(
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    client_state
        .prepare_secret_write(std::collections::BTreeMap::from([(
            String::from("PROD"),
            String::from("prod-secret-token-12345"),
        )]))
        .await
        .unwrap()
        .commit()
        .unwrap();
    let policy = controller.snapshot().unwrap();
    let req = request(&controller, &ctx, json!({}));
    let (action, _, denial) = controller
        .resolve_ask(
            &policy,
            &req,
            None,
            &client_state,
            &issuer(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(action, Action::Deny);
    let denial = denial.unwrap();
    assert_eq!(denial.reason.as_str(), "The user denied the operation.");
    let user_reason = denial.user_reason.as_ref().unwrap();
    assert!(!user_reason.as_str().contains("prod-secret-token-12345"));
    assert!(user_reason.as_str().contains("do not touch"));
    let err = PermissionError::SettledDenied {
        controller: 1,
        revision: 1,
        source_kind: denial.source,
        reason: denial.reason,
        user_reason: denial.user_reason,
    };
    let json_out = err.into_runtime_error().tool_diagnostic().result_json();
    let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(parsed["diagnostic"]["reason"], "The user denied the operation.");
    assert!(parsed["diagnostic"]["user_reason"].as_str().unwrap().contains("do not touch"));
    assert!(parsed["error"].as_str().unwrap().contains("The user denied the operation:"));
}

#[tokio::test]
async fn delegated_auto_allow_grant_binds_scope_enforces_narrowing_and_invalidates_on_drift() {
    use crate::runtime::tool::ToolContext;
    struct FailIfAsked;
    #[async_trait::async_trait]
    impl SessionPermission for FailIfAsked {
        async fn evaluate(
            &self,
            _: &PolicySnapshot,
            _: &PermissionRequest,
        ) -> Result<Decision, PermissionError> {
            Ok(Decision::new(Action::Ask, "fixture", "test"))
        }
        fn features(&self) -> PermissionFeatures {
            PermissionFeatures {
                interactive_ask: true,
                remembered_grants: false,
                live_edit: false,
            }
        }
        async fn ask(&self, _: &PermissionRequest) -> Result<AskReply, PermissionError> {
            Ok(AskReply {
                action: Action::Deny,
                reason: "user_once".into(),
                user_reason: Some("escalated to Ask".into()),
            })
        }
    }

    let parent = Arc::new(PermissionController::new(Arc::new(FailIfAsked)));
    parent.bind_session_id("parent").unwrap();
    parent.bind_project_id(Some("proj-1")).unwrap();
    let mut p_cfg = parent.snapshot().unwrap().config;
    p_cfg.agent = "coding".into();
    p_cfg.mode = "build".into();
    p_cfg.defaults = vec![Permission {
        agent: Some("coding".into()),
        mode: Some("build".into()),
        tool: Some(Matcher::Exact("pwsh".into())),
        args: vec![],
        action: Action::Ask,
    }];
    let p_snap = parent.replace(1, p_cfg).unwrap();

    let child = Arc::new(PermissionController::new(Arc::new(FailIfAsked)));
    child.bind_session_id("child-a").unwrap();
    child.bind_project_id(Some("proj-1")).unwrap();
    child.set_parent(parent.clone()).unwrap();
    let mut c_cfg = child.snapshot().unwrap().config;
    c_cfg.agent = "coding".into();
    c_cfg.mode = "build".into();
    c_cfg.defaults = p_snap.config.defaults.clone();
    child.replace(1, c_cfg).unwrap();

    let grant = DelegatedGrant {
        grant_id: "g-1".into(),
        delegate_call_id: "del-1".into(),
        child_session_id: "child-a".into(),
        target_agent: "coding".into(),
        target_mode: "build".into(),
        project_id: Some("proj-1".into()),
        parent_controller_id: parent.identity(),
        parent_revision: p_snap.revision,
        rules: vec![Permission {
            agent: None,
            mode: None,
            tool: Some(Matcher::Exact("pwsh".into())),
            args: vec![ArgumentPredicate {
                pointer: "/command".into(),
                matcher: Matcher::Exact("cargo test".into()),
            }],
            action: Action::Allow,
        }],
        revoked: false,
    };
    let c_snap = child.install_delegated_grant(grant).unwrap();

    let state = crate::State::new(crate::Limits::default());
    let issuer = issuer();

    let make_ctx = |call_id: &str| -> ToolContext {
        let mut ctx = ToolContext::detached(state.snapshot(), CancellationToken::new());
        ctx.state = state.clone();
        ctx.session_id = "child-a".into();
        ctx.call_id = call_id.into();
        ctx.tool = "pwsh".into();
        ctx.agent = "coding".into();
        ctx.mode = Some("build".into());
        reserve(&mut ctx);
        ctx
    };

    // 1. Covered tool+args bypass Ask and admit cleanly.
    let req_ok = PermissionRequest {
        subject: InvocationSubject::Tool,
        session_id: "child-a".into(),
        call_id: "c1".into(),
        agent: "coding".into(),
        mode: "build".into(),
        tool: "pwsh".into(),
        arguments: serde_json::json!({"command": "cargo test"}),
        revision: c_snap.revision,
        confirmation: None,
    };
    assert!(child.admit(&req_ok, &make_ctx("c1"), &issuer, None).await.is_ok());

    // 2. Unmatched args escalate to Ask (and FailIfAsked returns user_reason Deny).
    let req_other = PermissionRequest {
        call_id: "c2".into(),
        arguments: serde_json::json!({"command": "rm -rf /"}),
        ..req_ok.clone()
    };
    assert!(matches!(
        child.admit(&req_other, &make_ctx("c2"), &issuer, None).await,
        Err(PermissionError::SettledDenied { .. })
    ));

    // 3. Narrowing on child with explicit Ask override takes precedence over grant.
    let mut narrowed = c_snap.config.clone();
    narrowed.overrides = vec![Permission {
        agent: None,
        mode: None,
        tool: Some(Matcher::Exact("pwsh".into())),
        args: vec![],
        action: Action::Ask,
    }];
    let (narrowed_snap, _) = child
        .replace_child_policy(c_snap.revision, narrowed.overrides, &[])
        .unwrap();
    let req_narrowed = PermissionRequest {
        call_id: "c3".into(),
        revision: narrowed_snap.revision,
        ..req_ok.clone()
    };
    assert!(matches!(
        child.admit(&req_narrowed, &make_ctx("c3"), &issuer, None).await,
        Err(PermissionError::SettledDenied { .. })
    ));

    // A later matching Allow supersedes the older Ask. The scoped grant can
    // therefore satisfy the parent's Ask for this exact command again.
    let mut overrides = narrowed_snap.config.overrides.clone();
    overrides.push(Permission {
        action: Action::Allow,
        args: vec![ArgumentPredicate {
            pointer: "/command".into(),
            matcher: Matcher::Exact("cargo test".into()),
        }],
        ..overrides[0].clone()
    });
    let (superseded, _) = child
        .replace_child_policy(narrowed_snap.revision, overrides, &[])
        .unwrap();
    let req_superseded = PermissionRequest {
        call_id: "c3-allow".into(),
        revision: superseded.revision,
        ..req_ok.clone()
    };
    assert!(child.admit(&req_superseded, &make_ctx("c3-allow"), &issuer, None).await.is_ok());

    // 4. Removing overrides restores grant, then revoking grant invalidates it.
    let (restored_snap, _) = child
        .replace_child_policy(superseded.revision, vec![], &[])
        .unwrap();
    let req_restored = PermissionRequest {
        call_id: "c4".into(),
        revision: restored_snap.revision,
        ..req_ok.clone()
    };
    assert!(child.admit(&req_restored, &make_ctx("c4"), &issuer, None).await.is_ok());

    let (revoked_snap, grants_after) = child
        .replace_child_policy(restored_snap.revision, vec![], &[String::from("g-1")])
        .unwrap();
    assert!(grants_after[0].revoked);
    let req_revoked = PermissionRequest {
        call_id: "c5".into(),
        revision: revoked_snap.revision,
        ..req_ok
    };
    assert!(matches!(
        child.admit(&req_revoked, &make_ctx("c5"), &issuer, None).await,
        Err(PermissionError::SettledDenied { .. })
    ));
}
