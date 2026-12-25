//! Controlled-clock arbitration, race, timeout, and revocation tests.
use super::*;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::time::Instant;
struct TimedInteraction {
    deadline: Instant,
    user_after: Duration,
    user_action: Action,
    publication_delay: Duration,
    review_calls: AtomicUsize,
    settled: AtomicBool,
}
#[async_trait]
impl PermissionInteraction for TimedInteraction {
    fn deadline(&self) -> Instant {
        self.deadline
    }
    async fn user_reply(&self) -> Result<AskReply, PermissionError> {
        tokio::time::sleep(self.user_after).await;
        Ok(AskReply {
            action: self.user_action,
            reason: "user_once".into(),
            user_reason: None,
        })
    }
    async fn review(&self, _: &ReviewResult, _: Instant) -> Result<Instant, PermissionError> {
        self.review_calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.publication_delay).await;
        Ok(Instant::now() + Duration::from_secs(5))
    }
    async fn settle(&self, decision: &Decision) -> Result<AskReply, PermissionError> {
        self.settled.store(true, Ordering::SeqCst);
        Ok(AskReply {
            action: decision.action,
            reason: if decision.source == "review" {
                "review_auto".into()
            } else {
                "timeout".into()
            },
            user_reason: None,
        })
    }
}
struct TimedAdapter(Option<Arc<TimedInteraction>>);
#[async_trait]
impl SessionPermission for TimedAdapter {
    async fn evaluate(
        &self,
        p: &PolicySnapshot,
        r: &PermissionRequest,
    ) -> Result<Decision, PermissionError> {
        evaluate(p, r).map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))
    }
    fn features(&self) -> PermissionFeatures {
        PermissionFeatures {
            interactive_ask: true,
            ..Default::default()
        }
    }
    async fn open_interaction(
        &self,
        _: &PermissionRequest,
        _: &AskAttribution,
    ) -> Result<Option<Arc<dyn PermissionInteraction>>, PermissionError> {
        self.0
            .clone()
            .map(|p| Some(p as Arc<dyn PermissionInteraction>))
            .ok_or(PermissionError::Unavailable)
    }
}
fn timed(user_after: u64, user_action: Action, publication_delay: u64) -> Arc<TimedInteraction> {
    Arc::new(TimedInteraction {
        deadline: Instant::now() + Duration::from_secs(120),
        user_after: Duration::from_secs(user_after),
        user_action,
        publication_delay: Duration::from_secs(publication_delay),
        review_calls: AtomicUsize::new(0),
        settled: AtomicBool::new(false),
    })
}
async fn resolve(
    adapter: Arc<dyn SessionPermission>,
    action: Action,
) -> (Action, Duration, Option<interaction::Denial>) {
    let owner = PermissionController::new(adapter);
    let probe = review_probe(action);
    owner
        .bind_decision_evaluator(probe, crate::context::system::PromptConfig::default())
        .unwrap();
    let policy = owner.snapshot().unwrap();
    let state = crate::State::new(Default::default());
    let context = invocation();
    let request = request(&owner, &context, json!({}));
    let start = Instant::now();
    let result = owner
        .resolve_ask(
            &policy,
            &request,
            None,
            &state,
            &issuer(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    (result.0, start.elapsed(), result.2)
}
#[tokio::test(start_paused = true)]
async fn explicit_user_deny_during_grace_overrides_review_allow() {
    let port = timed(2, Action::Deny, 0);
    let (action, elapsed, denial) =
        resolve(Arc::new(TimedAdapter(Some(port.clone()))), Action::Allow).await;
    assert_eq!(action, Action::Deny);
    let denial = denial.unwrap();
    assert_eq!(
        denial.source,
        crate::observation::diagnostics::PermissionDecisionSource::User
    );
    assert!(!denial.reason.as_str().contains("unrequested"));
    assert_eq!(elapsed, Duration::from_secs(2));
    assert!(!port.settled.load(Ordering::SeqCst));
}
#[tokio::test(start_paused = true)]
async fn human_allow_overrides_suggested_deny_and_deadline_races() {
    let port = timed(2, Action::Allow, 0);
    let (action, elapsed, denial) =
        resolve(Arc::new(TimedAdapter(Some(port.clone()))), Action::Deny).await;
    assert_eq!(action, Action::Allow);
    assert!(denial.is_none());
    assert_eq!(elapsed, Duration::from_secs(2));
    assert!(!port.settled.load(Ordering::SeqCst));

    struct BoundaryRaceInteraction {
        deadline: Instant,
        settled_calls: AtomicUsize,
        settle_reply: Mutex<Option<AskReply>>,
    }
    #[async_trait]
    impl PermissionInteraction for BoundaryRaceInteraction {
        fn deadline(&self) -> Instant {
            self.deadline
        }
        async fn user_reply(&self) -> Result<AskReply, PermissionError> {
            std::future::pending().await
        }
        async fn review(&self, _: &ReviewResult, _: Instant) -> Result<Instant, PermissionError> {
            Ok(Instant::now() + Duration::from_secs(5))
        }
        async fn settle(&self, _decision: &Decision) -> Result<AskReply, PermissionError> {
            self.settled_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.settle_reply.lock().unwrap().take().unwrap())
        }
    }
    struct BoundaryRaceAdapter(Arc<BoundaryRaceInteraction>);
    #[async_trait]
    impl SessionPermission for BoundaryRaceAdapter {
        async fn evaluate(
            &self,
            p: &PolicySnapshot,
            r: &PermissionRequest,
        ) -> Result<Decision, PermissionError> {
            evaluate(p, r).map_err(|e| PermissionError::InvalidConfiguration(e.to_string()))
        }
        fn features(&self) -> PermissionFeatures {
            PermissionFeatures {
                interactive_ask: true,
                ..Default::default()
            }
        }
        async fn open_interaction(
            &self,
            _: &PermissionRequest,
            _: &AskAttribution,
        ) -> Result<Option<Arc<dyn PermissionInteraction>>, PermissionError> {
            Ok(Some(self.0.clone()))
        }
    }

    // Race 1: Review suggests Deny, human Allow arrives at settle timer boundary -> human wins.
    let race_allow = Arc::new(BoundaryRaceInteraction {
        deadline: Instant::now() + Duration::from_secs(120),
        settled_calls: AtomicUsize::new(0),
        settle_reply: Mutex::new(Some(AskReply {
            action: Action::Allow,
            reason: "user_once".into(),
            user_reason: None,
        })),
    });
    let (action, elapsed, denial) = resolve(
        Arc::new(BoundaryRaceAdapter(race_allow.clone())),
        Action::Deny,
    )
    .await;
    assert_eq!(action, Action::Allow);
    assert!(denial.is_none());
    assert!(elapsed >= Duration::from_secs(5));
    assert_eq!(race_allow.settled_calls.load(Ordering::SeqCst), 1);

    // Race 2: Review suggests Allow, human Deny arrives at settle timer boundary -> human wins.
    let race_deny = Arc::new(BoundaryRaceInteraction {
        deadline: Instant::now() + Duration::from_secs(120),
        settled_calls: AtomicUsize::new(0),
        settle_reply: Mutex::new(Some(AskReply {
            action: Action::Deny,
            reason: "user_once".into(),
            user_reason: Some("human boundary deny".into()),
        })),
    });
    let (action, elapsed, denial) = resolve(
        Arc::new(BoundaryRaceAdapter(race_deny.clone())),
        Action::Allow,
    )
    .await;
    assert_eq!(action, Action::Deny);
    let denial = denial.unwrap();
    assert_eq!(
        denial.source,
        crate::observation::diagnostics::PermissionDecisionSource::User
    );
    assert_eq!(
        denial.user_reason.as_ref().map(|r| r.as_str()),
        Some("human boundary deny")
    );
    assert!(elapsed >= Duration::from_secs(5));
    assert_eq!(race_deny.settled_calls.load(Ordering::SeqCst), 1);
}
#[tokio::test(start_paused = true)]
async fn delayed_review_publication_still_gets_full_five_seconds() {
    let port = timed(100, Action::Deny, 3);
    let (action, elapsed, denial) =
        resolve(Arc::new(TimedAdapter(Some(port.clone()))), Action::Allow).await;
    assert_eq!(action, Action::Allow);
    assert!(denial.is_none());
    assert!(elapsed >= Duration::from_secs(8));
    assert_eq!(port.review_calls.load(Ordering::SeqCst), 1);
}
#[tokio::test(start_paused = true)]
async fn settled_review_denial_reaches_model_diagnostic() {
    use crate::observation::diagnostics::{EffectKnowledge, PermissionDecisionSource};
    let port = timed(200, Action::Allow, 0);
    let owner = Arc::new(PermissionController::new(Arc::new(TimedAdapter(Some(
        port,
    )))));
    owner
        .bind_decision_evaluator(
            review_probe(Action::Deny),
            crate::context::system::PromptConfig::default(),
        )
        .unwrap();
    let before = owner.snapshot().unwrap();
    let mut config = before.config;
    config.review = true;
    config.overrides.push(Permission {
        agent: None,
        mode: None,
        tool: Some(Matcher::Exact("job".into())),
        args: vec![],
        action: Action::Ask,
    });
    owner.replace(before.revision, config).unwrap();
    let context = invocation();
    let error = owner
        .admit(
            &request(&owner, &context, json!({})),
            &context,
            &issuer(),
            None,
        )
        .await
        .err()
        .unwrap();
    let result = error.into_runtime_error().tool_diagnostic();
    assert_eq!(
        result.decision_source,
        Some(PermissionDecisionSource::ActionReview)
    );
    assert_eq!(result.effects, EffectKnowledge::NotStarted);
    let expected = crate::policy::action_review_choice("deny_unexpected_mutation")
        .unwrap()
        .1;
    assert_eq!(
        result.reason.unwrap().as_str(),
        format!("Action Review denied the operation: {expected}")
    );
}

#[tokio::test(start_paused = true)]
async fn review_ask_keeps_waiting_for_user_without_automatic_allow() {
    let port = timed(9, Action::Deny, 0);
    let (action, elapsed, denial) =
        resolve(Arc::new(TimedAdapter(Some(port.clone()))), Action::Ask).await;
    assert_eq!(
        denial.unwrap().source,
        crate::observation::diagnostics::PermissionDecisionSource::User
    );
    assert_eq!(action, Action::Deny);
    assert_eq!(elapsed, Duration::from_secs(9));
    assert_eq!(port.review_calls.load(Ordering::SeqCst), 0);
}
#[tokio::test(start_paused = true)]
async fn no_final_reply_identifies_timeout() {
    let port = timed(200, Action::Deny, 0);
    let (action, elapsed, denial) = resolve(Arc::new(TimedAdapter(Some(port))), Action::Ask).await;
    assert_eq!(action, Action::Deny);
    assert_eq!(elapsed, Duration::from_secs(120));
    assert_eq!(
        denial.unwrap().source,
        crate::observation::diagnostics::PermissionDecisionSource::Timeout
    );
}

#[tokio::test(start_paused = true)]
async fn late_or_invalid_review_never_extends_deadline_and_review_disabled_skips_calls() {
    struct ConfigurableEvaluator {
        delay: Duration,
        outcome: Result<&'static str, &'static str>,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl crate::runtime::subagents::ActionReviewEvaluator for ConfigurableEvaluator {
        async fn evaluate(
            &self,
            _: &microcrab_decision_transport::DecisionRequest,
            _: &CancellationToken,
        ) -> Result<microcrab_decision_transport::DecisionResponse, crate::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let code = self.outcome.map_err(crate::Error::protocol)?;
            Ok(microcrab_decision_transport::DecisionResponse {
                model: None,
                backend: None,
                answers: std::collections::BTreeMap::from([(
                    crate::runtime::subagents::action_review::QUESTION_ID.into(),
                    microcrab_decision_transport::DecisionAnswer::Choice {
                        selected: code.into(),
                        probabilities: Default::default(),
                        confidence: None,
                    },
                )]),
                usage: None,
            })
        }
    }

    for (delay, outcome) in [
        (Duration::from_secs(130), Ok("allow_once")),
        (Duration::from_secs(1), Err("provider error")),
        (Duration::from_secs(1), Ok("invalid_code")),
        (Duration::from_secs(1), Ok("ask_uncertain")),
    ] {
        let port = timed(200, Action::Deny, 0);
        let owner = PermissionController::new(Arc::new(TimedAdapter(Some(port.clone()))));
        owner
            .bind_decision_evaluator(
                Arc::new(ConfigurableEvaluator {
                    delay,
                    outcome,
                    calls: AtomicUsize::new(0),
                }),
                crate::context::system::PromptConfig::default(),
            )
            .unwrap();
        let policy = owner.snapshot().unwrap();
        let context = invocation();
        let start = Instant::now();
        let (action, _, denial) = owner
            .resolve_ask(
                &policy,
                &request(&owner, &context, json!({})),
                None,
                &context.state,
                &issuer(),
                &context.cancellation,
            )
            .await
            .unwrap();
        assert_eq!(action, Action::Deny);
        assert_eq!(start.elapsed(), Duration::from_secs(120));
        assert_eq!(port.review_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            denial.unwrap().source,
            crate::observation::diagnostics::PermissionDecisionSource::Timeout
        );
    }

    // Disabled review makes 0 evaluator calls.
    let port = timed(200, Action::Deny, 0);
    let owner = PermissionController::new(Arc::new(TimedAdapter(Some(port.clone()))));
    let evaluator = Arc::new(ConfigurableEvaluator {
        delay: Duration::ZERO,
        outcome: Ok("allow_once"),
        calls: AtomicUsize::new(0),
    });
    owner
        .bind_decision_evaluator(
            evaluator.clone(),
            crate::context::system::PromptConfig::default(),
        )
        .unwrap();
    let before = owner.snapshot().unwrap();
    let mut disabled = before.config;
    disabled.review = false;
    let policy = owner.replace(before.revision, disabled).unwrap();
    let context = invocation();
    let (action, _, _) = owner
        .resolve_ask(
            &policy,
            &request(&owner, &context, json!({})),
            None,
            &context.state,
            &issuer(),
            &context.cancellation,
        )
        .await
        .unwrap();
    assert_eq!(action, Action::Deny);
    assert_eq!(evaluator.calls.load(Ordering::SeqCst), 0);
    assert_eq!(port.review_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn missing_executor_prevents_even_valid_reviewer_from_starting() {
    let owner = PermissionController::new(Arc::new(TimedAdapter(None)));
    let probe = review_probe(Action::Allow);
    owner
        .bind_decision_evaluator(
            probe.clone(),
            crate::context::system::PromptConfig::default(),
        )
        .unwrap();
    let context = invocation();
    let p = owner.snapshot().unwrap();
    assert!(matches!(
        owner
            .resolve_ask(
                &p,
                &request(&owner, &context, json!({})),
                None,
                &context.state,
                &issuer(),
                &context.cancellation
            )
            .await,
        Err(PermissionError::Unavailable)
    ));
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancellation_during_review_cancels_cleanly_without_settlement() {
    struct HangingEvaluator;
    #[async_trait]
    impl crate::runtime::subagents::ActionReviewEvaluator for HangingEvaluator {
        async fn evaluate(
            &self,
            _: &microcrab_decision_transport::DecisionRequest,
            cancellation: &CancellationToken,
        ) -> Result<microcrab_decision_transport::DecisionResponse, crate::Error> {
            cancellation.cancelled().await;
            Err(crate::Error::Cancelled)
        }
    }
    let port = timed(200, Action::Allow, 0);
    let owner = PermissionController::new(Arc::new(TimedAdapter(Some(port.clone()))));
    owner
        .bind_decision_evaluator(
            Arc::new(HangingEvaluator),
            crate::context::system::PromptConfig::default(),
        )
        .unwrap();
    let policy = owner.snapshot().unwrap();
    let context = invocation();
    context.cancellation.cancel();
    assert!(matches!(
        owner
            .resolve_ask(
                &policy,
                &request(&owner, &context, json!({})),
                None,
                &context.state,
                &issuer(),
                &context.cancellation,
            )
            .await,
        Err(PermissionError::Cancelled)
    ));
    assert!(!port.settled.load(Ordering::SeqCst));
}

#[tokio::test]
async fn revoke_after_once_acceptance_before_dispatch_denies_old_proof() {
    let owner = Arc::new(PermissionController::new(Arc::new(
        super::admission::BatchAsk::default(),
    )));
    let policy = owner.snapshot().unwrap();
    let mut config = policy.config;
    config.review = false;
    config.overrides = vec![batch_rule(Action::Ask)];
    owner.replace(policy.revision, config).unwrap();
    let context = invocation();
    let proof = owner
        .admit(
            &request(&owner, &context, json!({})),
            &context,
            &issuer(),
            None,
        )
        .await
        .unwrap();
    let before = owner.snapshot().unwrap();
    let mut config = before.config;
    config.overrides = vec![batch_rule(Action::Deny)];
    owner.replace(before.revision, config).unwrap();
    assert!(matches!(
        proof.begin_dispatch(&context, None),
        Err(PermissionError::StalePolicy)
    ));
}
