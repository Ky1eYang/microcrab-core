//! Regex and review-output behavioral contracts, authored without execution.
use super::*;
use serde_json::json;
fn conditional(matcher: Matcher) -> CompiledToolPolicy {
    CompiledToolPolicy::Conditional {
        branches: vec![CompiledBranch {
            args: vec![ArgumentPredicate {
                pointer: "/nested/path".into(),
                matcher,
            }],
            action: Action::Allow,
            source: None,
        }],
        default_action: Action::Ask,
    }
}
#[test]
fn regex_is_full_string_on_selected_strings_only() {
    let policy = conditional(Matcher::Regex(r"src/[a-z]+\.rs".into()));
    for value in [
        json!({"nested":{"path":"src/main.rs"}}),
        json!({"nested":{"path":"src/lib.rs"}}),
    ] {
        assert_eq!(evaluate_compiled(&policy, &value).unwrap(), Action::Allow);
    }
    for value in [
        json!({"nested":{"path":"prefix/src/main.rs"}}),
        json!({"nested":{"path":"src/main.rs.bak"}}),
        json!({"nested":{"path":1}}),
        json!({}),
        json!("src/main.rs"),
    ] {
        assert_eq!(evaluate_compiled(&policy, &value).unwrap(), Action::Ask);
    }
}
#[test]
fn regex_rejects_invalid_pattern_budgets_and_tool_selectors() {
    for pattern in [
        "(".into(),
        "a".repeat(MAX_REGEX_BYTES + 1),
        r"(a)\1".into(),
        "a{1000000}".into(),
    ] {
        assert!(evaluate_compiled(&conditional(Matcher::Regex(pattern)), &json!({})).is_err());
    }
    let mut config = PermissionConfig::default();
    config.overrides.push(Permission {
        agent: None,
        mode: None,
        tool: Some(Matcher::Regex("read".into())),
        args: vec![],
        action: Action::Allow,
    });
    assert!(validate(&config).unwrap_err().0.contains("JSON-pointer"));
    assert!(
        evaluate_compiled(
            &conditional(Matcher::Regex(".*".into())),
            &json!({"nested":{"path":"x".repeat(MAX_TEXT+1)}})
        )
        .is_err()
    );
}
#[test]
fn regex_work_budget_is_shared_across_ancestor_members() {
    let member = conditional(Matcher::Regex("x".into()));
    let policy = CompiledToolPolicy::AllOf {
        policies: vec![member; 5],
    };
    assert!(
        evaluate_compiled(&policy, &json!({"nested":{"path":"x"}}))
            .unwrap_err()
            .0
            .contains("work budget")
    );
}
#[test]
fn review_result_validates_closed_codes_and_rejects_grants_and_retired_review_model() {
    let request = PermissionRequest {
        subject: InvocationSubject::Tool,
        session_id: "owner".into(),
        call_id: "call".into(),
        agent: "coding".into(),
        mode: "build".into(),
        tool: "read".into(),
        arguments: json!({"path":"src/main.rs"}),
        revision: 1,
        confirmation: None,
    };
    for &(code, action, summary) in ACTION_REVIEW_CODES {
        let result = ReviewResult {
            action,
            code: Some(code.into()),
            reason: summary.into(),
        };
        validate_review_result(&result, &request).unwrap();
    }
    let mismatched = ReviewResult {
        action: Action::Allow,
        code: Some("deny_unexpected_disclosure".into()),
        reason: "mismatched".into(),
    };
    assert!(validate_review_result(&mismatched, &request).is_err());
    let unknown = ReviewResult {
        action: Action::Deny,
        code: Some("custom_code".into()),
        reason: "unknown".into(),
    };
    assert!(validate_review_result(&unknown, &request).is_err());
    assert!(
        serde_json::from_value::<ReviewResult>(json!({"action":"allow","reason":"ok","policy":{}}))
            .is_err()
    );
    assert!(
        serde_json::from_value::<ReviewResult>(
            json!({"action":"allow","reason":"ok","future_grant":{"args":[]}})
        )
        .is_err()
    );
    let err = serde_json::from_value::<PermissionConfig>(json!({
        "review": true,
        "review_model": {"provider_id": "p", "model": "m"}
    }))
    .unwrap_err()
    .to_string();
    assert!(err.contains("functional_decision"), "got: {err}");
    let null_err = serde_json::from_value::<PermissionConfig>(json!({
        "review": true,
        "review_model": null
    }))
    .unwrap_err()
    .to_string();
    assert!(null_err.contains("functional_decision"), "got: {null_err}");
}
