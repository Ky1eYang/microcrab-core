//! Usage calibration survives storage canonicalization without changing frozen input.
use super::*;
use crate::context::{Context, ContextSnapshot};
use microcrab_protocol::{Response, ToolDefinition, Usage};
use serde_json::{Value, json};

const ROUTE: &str = "fixture:model";

struct Capacity;
impl TokenEstimator for Capacity {
    fn estimate(&self, _: &Content) -> Result<Option<TokenEstimate>, Error> {
        Ok(Some(TokenEstimate {
            route: ROUTE.into(),
            provenance: "fixture_capacity".into(),
            input_tokens: 999_999,
            context_window_tokens: 1_000,
        }))
    }
}

fn response(text: &str) -> Response {
    Response {
        content: text.into(),
        tool_calls: vec![],
        provider_metadata: None,
        usage: Usage {
            input_tokens: Some(900),
            output_tokens: Some(3),
            samples: 1,
            ..Default::default()
        },
    }
}

fn fixture(version: u8) -> Context {
    // Historical frozen schemas and metadata can retain arbitrary key order.
    let nested: Value =
        serde_json::from_str(r#"{"z":[{"z":2,"a":1},[{"z":false,"a":null}]],"a":"unchanged"}"#)
            .unwrap();
    let mut context = Context::with_frozen_tools(
        "Frozen SYSTEM\n  unchanged".into(),
        vec![ToolDefinition {
            attachment_types: Vec::new(),
            name: "echo".into(),
            description: "Frozen tool".into(),
            parameters: nested.clone(),
        }],
        65_536,
    )
    .unwrap();
    context
        .admit_user("retained user", &json!({"nested": nested}))
        .unwrap();
    let mut prior = response("retained answer");
    prior.provider_metadata = Some(microcrab_protocol::AssistantProviderMetadata::Neutral {
        parts: vec![
            microcrab_protocol::AssistantPart::Reasoning {
                text: "retained reasoning".into(),
            },
            microcrab_protocol::AssistantPart::Text {
                text: "retained answer".into(),
            },
        ],
        replay_hints: vec![microcrab_protocol::AssistantReplayHint {
            part_index: 0,
            scope: "fixture".into(),
            kind: "opaque".into(),
            data: nested,
        }],
    });
    context.append_response(&prior).unwrap();
    let mut evidence = context
        .capture_usage_request(Some(ROUTE.into()))
        .unwrap()
        .unwrap();
    evidence.fingerprint_version = version;
    evidence.fingerprint = context
        .usage_fingerprint(evidence.prefix_items, version)
        .unwrap()
        .unwrap();
    let accepted = response("new answer");
    context.append_response(&accepted).unwrap();
    context
        .accept_usage_request(Some(evidence), Some(ROUTE.into()), &accepted.usage)
        .unwrap();
    assert!(context.usage_evidence.is_some());
    context
}

fn canonical_roundtrip(snapshot: &ContextSnapshot) -> ContextSnapshot {
    let mut value = serde_json::to_value(snapshot).unwrap();
    value.sort_all_objects();
    serde_json::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap()
}

#[test]
fn canonical_usage_roundtrip_preserves_nested_objects_and_live_frozen_bytes() {
    let context = fixture(1);
    let before = serde_json::to_vec(&context.content(64).unwrap()).unwrap();
    let snapshot = context.snapshot().unwrap();
    let canonical = canonical_roundtrip(&snapshot);
    canonical.validate().unwrap();
    let restored = Context::from_snapshot(canonical).unwrap();
    let estimate = restored.estimate_tokens(&Capacity, 64).unwrap().unwrap();
    assert_eq!(estimate.input_tokens, 900);
    assert_eq!(
        estimate.provenance,
        "verified_accepted_main_request_input_tokens_v1"
    );
    assert!(estimate.pressure(64, 0).unwrap() > 0.95);
    assert_eq!(
        context.usage_request_fingerprint(),
        restored.usage_request_fingerprint()
    );
    assert_eq!(
        before,
        serde_json::to_vec(&context.content(64).unwrap()).unwrap()
    );
    assert_eq!(
        context.usage_fingerprint(2, 1).unwrap(),
        restored.usage_fingerprint(2, 1).unwrap()
    );
    // The legacy hash demonstrably depends on the order that storage changed.
    assert_ne!(
        context.usage_fingerprint(2, 0).unwrap(),
        restored.usage_fingerprint(2, 0).unwrap()
    );
}

#[test]
fn live_usage_fingerprint_hashes_only_new_items_after_append() {
    let mut context = Context::new("Frozen SYSTEM".into(), vec![], 65_536).unwrap();
    for index in 0..32 {
        context
            .admit_user(
                format!("retained input {index}"),
                &json!({"sequence": index}),
            )
            .unwrap();
        context
            .append_response(&response(&format!("retained response {index}")))
            .unwrap();
    }

    let first_prefix = context.items.len();
    let expected_first = context.usage_fingerprint(first_prefix, 1).unwrap().unwrap();
    reset_usage_fingerprint_item_visits();
    let first_evidence = context
        .capture_usage_request(Some(ROUTE.into()))
        .unwrap()
        .unwrap();
    assert_eq!(first_evidence.fingerprint, expected_first);
    assert_eq!(usage_fingerprint_item_visits(), first_prefix);

    let first_response = response("first measured answer");
    context.append_response(&first_response).unwrap();
    context
        .accept_usage_request(
            Some(first_evidence),
            Some(ROUTE.into()),
            &first_response.usage,
        )
        .unwrap();
    for _ in 0..4 {
        assert!(context.estimate_tokens(&Capacity, 64).unwrap().is_some());
    }
    assert_eq!(usage_fingerprint_item_visits(), first_prefix);

    context
        .admit_user("later input", &json!({"sequence": 33}))
        .unwrap();
    let second_prefix = context.items.len();
    let expected_second = context
        .usage_fingerprint(second_prefix, 1)
        .unwrap()
        .unwrap();
    reset_usage_fingerprint_item_visits();
    let second_evidence = context
        .capture_usage_request(Some(ROUTE.into()))
        .unwrap()
        .unwrap();
    assert_eq!(second_evidence.fingerprint, expected_second);
    assert_eq!(
        usage_fingerprint_item_visits(),
        second_prefix - first_prefix
    );

    let second_response = response("second measured answer");
    context.append_response(&second_response).unwrap();
    context
        .accept_usage_request(
            Some(second_evidence),
            Some(ROUTE.into()),
            &second_response.usage,
        )
        .unwrap();
    for _ in 0..4 {
        assert!(context.estimate_tokens(&Capacity, 64).unwrap().is_some());
    }
    assert_eq!(
        usage_fingerprint_item_visits(),
        second_prefix - first_prefix
    );
}

#[test]
fn unchanged_usage_evidence_reuses_only_the_certified_append_suffix() {
    let mut context = fixture(1);
    let base = context.snapshot().unwrap();
    crate::context::reset_snapshot_restore_item_visits();
    base.validate().unwrap();
    assert_eq!(
        crate::context::snapshot_restore_item_visits(),
        base.items.len()
    );

    context
        .admit_user("suffix", &json!({"nested": true}))
        .unwrap();
    let appended = context.snapshot().unwrap();
    crate::context::reset_snapshot_restore_item_visits();
    appended.validate().unwrap();
    assert_eq!(
        crate::context::snapshot_restore_item_visits(),
        appended.items.len() - base.items.len()
    );

    let mut tampered = appended.clone();
    tampered
        .usage_evidence
        .as_mut()
        .unwrap()
        .fingerprint
        .replace_range(.., &"0".repeat(64));
    crate::context::reset_snapshot_restore_item_visits();
    assert!(tampered.validate().is_err());
    assert_eq!(
        crate::context::snapshot_restore_item_visits(),
        tampered.items.len()
    );
}

#[test]
fn unchanged_compaction_marker_reuses_suffix_and_tampering_revalidates() {
    let mut context = Context::new("sys".into(), Vec::new(), 65_536).unwrap();
    context.admit_user("old", &json!({"n": 1})).unwrap();
    context
        .compact_baseline("retained summary".into(), &json!({"n": 1}))
        .unwrap();
    let base = context.snapshot().unwrap();
    crate::context::reset_snapshot_restore_item_visits();
    base.validate().unwrap();

    context.admit_user("suffix", &json!({"n": 2})).unwrap();
    let appended = context.snapshot().unwrap();
    crate::context::reset_snapshot_restore_item_visits();
    appended.validate().unwrap();
    assert_eq!(
        crate::context::snapshot_restore_item_visits(),
        appended.items.len() - base.items.len()
    );

    let mut tampered = appended.clone();
    tampered.compaction.as_mut().unwrap().summary.push('!');
    crate::context::reset_snapshot_restore_item_visits();
    assert!(tampered.validate().is_err());
    assert!(crate::context::snapshot_restore_item_visits() >= tampered.items.len());
}

#[test]
fn changed_material_never_authorizes_measured_tokens_or_new_snapshot() {
    for mutation in 0..4 {
        let mut context = fixture(1);
        // These direct field edits model the invalidation performed by the
        // controlled Context rewrite boundaries before changing frozen material.
        context.invalidate_usage_fingerprint_cache();
        match mutation {
            0 => context.system.push_str(" changed"),
            1 => context.tools[0].parameters["a"] = json!("changed"),
            2 => {
                let crate::context::ContentItem::Assistant {
                    provider_metadata, ..
                } = &mut context.items[2]
                else {
                    panic!("fixture assistant")
                };
                let microcrab_protocol::AssistantProviderMetadata::Neutral { replay_hints, .. } =
                    provider_metadata.as_mut().unwrap()
                else {
                    panic!("neutral replay fixture")
                };
                replay_hints[0].data["z"][0]["a"] = json!(7);
            }
            _ => context.tools[0].parameters["z"]
                .as_array_mut()
                .unwrap()
                .reverse(),
        }
        assert!(context.estimate_tokens(&Capacity, 64).unwrap().is_none());
        assert!(context.validate_usage_evidence().is_err());
        let snapshot = context.snapshot().unwrap();
        assert!(snapshot.validate().is_err());
        assert!(Context::from_snapshot(snapshot).is_err());
    }
}

#[test]
fn changed_prefix_between_capture_and_accept_does_not_gain_evidence() {
    let mut context = fixture(1);
    let captured = context.capture_usage_request(Some(ROUTE.into())).unwrap();
    context.invalidate_usage_fingerprint_cache();
    context.system.push_str(" changed");
    let accepted = response("answer");
    context.append_response(&accepted).unwrap();
    context
        .accept_usage_request(captured, Some(ROUTE.into()), &accepted.usage)
        .unwrap();
    assert!(context.usage_evidence.is_none());
    assert!(context.estimate_tokens(&Capacity, 64).unwrap().is_none());
}

#[test]
fn legacy_exact_match_retains_measurement_without_upgrading_frozen_bytes() {
    let context = fixture(0);
    let snapshot = context.snapshot().unwrap();
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    let restored = Context::from_snapshot(snapshot).unwrap();
    assert_eq!(
        restored
            .estimate_tokens(&Capacity, 64)
            .unwrap()
            .unwrap()
            .input_tokens,
        900
    );
    assert_eq!(
        bytes,
        serde_json::to_vec(&restored.snapshot().unwrap()).unwrap()
    );
}

#[test]
fn legacy_storage_mismatch_retires_only_calibration_preserving_source_and_history() {
    let context = fixture(0);
    let snapshot = canonical_roundtrip(&context.snapshot().unwrap());
    let source = serde_json::to_vec(&snapshot).unwrap();
    snapshot.validate().unwrap();
    assert_eq!(source, serde_json::to_vec(&snapshot).unwrap());
    let restored = Context::from_snapshot(snapshot.clone()).unwrap();
    assert!(restored.usage_evidence.is_none());
    assert!(restored.usage_request_fingerprint().is_none());
    assert!(restored.estimate_tokens(&Capacity, 64).unwrap().is_none());
    let mut expected = serde_json::to_value(&snapshot).unwrap();
    expected.as_object_mut().unwrap().remove("usage_evidence");
    assert_eq!(
        expected,
        serde_json::to_value(restored.snapshot().unwrap()).unwrap()
    );
    assert_eq!(source, serde_json::to_vec(&snapshot).unwrap());
}

#[test]
fn legacy_quarantine_cannot_bypass_structure_or_identity_checks() {
    for mutation in 0..9 {
        let mut snapshot = canonical_roundtrip(&fixture(0).snapshot().unwrap());
        let mut evidence = serde_json::to_value(snapshot.usage_evidence.as_ref().unwrap()).unwrap();
        match mutation {
            0 => evidence["route"] = json!(""),
            1 => evidence["epoch"] = json!(9),
            2 => evidence["baseline_generation"] = json!(9),
            3 => evidence["prefix_items"] = json!(usize::MAX),
            4 => evidence["prefix_items"] = json!(1),
            5 => evidence["fingerprint"] = json!("invalid hash"),
            6 => evidence["fingerprint_version"] = json!(2),
            7 => snapshot.pending_epoch = true,
            _ => {
                snapshot.used_call_ids.insert("forged-call".into());
            }
        }
        snapshot.usage_evidence = Some(serde_json::from_value(evidence).unwrap());
        assert!(snapshot.validate().is_err(), "mutation {mutation}");
        assert!(
            Context::from_snapshot(snapshot).is_err(),
            "mutation {mutation}"
        );
    }
}

struct WindowEstimator {
    route: String,
    window: u64,
    available: bool,
}
impl TokenEstimator for WindowEstimator {
    fn estimate(&self, _: &Content) -> Result<Option<TokenEstimate>, Error> {
        if !self.available {
            return Ok(None);
        }
        Ok(Some(TokenEstimate {
            route: self.route.clone(),
            provenance: "fixture_window".into(),
            input_tokens: 999_999,
            context_window_tokens: self.window,
        }))
    }
}

#[test]
fn usage_projection_rounds_verified_occupancy_and_omits_incomplete_or_stale_evidence() {
    let mut context = Context::new("Frozen SYSTEM".into(), vec![], 65_536).unwrap();
    let estimator = WindowEstimator {
        route: ROUTE.into(),
        window: 200_000,
        available: true,
    };
    // Missing current tokens.
    assert_eq!(context.usage_projection(&estimator, 64).unwrap(), None);

    context.admit_user("hello", &json!({})).unwrap();
    let evidence = context.capture_usage_request(Some(ROUTE.into())).unwrap();
    let mut accepted = response("world");
    accepted.usage.input_tokens = Some(12_345);
    context.append_response(&accepted).unwrap();
    context
        .accept_usage_request(evidence, Some(ROUTE.into()), &accepted.usage)
        .unwrap();

    // Both verified: 12345 / 200000 * 100 = 6.1725 -> 6.17.
    let projection = context.usage_projection(&estimator, 64).unwrap().unwrap();
    assert_eq!(
        projection,
        ContextUsageProjection {
            current_tokens: 12_345,
            window_tokens: 200_000,
            occupancy_percent: 6.17,
        }
    );

    // Repeating-decimal rounding: 1 / 3 -> 33.33.
    let mut third_ctx = Context::new("Frozen SYSTEM".into(), vec![], 65_536).unwrap();
    third_ctx.admit_user("hello", &json!({})).unwrap();
    let ev = third_ctx.capture_usage_request(Some(ROUTE.into())).unwrap();
    let mut one_token = response("world");
    one_token.usage.input_tokens = Some(1);
    third_ctx.append_response(&one_token).unwrap();
    third_ctx
        .accept_usage_request(ev, Some(ROUTE.into()), &one_token.usage)
        .unwrap();
    let third_est = WindowEstimator {
        route: ROUTE.into(),
        window: 3,
        available: true,
    };
    assert_eq!(
        third_ctx
            .usage_projection(&third_est, 64)
            .unwrap()
            .unwrap()
            .occupancy_percent,
        33.33
    );

    // Missing window (estimator returns None).
    let missing_window = WindowEstimator {
        route: ROUTE.into(),
        window: 200_000,
        available: false,
    };
    assert_eq!(context.usage_projection(&missing_window, 64).unwrap(), None);

    // Zero window_tokens must omit projection.
    let zero_window = WindowEstimator {
        route: ROUTE.into(),
        window: 0,
        available: true,
    };
    assert_eq!(context.usage_projection(&zero_window, 64).unwrap(), None);

    // Stale route must omit projection.
    let other_route = WindowEstimator {
        route: "fixture:other".into(),
        window: 200_000,
        available: true,
    };
    assert_eq!(context.usage_projection(&other_route, 64).unwrap(), None);

    // Stale prefix/epoch must omit projection.
    let mut stale_epoch = context.clone();
    stale_epoch.prepare_protocol_epoch().unwrap();
    assert_eq!(stale_epoch.usage_projection(&estimator, 64).unwrap(), None);

    // Pending tool calls at unsettled round boundary must still project usage.
    let mut pending_ctx = Context::with_frozen_tools(
        "Frozen SYSTEM".into(),
        vec![ToolDefinition {
            attachment_types: Vec::new(),
            name: "echo".into(),
            description: "Echo".into(),
            parameters: json!({"type": "object"}),
        }],
        65_536,
    )
    .unwrap();
    pending_ctx.admit_user("run echo", &json!({})).unwrap();
    let pending_ev = pending_ctx
        .capture_usage_request(Some(ROUTE.into()))
        .unwrap();
    let mut tool_response = response("calling");
    tool_response.usage.input_tokens = Some(12_345);
    tool_response.tool_calls.push(microcrab_protocol::ToolCall {
        id: "call-1".into(),
        name: "echo".into(),
        arguments: json!({}),
        provider_metadata: None,
    });
    pending_ctx.append_response(&tool_response).unwrap();
    pending_ctx
        .accept_usage_request(pending_ev, Some(ROUTE.into()), &tool_response.usage)
        .unwrap();
    assert_eq!(
        pending_ctx.usage_projection(&estimator, 64).unwrap(),
        Some(ContextUsageProjection {
            current_tokens: 12_345,
            window_tokens: 200_000,
            occupancy_percent: 6.17,
        })
    );
}
