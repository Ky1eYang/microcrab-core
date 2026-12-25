use super::*;

#[tokio::test]
async fn legacy_bodyless_lifecycle_requires_an_exact_unique_call_and_never_fabricates_a_request() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let start = json!({"event":"request_prepared","call_id":"legacy","epoch":2,
        "turn_id":3,"round":1,"started_at_unix_ms":100});
    let terminal = json!({"event":"round_completed","call_id":"legacy","epoch":2,
        "turn_id":3,"round":1,"started_at_unix_ms":100,"elapsed_ms":12,"outcome":"accepted"});
    recorder.publish(start).await.unwrap();
    recorder.publish(terminal.clone()).await.unwrap();
    let exact = AuditQuery {
        call_id: Some("legacy".into()),
        ..selector()
    };
    let result = query(&source, &exact).await.unwrap();
    assert!(result.attempts.is_empty());
    assert_eq!(result.status, AuditStatus::Missing);
    let legacy = result.legacy_unlinked_attempt.unwrap();
    assert_eq!(legacy.call_id, "legacy");
    assert_eq!(legacy.completion, "succeeded");
    assert_eq!(legacy.ended_at_ms, Some(112));
    assert!(
        query(&source, &selector())
            .await
            .unwrap()
            .legacy_unlinked_attempt
            .is_none()
    );
    let wrong = AuditQuery {
        round: Some(2),
        ..exact.clone()
    };
    assert!(
        query(&source, &wrong)
            .await
            .unwrap()
            .legacy_unlinked_attempt
            .is_none()
    );
    recorder.publish(terminal).await.unwrap();
    assert!(
        query(&source, &exact)
            .await
            .unwrap()
            .legacy_unlinked_attempt
            .is_none()
    );
}

#[tokio::test]
async fn selected_internal_timeline_follows_journal_ancestry_not_latest_success() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let root = recorder.effective(effective("root", None)).await.unwrap();
    let mut selected = effective("selected", Some(root.clone()));
    selected.history_head = Some("a".repeat(64));
    let selected = recorder.effective(selected).await.unwrap();
    let mut sibling = effective("newer-sibling", Some(root.clone()));
    sibling.history_head = Some("b".repeat(64));
    let sibling = recorder.effective(sibling).await.unwrap();
    recorder.publish(json!({"call_id":"newer-sibling","event":"round_completed","outcome":{"status":"succeeded"}})).await.unwrap();
    let result =
        query_internal_selected(&source, &selector(), Some(&selected), Some(&"a".repeat(64)))
            .await
            .unwrap();
    assert!(result.timeline.iter().all(|row| row.branch_selected));
    assert_eq!(
        result
            .timeline
            .iter()
            .map(|row| row.request_hash.as_str())
            .collect::<Vec<_>>(),
        vec![root.as_str(), selected.as_str()]
    );
    assert!(
        !result
            .timeline
            .iter()
            .any(|row| row.request_hash == sibling)
    );
    let evidence = query_selected(&source, &selector(), Some(&selected), Some(&"a".repeat(64)))
        .await
        .unwrap();
    assert!(
        evidence
            .attempts
            .iter()
            .any(|attempt| attempt.request_hash == selected)
    );
    assert!(
        !evidence
            .attempts
            .iter()
            .any(|attempt| attempt.request_hash == sibling)
    );
    let empty = query_internal_selected(&source, &selector(), None, None)
        .await
        .unwrap();
    assert!(empty.timeline.is_empty());
}

#[tokio::test]
async fn verified_intermediate_helper_membership_keeps_competing_main_anchors_excluded() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let c = "c".repeat(64);
    let mut main = effective("main", None);
    main.history_head = Some(a.clone());
    let main = recorder.effective(main).await.unwrap();
    let mut helper = effective("review", None);
    helper.history_head = Some(b.clone());
    helper.subagent = Some("action_review".into());
    let helper = recorder.effective(helper).await.unwrap();
    let ancestry = vec![c.clone(), b.clone(), a];
    let result = query_internal_selected_with_ancestry(
        &source,
        &selector(),
        Some(&main),
        Some(&c),
        &ancestry,
    )
    .await
    .unwrap();
    assert_eq!(result.attempts[0].request_hash, helper);
    assert!(
        query_internal_selected_with_ancestry(&source, &selector(), Some(&main), Some(&c), &[])
            .await
            .is_err()
    );
    let mut sibling = effective("competing-main", Some(main.clone()));
    sibling.history_head = Some(b);
    recorder.effective(sibling).await.unwrap();
    let result = query_internal_selected_with_ancestry(
        &source,
        &selector(),
        Some(&main),
        Some(&c),
        &ancestry,
    )
    .await
    .unwrap();
    assert!(result.attempts.is_empty());
}

#[tokio::test]
async fn selected_step_uses_actual_completion_and_persisted_usage() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let first = recorder.effective(effective("failed", None)).await.unwrap();
    send(&mut recorder, "failed", r#"{"messages":[]}"#).await;
    recorder
        .publish(json!({"event":"round_completed","call_id":"failed","outcome":"timed_out"}))
        .await
        .unwrap();
    let success = recorder
        .effective(effective("success", Some(first.clone())))
        .await
        .unwrap();
    send(&mut recorder, "success", r#"{"messages":[]}"#).await;
    recorder.publish(json!({"event":"round_completed","call_id":"success","payload":{"status":200,"response":{"content":"answer","tool_calls":[]}},"usage":{"input_tokens":17,"output_tokens":3,"total_tokens":20,"cache_read_tokens":null}})).await.unwrap();
    recorder
        .effective(effective("pending", Some(success.clone())))
        .await
        .unwrap();
    let result = query(&source, &selector()).await.unwrap();
    assert_eq!(result.attempts.len(), 3);
    assert_eq!(result.selected_request_hash.as_ref(), Some(&success));
    assert_eq!(result.attempts[0].completion, "failed");
    assert_eq!(
        result.attempts[1].response.as_ref().unwrap()["content"],
        "answer"
    );
    assert_eq!(
        result.attempts[1].usage.as_ref().unwrap()["input_tokens"],
        17
    );
    assert!(result.attempts[1].token_delta["input_tokens"].is_null());
    assert!(result.attempts[2].usage.is_none());
    assert!(
        result.attempts[2]
            .token_delta
            .as_object()
            .unwrap()
            .values()
            .all(Value::is_null)
    );
}

#[tokio::test]
async fn step_selection_ignores_later_round_and_rejects_http_success_error_body() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let a = recorder.effective(effective("a", None)).await.unwrap();
    send(&mut recorder, "a", r#"{"messages":[]}"#).await;
    recorder.publish(json!({"body":{"event":"round_completed","call_id":"a","payload":{"status":503,"response":{"error":"unavailable"}}}})).await.unwrap();
    let b = recorder.effective(effective("b", Some(a))).await.unwrap();
    send(&mut recorder, "b", r#"{"messages":[]}"#).await;
    recorder.publish(json!({"event":"round_completed","call_id":"b","payload":{"status":200,"response":{"error":"bad envelope"}}})).await.unwrap();
    let mut later = effective("later", Some(b.clone()));
    later.round = Some(2);
    recorder.effective(later).await.unwrap();
    send(&mut recorder, "later", r#"{"messages":[]}"#).await;
    recorder.publish(json!({"event":"round_completed","call_id":"later","outcome":"accepted","usage":{"input_tokens":99},"payload":{"response":{"content":"later result"}}})).await.unwrap();
    let mut q = selector();
    q.round = None;
    let result = query(&source, &q).await.unwrap();
    assert_eq!(result.attempts.len(), 3);
    assert_eq!(result.selected_request_hash, Some(b));
    assert_eq!(result.attempts[1].completion, "failed");
    assert_eq!(result.attempts[2].completion, "succeeded");
}

#[tokio::test]
async fn main_timeline_retains_the_whole_selected_epoch_across_256_attempts() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let mut other = effective("other-epoch", None);
    other.epoch = 1;
    recorder.effective(other).await.unwrap();
    for index in 0..256 {
        recorder
            .effective(effective(&format!("bounded-{index}"), None))
            .await
            .unwrap();
    }
    let listing = query_internal(&source, &selector()).await.unwrap();
    assert_eq!(listing.timeline.len(), 256);
    assert!(listing.timeline.iter().all(|row| row.epoch == 2));
    assert!(
        listing
            .timeline
            .iter()
            .all(|row| row.started_at_ms.is_none() && row.ended_at_ms.is_none())
    );
    recorder
        .effective(effective("one-too-many", None))
        .await
        .unwrap();
    let extended = query_internal(&source, &selector()).await.unwrap();
    assert_eq!(extended.timeline.len(), 257);
}
