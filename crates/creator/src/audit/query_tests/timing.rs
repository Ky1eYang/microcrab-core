use super::*;

#[tokio::test]
async fn cancelled_completion_survives_durable_query_and_metadata_projection() {
    let (source, mut recorder) = recording(Retention::Both).await;
    for (call, outcome, expected) in [
        ("cancelled", "cancelled", "cancelled"),
        ("accepted", "accepted", "succeeded"),
        ("unavailable", "unavailable", "failed"),
    ] {
        let hash = recorder.effective(effective(call, None)).await.unwrap();
        send(&mut recorder, call, "{}").await;
        recorder
            .publish(json!({"event":"round_completed","call_id":call,"outcome":outcome})).await.unwrap();
        let mut exact = selector();
        exact.request_hash = Some(hash);
        let full = query(&source, &exact).await.unwrap();
        let metadata = query_attempt_metadata(&source, &exact).await.unwrap();
        assert_eq!(full.attempts[0].completion, expected);
        assert_eq!(metadata.attempts[0].completion, expected);
        assert_eq!(full.selected_request_hash, exact.request_hash);
        assert_eq!(
            metadata.attempts[0].cancel_reason,
            (outcome == "cancelled").then_some("cancelled")
        );
        assert_eq!(
            serde_json::to_value(&metadata.attempts[0]).unwrap()["completion"],
            expected
        );
    }
}

#[tokio::test]
async fn selected_response_completion_requires_unambiguous_terminal_timing() {
    let (source, mut recorder) = recording(Retention::Both).await;
    for (call, outcome, timing, expected) in [
        (
            "normalized",
            "accepted",
            json!({"response_completed_at_ms":1150}),
            Some(1150),
        ),
        (
            "legacy",
            "accepted",
            json!({"started_at_unix_ms":1000,"elapsed_ms":150}),
            Some(1150),
        ),
        ("missing-start", "accepted", json!({"elapsed_ms":150}), None),
        (
            "invalid-explicit",
            "accepted",
            json!({"response_completed_at_ms":0,"started_at_unix_ms":1000,"elapsed_ms":150}),
            None,
        ),
        (
            "contradictory-clocks",
            "accepted",
            json!({"response_completed_at_ms":1160,"started_at_unix_ms":1000,"elapsed_ms":150}),
            None,
        ),
        (
            "overflow",
            "accepted",
            json!({"started_at_unix_ms":u64::MAX,"elapsed_ms":150}),
            None,
        ),
        (
            "outside-date",
            "accepted",
            json!({"response_completed_at_ms":8_640_000_000_000_001_u64}),
            None,
        ),
        (
            "cancelled",
            "cancelled",
            json!({"response_completed_at_ms":1150}),
            None,
        ),
    ] {
        let head = recorder.effective(effective(call, None)).await.unwrap();
        recorder.publish(json!({"event":"request_prepared","call_id":call,"sent_request":"{}","started_at_unix_ms":1000})).await.unwrap();
        let mut terminal = json!({"event":"round_completed","call_id":call,"outcome":outcome,"response":"not projected"});
        terminal
            .as_object_mut()
            .unwrap()
            .extend(timing.as_object().unwrap().clone());
        recorder.publish(terminal).await.unwrap();
        let result = query_selected_attempt_metadata(&source, &head, &[(2, 3, 1)]).await.unwrap();
        assert!(result.selected_ancestry_complete && result.selected_identities_complete);
        if outcome == "accepted" {
            let attempt = &result.attempts[0];
            assert!(attempt.response.is_none());
            assert_eq!(attempt.response_completed_at_ms, expected, "{call}");
        } else {
            assert!(result.attempts.is_empty());
        }
    }

    let head = recorder.effective(effective("conflict", None)).await.unwrap();
    send(&mut recorder, "conflict", "{}").await;
    for (sample, complete) in [(1150, true), (1150, true), (1160, false), (1150, false)] {
        recorder.publish(json!({"event":"round_completed","call_id":"conflict","outcome":"accepted","response_completed_at_ms":sample})).await.unwrap();
        let result = query_selected_attempt_metadata(&source, &head, &[(2, 3, 1)]).await.unwrap();
        assert_eq!(result.selected_identities_complete, complete);
        assert_eq!(
            result.attempts[0].response_completed_at_ms,
            complete.then_some(1150)
        );
    }
}

#[tokio::test]
async fn stream_timing_metadata_survives_durable_queries_without_body_inference() {
    let (source, mut recorder) = recording(Retention::Both).await;
    for (call, metadata) in [
        ("legacy", json!({})),
        (
            "stream",
            json!({"first_token_ms":40,"generation_ms":80,"timing_source":"transport_stream"}),
        ),
        (
            "partial",
            json!({"first_token_ms":40,"timing_source":"transport_stream"}),
        ),
        (
            "untrusted",
            json!({"first_token_ms":40,"generation_ms":80,"timing_source":"aggregate_preview"}),
        ),
        (
            "invalid",
            json!({"first_token_ms":140,"generation_ms":80,"timing_source":"transport_stream"}),
        ),
    ] {
        let request_hash = recorder.effective(effective(call, None)).await.unwrap();
        send(&mut recorder, call, "{}").await;
        let mut terminal = json!({"event":"round_completed","call_id":call,"outcome":"accepted","started_at_unix_ms":1000,"elapsed_ms":150,"usage":{"input_tokens":12},"response":"sensitive response body"});
        terminal
            .as_object_mut()
            .unwrap()
            .extend(metadata.as_object().unwrap().clone());
        recorder.publish(terminal).await.unwrap();
        let mut exact = selector();
        exact.request_hash = Some(request_hash);
        let result = query_attempt_metadata(&source, &exact).await.unwrap();
        let attempt = &result.attempts[0];
        assert!(attempt.response.is_none());
        assert!(attempt.sent_request.is_none());
        assert_eq!(
            attempt.usage.as_ref().unwrap()["output_tokens"],
            Value::Null
        );
        match call {
            "stream" => {
                assert_eq!(attempt.first_token_ms, Some(40));
                assert_eq!(attempt.generation_ms, Some(80));
                assert_eq!(attempt.timing_source.as_deref(), Some("transport_stream"));
            }
            "partial" | "invalid" => {
                assert!(attempt.first_token_ms.is_some());
                assert!(attempt.generation_ms.is_none());
            }
            _ => {
                assert!(attempt.first_token_ms.is_none());
                assert!(attempt.generation_ms.is_none());
                assert!(attempt.timing_source.is_none());
            }
        }
    }
}

#[tokio::test]
async fn actual_transport_timing_is_projected_for_main_helpers_and_pending_calls() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let main = recorder.effective(effective("timed-main", None)).await.unwrap();
    recorder.publish(json!({"event":"request_prepared","call_id":"timed-main","sent_request":"{}","started_at_unix_ms":1000})).await.unwrap();
    recorder.publish(json!({"event":"round_completed","call_id":"timed-main","outcome":"accepted","started_at_unix_ms":1000,"elapsed_ms":125})).await.unwrap();
    let mut helper = effective("timed-helper", None);
    helper.subagent = Some("rename".into());
    helper.turn = None;
    helper.round = None;
    recorder.effective(helper).await.unwrap();
    recorder.publish(json!({"event":"request_prepared","call_id":"timed-helper","sent_request":"{}","started_at_unix_ms":1200})).await.unwrap();
    // A terminal carries the actual transport start and supersedes the prepared value.
    recorder.publish(json!({"body":{"event":"round_completed","call_id":"timed-helper","outcome":"accepted","started_at_unix_ms":1201,"elapsed_ms":49}})).await.unwrap();
    recorder
        .effective(effective("pending-timing", Some(main.clone()))).await
        .unwrap();
    recorder.publish(json!({"event":"request_prepared","call_id":"pending-timing","sent_request":"{}","started_at_unix_ms":1300})).await.unwrap();
    recorder
        .effective(effective(
            "terminal-with-prepared-start",
            Some(main.clone()),
        )).await
        .unwrap();
    recorder.publish(json!({"event":"request_prepared","call_id":"terminal-with-prepared-start","sent_request":"{}","started_at_unix_ms":1400})).await.unwrap();
    recorder.publish(json!({"event":"round_completed","call_id":"terminal-with-prepared-start","outcome":"accepted","elapsed_ms":0})).await.unwrap();
    recorder
        .effective(effective("untimed", Some(main.clone()))).await
        .unwrap();
    send(&mut recorder, "untimed", "{}").await;
    recorder.publish(json!({"event":"round_completed","call_id":"untimed","outcome":"accepted","elapsed_ms":17})).await.unwrap();
    recorder
        .effective(effective("overflow", Some(main))).await
        .unwrap();
    recorder.publish(json!({"event":"request_prepared","call_id":"overflow","sent_request":"{}","started_at_unix_ms":u64::MAX})).await.unwrap();
    recorder.publish(json!({"event":"round_completed","call_id":"overflow","outcome":"accepted","started_at_unix_ms":u64::MAX,"elapsed_ms":1})).await.unwrap();

    let result = query(&source, &selector()).await.unwrap();
    assert!(result.timeline.is_empty());
    let times: Vec<_> = result
        .attempts
        .iter()
        .map(|a| (a.call_id.as_str(), a.started_at_ms, a.ended_at_ms))
        .collect();
    assert_eq!(
        times,
        vec![
            ("timed-main", Some(1000), Some(1125)),
            ("pending-timing", Some(1300), None),
            ("terminal-with-prepared-start", Some(1400), Some(1400)),
            ("untimed", None, None),
            ("overflow", Some(u64::MAX), None),
        ]
    );
    let listing = query_internal(&source, &selector()).await.unwrap();
    assert_eq!(listing.attempts.len(), 1);
    assert_eq!(listing.attempts[0].started_at_ms, Some(1201));
    assert_eq!(listing.attempts[0].ended_at_ms, Some(1250));
    assert_eq!(listing.timeline.len(), 5);
    assert_eq!(listing.timeline[0].call_id, "timed-main");
    assert_eq!(listing.timeline[0].started_at_ms, Some(1000));
    assert_eq!(listing.timeline[0].ended_at_ms, Some(1125));
    assert_eq!(listing.timeline[0].completion, "succeeded");
    assert_eq!(listing.timeline[1].completion, "pending");
    assert!(listing.timeline.iter().all(|row| row.epoch == 2));
    let mut exact = selector();
    exact.turn = None;
    exact.round = None;
    exact.subagent = Some("rename".into());
    exact.call_id = Some("timed-helper".into());
    let detail = query(&source, &exact).await.unwrap();
    assert_eq!(
        detail.attempts[0].started_at_ms,
        listing.attempts[0].started_at_ms
    );
    assert_eq!(
        detail.attempts[0].ended_at_ms,
        listing.attempts[0].ended_at_ms
    );
}

#[tokio::test]
async fn tool_stages_pair_actual_clocks_without_provider_aliases_or_scope_borrowing() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let branch = "a".repeat(64);
    let other_branch = "b".repeat(64);
    let mut main = effective("same-id", None);
    main.history_head = Some(branch.clone());
    recorder.effective(main).await.unwrap();
    send(&mut recorder, "same-id", r#"{"messages":[]}"#).await;
    async fn publish(
        recorder: &mut Recorder,
        event: &str,
        tool: &str,
        head: &str,
        start: Option<u64>,
        elapsed: Option<u64>,
        failure: bool,
    ) {
        recorder.publish(json!({"event":event,"epoch":2,"turn_id":3,"round":1,
            "tool_call_id":tool,"history_head":head,"started_at_unix_ms":start,"elapsed_ms":elapsed,
            "payload":if event=="tool_call" {json!({"type":"tool_call","name":"pwsh","arguments":{}})} else {json!({"type":"tool_result","result":"receipt","error":if failure {json!("denied")}else{Value::Null}})}})).await.unwrap();
    }
    publish(
        &mut recorder,
        "tool_call",
        "same-id",
        &branch,
        Some(100),
        None,
        false,
    ).await;
    publish(
        &mut recorder,
        "tool_call",
        "parallel",
        &branch,
        Some(110),
        None,
        false,
    ).await;
    publish(
        &mut recorder,
        "tool_result",
        "parallel",
        &branch,
        Some(110),
        Some(5),
        true,
    ).await;
    publish(
        &mut recorder,
        "tool_result",
        "same-id",
        &branch,
        Some(100),
        Some(30),
        false,
    ).await;
    publish(
        &mut recorder,
        "tool_call",
        "same-id",
        &other_branch,
        Some(200),
        None,
        false,
    ).await;
    publish(
        &mut recorder,
        "tool_result",
        "same-id",
        &other_branch,
        Some(200),
        Some(7),
        false,
    ).await;
    recorder.publish(json!({"event":"tool_call","epoch":99,"tool_call_id":"wrong-epoch","started_at_unix_ms":1})).await.unwrap();
    recorder.publish(json!({"event":"tool_call","epoch":2,"subagent":"rename","tool_call_id":"wrong-scope","started_at_unix_ms":1})).await.unwrap();
    recorder.publish(json!({"event":"tool_call","epoch":2,"turn_id":3,"round":1,"payload":{"type":"tool_call","name":"legacy"}})).await.unwrap();
    recorder.publish(json!({"event":"round_completed","call_id":"same-id","outcome":"accepted","started_at_unix_ms":80,"elapsed_ms":15,"payload":{"response":{"content":"ok","tool_calls":[]}}})).await.unwrap();
    let result = query_internal(&source, &selector()).await.unwrap();
    assert_eq!(result.stages.len(), 3);
    assert_eq!(
        (result.stages[0].started_at_ms, result.stages[0].ended_at_ms),
        (Some(100), Some(130))
    );
    assert_eq!(
        (result.stages[1].started_at_ms, result.stages[1].ended_at_ms),
        (Some(110), Some(115))
    );
    assert_eq!(result.stages[1].completion, "failed");
    assert_eq!(
        result.stages[2].history_head.as_deref(),
        Some(other_branch.as_str())
    );
    assert_eq!(
        result.timeline[0].history_head.as_deref(),
        Some(branch.as_str())
    );
    let normal = query(&source, &selector()).await.unwrap();
    assert!(normal.stages.is_empty());
    assert_eq!(normal.attempts[0].completion, "succeeded");
    let mut exact = selector();
    exact.history_head = Some(branch);
    assert_eq!(query_internal(&source, &exact).await.unwrap().stages.len(), 2);
}

#[tokio::test]
async fn stage_unknown_clocks_overflow_and_explicit_budget_are_retained() {
    let (source, mut recorder) = recording(Retention::Both).await;
    for (id, start, elapsed) in [
        ("pending", Some(1), None),
        ("unknown", None, Some(99)),
        ("overflow", Some(u64::MAX), Some(1)),
    ] {
        recorder.publish(json!({"event":if elapsed.is_none(){"tool_call"}else{"tool_result"},"epoch":2,"turn_id":3,"round":1,"tool_call_id":id,"started_at_unix_ms":start,"elapsed_ms":elapsed,"payload":{"type":"tool_result","result":"ok","error":null}})).await.unwrap();
    }
    let result = query_internal(&source, &selector()).await.unwrap();
    assert_eq!(result.stages.len(), 3);
    assert_eq!(result.stages[0].completion, "pending");
    assert!(
        result
            .stages
            .iter()
            .all(|stage| stage.ended_at_ms.is_none())
    );
    assert!(result.stages[1].started_at_ms.is_none());
    for index in 3..256 {
        recorder
            .publish(
                json!({"event":"tool_call","epoch":2,"tool_call_id":format!("bounded-{index}")}),
            ).await
            .unwrap();
    }
    assert_eq!(
        query_internal(&source, &selector()).await.unwrap().stages.len(),
        256
    );
    recorder
        .publish(json!({"event":"tool_call","epoch":2,"tool_call_id":"too-many"})).await.unwrap();
    assert!(
        query_internal(&source, &selector()).await.unwrap_err()
            .to_string()
            .contains("stage budget exceeded")
    );
}
