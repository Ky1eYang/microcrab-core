use super::*;

#[tokio::test]
async fn protected_detail_keeps_tool_identities_and_suppresses_transport_evidence() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let hash = recorder
        .record_effective(
            effective("protected", None),
            Some(recorder::ProtectedRequest {
                frozen_tools: Vec::new(),
                tool_result_ids: vec!["input-id".into()],
            }),
        )
        .await
        .unwrap();
    recorder
        .publish(json!({"event":"request_prepared", "call_id":"protected"})).await.unwrap();
    recorder.publish(json!({
        "event":"round_completed", "call_id":"protected", "outcome":"accepted",
        "protected_tool_call_ids":["output-id"], "response":"private wire response",
        "response_complete":true, "response_status":200, "response_content_type":"text/event-stream"
    })).await.unwrap();
    let detail = query(
        &source,
        &AuditQuery {
            tool_call_id: Some("input-id".into()),
            ..selector()
        },
    ).await
    .unwrap();
    assert_eq!(detail.attempts.len(), 1);
    let attempt = &detail.attempts[0];
    assert_eq!(attempt.request_hash, hash);
    assert_eq!(attempt.protected_tool_call_ids, Some(json!(["output-id"])));
    assert_eq!(attempt.frozen_tools, Some(json!([])));
    let metadata = query_selected_turn_metadata(&source, &hash, &[(2, 3)]).await.unwrap();
    assert_eq!(metadata.attempts.len(), 1);
    assert!(metadata.attempts[0].protected_tool_call_ids.is_none());
    assert!(metadata.attempts[0].frozen_tools.is_none());
    for projection in [&detail, &metadata] {
        let row = &projection.attempts[0];
        assert!(row.sent_request.is_none());
        assert!(row.response_raw.is_none());
        assert!(row.response_complete.is_none());
        assert!(row.response_status.is_none());
        assert!(row.response_content_type.is_none());
        let wire = serde_json::to_string(projection).unwrap();
        assert!(!wire.contains("private wire response"));
        assert!(!wire.contains("effective-only-secret"));
    }
}

#[tokio::test]
async fn selected_detail_roundtrips_exact_sse_and_keeps_partial_and_binary_distinct() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let history_head = "a".repeat(64);
    let sent = "{ \"messages\": [] }";
    let complete =
        ": a comment  \r\n\r\ndata:  {\"delta\":\"界\"} \r\ndata: {}\r\n\r\ndata: [DONE]\r\n\r\n";
    let partial = "data: {\"delta\":\"界\"}\r\n\r\ndata: {\"unclosed\":";
    let content_type = "text/event-stream; charset=utf-8";
    let mut hashes = Vec::new();
    for (round, (call, terminal)) in [
        (
            "complete",
            json!({"outcome":"accepted", "response":complete, "response_complete":true,
                "response_status":200, "response_content_type":content_type,
                "payload":{"response":{"content":"normalized output","tool_calls":[]}}}),
        ),
        (
            "partial",
            json!({"outcome":"cancelled", "response":partial, "response_complete":false,
                "response_status":200, "response_content_type":content_type}),
        ),
        (
            "binary",
            json!({"outcome":"invalid_response", "response_bytes":[0, 255, 1], "response_complete":true,
                "response_status":200, "response_content_type":"application/octet-stream"}),
        ),
        (
            "legacy",
            json!({"outcome":"accepted", "response":{"content":"old normalized output"}}),
        ),
        ("pending", Value::Null),
    ]
    .into_iter()
    .enumerate()
    {
        let identity = recorder
            .effective(EffectiveRequest {
                round: Some(round as u64 + 1),
                history_head: Some(history_head.clone()),
                ..effective(call, hashes.last().cloned())
            }).await
            .unwrap();
        hashes.push(identity);
        send(&mut recorder, call, sent).await;
        if !terminal.is_null() {
            let mut terminal = terminal;
            terminal["event"] = json!("round_completed");
            terminal["call_id"] = json!(call);
            recorder.publish(terminal).await.unwrap();
        }
    }
    let helper = recorder
        .effective(EffectiveRequest {
            history_head: Some(history_head.clone()),
            subagent: Some("review".into()),
            ..effective("helper", None)
        }).await
        .unwrap();
    send(&mut recorder, "helper", sent).await;
    recorder.publish(json!({"event":"round_completed", "call_id":"helper", "outcome":"cancelled", "response":partial,
        "response_complete":false, "response_status":200, "response_content_type":content_type})).await.unwrap();
    let off_branch = recorder.effective(effective("off-branch", None)).await.unwrap();
    send(&mut recorder, "off-branch", sent).await;
    recorder
        .publish(json!({"event":"round_completed", "call_id":"off-branch", "outcome":"accepted", "response":"off-branch raw"})).await.unwrap();
    recorder.flush().await.unwrap();
    drop(recorder);

    let selection = AuditQuery {
        round: None,
        ..selector()
    };
    let result = query_selected(
        &source,
        &selection,
        hashes.last().map(String::as_str),
        Some(&history_head),
    ).await.unwrap();
    // Check both the serialized DTO and the exact encoded body.
    let wire: Value = serde_json::from_slice(&serde_json::to_vec(&result).unwrap()).unwrap();
    let attempts = wire["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 5);
    for (attempt, (raw, complete)) in attempts
        .iter()
        .zip([(Some(complete), true), (Some(partial), false)])
    {
        assert_eq!(attempt["sent_request"], sent);
        assert_eq!(
            attempt["response_raw"].as_str().map(str::as_bytes),
            raw.map(str::as_bytes)
        );
        assert_eq!(attempt["response_complete"], complete);
        assert_eq!(attempt["response_status"], 200);
        assert_eq!(attempt["response_content_type"], content_type);
    }
    assert_eq!(attempts[0]["response"]["content"], "normalized output");
    assert!(attempts[1]["response"].is_null());
    assert_eq!(attempts[1]["completion"], "cancelled");
    assert!(attempts[2]["response_raw"].is_null());
    assert!(attempts[2].get("response_bytes").is_none());
    assert_eq!(attempts[2]["response_complete"], true);
    assert_eq!(attempts[3]["response"]["content"], "old normalized output");
    for attempt in &attempts[3..] {
        assert_eq!(attempt.get("response_raw"), Some(&Value::Null));
        assert_eq!(attempt.get("response_complete"), Some(&Value::Null));
        assert_eq!(attempt.get("response_status"), Some(&Value::Null));
        assert_eq!(attempt.get("response_content_type"), Some(&Value::Null));
    }
    let off_branch_query = AuditQuery {
        request_hash: Some(off_branch),
        ..selection
    };
    assert!(
        query_selected(
            &source,
            &off_branch_query,
            hashes.last().map(String::as_str),
            Some(&history_head)
        ).await.unwrap()
        .attempts
        .is_empty()
    );

    let helper_query = AuditQuery {
        subagent: Some("review".into()),
        request_hash: Some(helper),
        ..selector()
    };
    let summary = query_internal_selected_with_ancestry(
        &source,
        &helper_query,
        hashes.last().map(String::as_str),
        Some(&history_head),
        std::slice::from_ref(&history_head),
    ).await.unwrap();
    assert_eq!(summary.attempts.len(), 1);
    let helper = &summary.attempts[0];
    assert_eq!(helper.completion, "cancelled");
    assert!(helper.response.is_none());
    assert!(helper.response_raw.is_none());
    assert!(helper.response_complete.is_none());
    assert!(helper.response_status.is_none());
    assert!(helper.response_content_type.is_none());

    let exact = AuditQuery {
        request_hash: Some(hashes[0].clone()),
        ..selector()
    };
    let metadata = query_attempt_metadata(&source, &exact).await.unwrap();
    let selected_usage =
        query_selected_turn_metadata(&source, hashes.last().unwrap(), &[(2, 3)]).await.unwrap();
    assert_eq!(metadata.attempts.len(), 1);
    assert_eq!(selected_usage.attempts.len(), 5);
    for attempt in metadata.attempts.iter().chain(&selected_usage.attempts) {
        assert!(attempt.response.is_none());
        assert!(attempt.response_raw.is_none());
        assert!(attempt.response_complete.is_none());
        assert!(attempt.response_status.is_none());
        assert!(attempt.response_content_type.is_none());
    }
}

#[tokio::test]
async fn escaped_sse_detail_stays_exact_across_retries_and_absent_from_metadata() {
    let (source, mut recorder) = recording(Retention::Both).await;
    // Three escaped responses exceed the former 32 MiB aggregate threshold.
    let raw = "\r\n".repeat(3 * 1024 * 1024);
    let mut head = None;
    for call in ["first", "second", "third"] {
        head = Some(recorder.effective(effective(call, head)).await.unwrap());
        send(&mut recorder, call, "{}").await;
        recorder
            .publish(
                json!({"event":"round_completed", "call_id":call, "outcome":"accepted",
            "response":raw, "response_complete":true, "payload":{"response":{"content":"ok"}}}),
            ).await.unwrap();
    }
    let head = head.unwrap();
    let full = query_selected(&source, &selector(), Some(&head), None).await.unwrap();
    assert_eq!(full.attempts.len(), 3);
    assert!(
        full.attempts
            .iter()
            .all(|attempt| attempt.response_raw.as_deref() == Some(raw.as_str()))
    );
    drop(full);
    let exact = AuditQuery {
        request_hash: Some(head.clone()),
        ..selector()
    };
    let detail = query_selected(&source, &exact, Some(&head), None).await.unwrap();
    assert_eq!(
        detail.attempts[0].response_raw.as_deref(),
        Some(raw.as_str())
    );
    drop(detail);
    let metadata = query_selected_turn_metadata(&source, &head, &[(2, 3)]).await.unwrap();
    assert_eq!(metadata.attempts.len(), 3);
    assert!(
        metadata
            .attempts
            .iter()
            .all(|attempt| attempt.response_raw.is_none())
    );
}
