use super::*;

#[tokio::test]
async fn reopen_preserves_retention_and_rejects_policy_changes_without_writing() {
    for retention in [
        Retention::Both,
        Retention::Effective,
        Retention::Sent,
        Retention::None,
    ] {
        let (source, mut recorder) = recording(retention).await;
        let hash = recorder.effective(effective("one", None)).await.unwrap();
        assert_eq!(recorder.request_head("one"), Some(hash.clone()));
        send(&mut recorder, "one", "sent-only-secret").await;
        recorder
            .publish(json!({"event":"round_completed", "call_id":"one", "outcome":"accepted"}))
            .await
            .unwrap();
        recorder.flush().await.unwrap();
        drop(recorder);

        let read = async || {
            let page = source.read_events_page(0, 256).await.unwrap().unwrap();
            let raw: Vec<u8> = page.into_iter().flat_map(|(_, b)| b).collect();
            String::from_utf8(raw).unwrap()
        };
        let before = read().await;
        let sent = matches!(retention, Retention::Both | Retention::Sent);
        assert_eq!(
            before.contains("effective-only-secret"),
            matches!(retention, Retention::Both | Retention::Effective)
        );
        assert_eq!(before.contains("sent-only-secret"), sent);
        let options = RecorderOptions {
            retention,
            ..Default::default()
        };
        let reopened = Recorder::open(source.clone(), options).await.unwrap();
        assert!(reopened.request_head("one").is_none());
        let result = query(&source, &selector()).await.unwrap();
        assert_eq!(result.attempts[0].request_hash, hash);
        assert_eq!(
            result.attempts[0].sent_request.as_deref(),
            sent.then_some("sent-only-secret")
        );
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("effective-only-secret")
        );
        drop(reopened);

        let wrong = if retention == Retention::Both {
            Retention::None
        } else {
            Retention::Both
        };
        assert!(
            Recorder::open(
                source.clone(),
                RecorderOptions {
                    retention: wrong,
                    ..Default::default()
                }
            )
            .await
            .is_err()
        );
        assert_eq!(read().await, before);
    }
}

#[tokio::test]
async fn incomplete_stream_and_corrupt_committed_evidence_are_distinct() {
    use microcrab_storage::ir::Digest32;
    let source = test_source();
    assert_eq!(
        query(&source, &selector())
            .await
            .unwrap()
            .committed_sequence,
        0
    );
    assert_eq!(source.revision().await.unwrap(), None);
    let mut recorder = Recorder::open(source.clone(), RecorderOptions::default())
        .await
        .unwrap();
    recorder.effective(effective("last", None)).await.unwrap();
    drop(recorder);

    // Append an unterminated raw event (missing trailing LF).
    let raw_incomplete =
        br#"{"sequence":3,"previous":"0","data":{"kind":"published"},"sha256":"0"}"#;
    source
        .storage()
        .append_event(
            source.key(),
            2,
            "seq:3".into(),
            Digest32::of_bytes(raw_incomplete),
            raw_incomplete,
            "audit".into(),
            None,
            None,
            None,
            0,
            None,
            Vec::new(),
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    let prefix = query(&source, &selector()).await.unwrap();
    assert!(prefix.incomplete_tail);
    assert_eq!(prefix.committed_sequence, 2);
    assert_eq!(prefix.status, AuditStatus::Pending);
    assert!(
        Recorder::open(source.clone(), RecorderOptions::default())
            .await
            .is_err()
    );

    // A complete LF-terminated event with a bad digest is rejected as integrity mismatch.
    let bad_source = test_source();
    let mut bad_rec = Recorder::open(bad_source.clone(), RecorderOptions::default())
        .await
        .unwrap();
    let prev = bad_rec.effective(effective("last", None)).await.unwrap();
    drop(bad_rec);
    let mut bad_line = serde_json::to_vec(&json!({
        "sequence": 3,
        "previous": prev,
        "data": {"kind": "published", "record": {"event": "request_prepared", "call_id": "last", "sent_request": "tampered"}},
        "sha256": "1".repeat(64),
    })).unwrap();
    bad_line.push(b'\n');
    bad_source
        .storage()
        .append_event(
            bad_source.key(),
            2,
            "seq:3".into(),
            Digest32::of_bytes(&bad_line),
            &bad_line,
            "audit".into(),
            None,
            None,
            None,
            0,
            None,
            Vec::new(),
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    assert!(
        query(&bad_source, &selector())
            .await
            .unwrap_err()
            .to_string()
            .contains("integrity mismatch")
    );
    assert!(
        Recorder::open(bad_source, RecorderOptions::default())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn query_returns_causal_attempts_and_historical_schema_while_recording() {
    let wire = r#"{"messages":[],"tools":[{"type":"function","function":{"name":"historical","parameters":{"type":"object"}}}]}"#;
    let (source, mut recorder) = recording(Retention::Both).await;
    let first = recorder.effective(effective("first", None)).await.unwrap();
    send(&mut recorder, "first", wire).await;
    let second = recorder
        .effective(effective("second", Some(first.clone())))
        .await
        .unwrap();
    send(&mut recorder, "second", wire).await;
    let result = query(&source, &selector()).await.unwrap();
    assert_eq!(result.attempts.len(), 2);
    assert_eq!(result.attempts[0].baseline.as_deref(), Some(""));
    assert_eq!(result.attempts[1].status, AuditStatus::Unchanged);
    assert_eq!(result.attempts[1].base_request.as_ref(), Some(&first));
    assert_eq!(result.attempts[1].delta.as_deref(), Some(""));
    assert_eq!(
        result.attempts[1].tools.as_ref().unwrap()[0]["function"]["name"],
        "historical"
    );
    let mut selected = selector();
    selected.request_hash = Some(second);
    assert_eq!(query(&source, &selected).await.unwrap().attempts.len(), 1);
}

#[tokio::test]
async fn query_distinguishes_pending_omission_and_missing_evidence() {
    let (source, mut recorder) = recording(Retention::None).await;
    recorder
        .effective(effective("pending", None))
        .await
        .unwrap();
    assert_eq!(
        query(&source, &selector()).await.unwrap().status,
        AuditStatus::Pending
    );
    send(&mut recorder, "pending", "not retained").await;
    let result = query(&source, &selector()).await.unwrap();
    assert_eq!(result.status, AuditStatus::Omitted);
    assert!(result.attempts[0].sent_request.is_none());
    assert!(result.attempts[0].request_document.is_none());
    let mut absent = selector();
    absent.round = Some(99);
    assert_eq!(
        query(&source, &absent).await.unwrap().status,
        AuditStatus::Missing
    );
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("not retained")
    );
}

#[tokio::test]
async fn query_context_delta_replays_selected_parent_and_keeps_metadata_separate() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let wire = |answer: &str| {
        json!({
            "system": (0..20).map(|i| format!("frozen-system-{i}")).collect::<Vec<_>>(),
            "messages": [{"role":"user","content":answer}],
            "tools": [{"name":"historical"}]
        })
        .to_string()
    };
    let first = recorder.effective(effective("first", None)).await.unwrap();
    let first_wire = wire("one");
    send(&mut recorder, "first", &first_wire).await;
    let unrelated = recorder
        .effective(effective("unrelated", Some(first.clone())))
        .await
        .unwrap();
    send(&mut recorder, "unrelated", &wire("unrelated-branch")).await;
    let selected = recorder
        .effective(effective("selected", Some(first.clone())))
        .await
        .unwrap();
    let selected_wire = wire("two");
    send(&mut recorder, "selected", &selected_wire).await;
    let result = query(&source, &selector()).await.unwrap();
    let initial = &result.attempts[0];
    assert!(initial.base_request.is_none());
    assert_eq!(initial.baseline.as_deref(), Some(""));
    assert!(initial.delta.as_deref().unwrap().starts_with("--- empty\n"));
    let attempt = result
        .attempts
        .iter()
        .find(|a| a.request_hash == selected)
        .unwrap();
    assert_eq!(attempt.base_request.as_ref(), Some(&first));
    assert_ne!(attempt.base_request.as_ref(), Some(&unrelated));
    assert_eq!(
        attempt.sent_request.as_deref(),
        Some(selected_wire.as_str())
    );
    let delta = attempt.delta.as_deref().unwrap();
    assert!(delta.contains("-      \"content\": \"one\"\n+      \"content\": \"two\"\n"));
    assert!(!delta.contains("frozen-system-0"));
    assert!(!delta.contains("unrelated-branch"));
    assert!(!delta.contains("effective-only-secret"));
    assert!(!delta.contains("base_request"));
    assert_eq!(
        super::diff::replay_patch(attempt.baseline.as_deref().unwrap(), delta),
        attempt.request_document.as_deref().unwrap()
    );
    assert_eq!(
        super::diff::replay_patch("", initial.delta.as_deref().unwrap()),
        initial.request_document.as_deref().unwrap()
    );
    recorder.flush().await.unwrap();
    let reread = query(&source, &selector()).await.unwrap();
    assert_eq!(
        serde_json::to_value(&reread).unwrap(),
        serde_json::to_value(&result).unwrap()
    );
}

#[tokio::test]
async fn query_initial_diff_never_borrows_unrelated_epoch_scope_or_missing_parent() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let first = recorder.effective(effective("first", None)).await.unwrap();
    send(&mut recorder, "first", "{\"before\":true}").await;
    let mut old_epoch = effective("old-epoch", Some(first.clone()));
    old_epoch.epoch = 3;
    recorder.effective(old_epoch).await.unwrap();
    send(&mut recorder, "old-epoch", "{\"after\":true}").await;
    let mut foreign = effective("foreign", Some(first.clone()));
    foreign.subagent = Some("other".into());
    recorder.effective(foreign).await.unwrap();
    send(&mut recorder, "foreign", "{\"after\":true}").await;
    let missing = recorder
        .effective(effective("missing", None))
        .await
        .unwrap();
    recorder
        .effective(effective("missing-child", Some(missing)))
        .await
        .unwrap();
    send(&mut recorder, "missing-child", "{\"after\":true}").await;
    recorder.effective(effective("root", None)).await.unwrap();
    send(&mut recorder, "root", "{\"after\":true}").await;
    for (epoch, subagent) in [(2, None), (3, None), (2, Some("other".to_owned()))] {
        let mut selected = selector();
        selected.epoch = epoch;
        selected.subagent = subagent;
        for attempt in query(&source, &selected).await.unwrap().attempts {
            if attempt.sent_request.is_none() {
                continue;
            }
            assert!(attempt.base_request.is_none());
            assert_eq!(attempt.baseline.as_deref(), Some(""));
            assert!(attempt.delta.as_deref().unwrap().starts_with("--- empty\n"));
            assert_eq!(
                super::diff::replay_patch("", attempt.delta.as_deref().unwrap()),
                attempt.request_document.as_deref().unwrap()
            );
        }
    }
}

#[tokio::test]
async fn durable_observer_can_read_the_announced_commit() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let observations = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let captured = observations.clone();
    recorder.observer = Some(std::sync::Arc::new(move |commit| {
        captured.lock().unwrap().push(commit);
    }));
    recorder
        .effective(effective("observed", None))
        .await
        .unwrap();
    let rev1 = source.revision().await.unwrap().unwrap();
    send(&mut recorder, "observed", "{\"messages\":[]}").await;
    let rev2 = source.revision().await.unwrap().unwrap();
    let observed = observations.lock().unwrap();
    assert_eq!(observed.len(), 2);
    assert_eq!(observed[0].sequence, rev1);
    assert_eq!(observed[1].sequence, rev2);
    assert_eq!(observed[0].kind, "effective");
    assert_eq!(observed[1].kind, "sent");
    assert_eq!(observed[0].request_hash, observed[1].request_hash);
}

#[tokio::test]
async fn internal_listing_is_epoch_scoped_bounded_summary_with_exact_lazy_lookup() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let main = recorder.effective(effective("main", None)).await.unwrap();
    send(&mut recorder, "main", r#"{"messages":[]}"#).await;
    let mut helper = effective("rename", None);
    helper.subagent = Some("rename".into());
    helper.turn = None;
    helper.round = None;
    let id = recorder.effective(helper).await.unwrap();
    send(
        &mut recorder,
        "rename",
        r#"{"messages":[{"role":"user","content":"private-helper-input"}]}"#,
    )
    .await;
    recorder.publish(json!({"event":"round_completed","call_id":"rename","payload":{"status":200,"response":{"content":"new name"}},"usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}})).await.unwrap();
    let mut q = selector();
    q.turn = None;
    q.round = None;
    let listing = query_internal(&source, &q).await.unwrap();
    assert_eq!(listing.attempts.len(), 1);
    assert_eq!(listing.attempts[0].request_hash, id);
    assert!(listing.attempts[0].sent_request.is_none());
    assert_eq!(
        listing.attempts[0].response.as_ref().unwrap()["content"],
        "new name"
    );
    assert_eq!(listing.attempts[0].token_delta["input_tokens"], 4);
    q.subagent = Some("rename".into());
    q.call_id = Some("rename".into());
    let detail = query(&source, &q).await.unwrap();
    assert!(
        detail.attempts[0]
            .sent_request
            .as_ref()
            .unwrap()
            .contains("private-helper-input")
    );
    q.history_head = Some(main);
    assert!(
        query_internal(&source, &q)
            .await
            .unwrap()
            .attempts
            .is_empty()
    );
}

#[tokio::test]
async fn internal_response_summary_omits_oversized_body_but_exact_detail_retains_it() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let mut e = effective("large", None);
    e.subagent = Some("rename".into());
    e.turn = None;
    e.round = None;
    recorder.effective(e).await.unwrap();
    send(&mut recorder, "large", r#"{"messages":[]}"#).await;
    recorder.publish(json!({"event":"round_completed","call_id":"large","outcome":"accepted","payload":{"response":{"content":"x".repeat(9000)}}})).await.unwrap();
    let mut q = selector();
    q.turn = None;
    q.round = None;
    let list = query_internal(&source, &q).await.unwrap();
    assert!(list.attempts[0].response_omitted);
    assert!(list.attempts[0].response.is_none());
    q.subagent = Some("rename".into());
    q.call_id = Some("large".into());
    let detail = query(&source, &q).await.unwrap();
    assert!(!detail.attempts[0].response_omitted);
    assert_eq!(
        detail.attempts[0].response.as_ref().unwrap()["content"]
            .as_str()
            .unwrap()
            .len(),
        9000
    );
}
