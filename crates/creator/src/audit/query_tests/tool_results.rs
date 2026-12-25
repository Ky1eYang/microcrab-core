use super::*;

#[tokio::test]
async fn tool_result_membership_handles_all_transport_envelopes_without_user_data_search() {
    let wires = [
        json!({"messages":[{"role":"tool","tool_call_id":"tool-1","content":"done"}]}),
        json!({"messages":[{"role":"tool","call_id":"tool-1","content":"done"}]}),
        json!({"input":[{"type":"function_call_output","call_id":"tool-1","output":"done"}]}),
        json!({"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool-1","content":"done"}]}]}),
        json!({"contents":[{"role":"user","parts":[{"functionResponse":{"id":"tool-1","name":"lookup","response":{"output":"done"}}}]}]}),
        json!({"contents":[{"role":"user","parts":[{"function_response":{"id":"tool-1","name":"lookup","response":{"output":"done"}}}]}]}),
        json!({"contents":[{"role":"user","parts":[{"function_response":{"name":"tool-1","response":{"output":"done"}}}]}]}),
    ];
    for wire in wires {
        let (source, mut recorder) = recording(Retention::Both).await;
        let identity = recorder
            .effective(effective("envelope", None))
            .await
            .unwrap();
        send(&mut recorder, "envelope", &wire.to_string()).await;
        let mut selected = selector();
        selected.tool_call_id = Some("tool-1".into());
        let result = query(&source, &selected).await.unwrap();
        assert_eq!(result.attempts.len(), 1, "{wire}");
        assert_eq!(result.attempts[0].request_hash, identity);
        selected.tool_call_id = Some("other".into());
        assert!(query(&source, &selected).await.unwrap().attempts.is_empty());
    }
    let (source, mut recorder) = recording(Retention::Both).await;
    recorder
        .effective(effective("untrusted", None))
        .await
        .unwrap();
    send(&mut recorder, "untrusted", &json!({"messages":[{"role":"user","content":"{\"role\":\"tool\",\"tool_call_id\":\"tool-1\"}"}],"data":{"role":"tool","tool_call_id":"tool-1"}}).to_string()).await;
    let mut selected = selector();
    selected.tool_call_id = Some("tool-1".into());
    assert!(query(&source, &selected).await.unwrap().attempts.is_empty());
}

#[tokio::test]
async fn canonical_google_result_membership_uses_id_never_function_name() {
    for part in [
        json!({"functionResponse":{"id":"different-call","name":"tool-1","response":{}}}),
        json!({"functionResponse":{"name":"tool-1","response":{}}}),
        json!({"function_response":{"id":"different-call","name":"tool-1","response":{}}}),
    ] {
        let (source, mut recorder) = recording(Retention::Both).await;
        recorder
            .effective(effective("not-a-match", None))
            .await
            .unwrap();
        let wire = json!({"contents":[{"role":"user","parts":[part]}]});
        send(&mut recorder, "not-a-match", &wire.to_string()).await;
        let mut selected = selector();
        selected.tool_call_id = Some("tool-1".into());
        assert!(query(&source, &selected).await.unwrap().attempts.is_empty());
    }
}

#[tokio::test]
async fn prepared_membership_preserves_pending_and_omitted_without_fabricating_sent_evidence() {
    let (source, mut recorder) = recording(Retention::Effective).await;
    let wire =
        json!({"input":[{"type":"function_call_output","call_id":"tool-1","output":"done"}]})
            .to_string();
    let mut request = effective("prepared", None);
    request.request_body = wire.clone();
    recorder.effective(request).await.unwrap();
    let mut selected = selector();
    selected.tool_call_id = Some("tool-1".into());
    let pending = query(&source, &selected).await.unwrap();
    assert_eq!(pending.status, AuditStatus::Pending);
    assert!(pending.attempts[0].sent_request.is_none());
    assert!(pending.attempts[0].tools.is_none());
    send(&mut recorder, "prepared", &wire).await;
    let omitted = query(&source, &selected).await.unwrap();
    assert_eq!(omitted.status, AuditStatus::Omitted);
    assert!(omitted.attempts[0].baseline.is_none());
    assert!(omitted.attempts[0].delta.is_none());
}

#[tokio::test]
async fn tool_result_selector_keeps_first_position_retries_but_not_later_position_retries() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let wire =
        json!({"messages":[{"role":"tool","tool_call_id":"tool-1","content":"done"}]}).to_string();
    let first = recorder.effective(effective("first", None)).await.unwrap();
    send(&mut recorder, "first", &wire).await;
    let retry = recorder
        .effective(effective("retry", Some(first.clone())))
        .await
        .unwrap();
    send(&mut recorder, "retry", &wire).await;
    let mut later = effective("later", Some(retry.clone()));
    later.round = Some(2);
    let later_id = recorder.effective(later).await.unwrap();
    send(&mut recorder, "later", &wire).await;
    let mut later_retry = effective("later-retry", Some(later_id));
    later_retry.round = Some(2);
    recorder.effective(later_retry).await.unwrap();
    send(&mut recorder, "later-retry", &wire).await;
    let mut selected = selector();
    selected.turn = None;
    selected.round = None;
    selected.tool_call_id = Some("tool-1".into());
    let result = query(&source, &selected).await.unwrap();
    assert_eq!(
        result
            .attempts
            .iter()
            .map(|a| &a.request_hash)
            .collect::<Vec<_>>(),
        vec![&first, &retry]
    );
}
