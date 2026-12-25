use super::*;

async fn completed(recorder: &mut Recorder, call: &str, outcome: &str, usage: Value) {
    send(recorder, call, "identical request body").await;
    recorder
        .publish(json!({"event":"round_completed","call_id":call,"outcome":outcome,"usage":usage}))
        .await
        .unwrap();
}

#[tokio::test]
async fn whole_turn_metadata_keeps_first_transmitted_retry_and_more_than_one_page_of_rounds() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let first = recorder
        .effective(effective("failed-first", None))
        .await
        .unwrap();
    completed(
        &mut recorder,
        "failed-first",
        "rejected",
        json!({"input_tokens":11,"output_tokens":999}),
    )
    .await;
    let mut head = first.clone();
    for round in 1..=300 {
        let call = format!("accepted-{round}");
        let mut request = effective(&call, Some(head));
        request.round = Some(round);
        head = recorder.effective(request).await.unwrap();
        completed(
            &mut recorder,
            &call,
            "accepted",
            json!({"input_tokens":round+100,"output_tokens":round}),
        )
        .await;
    }
    let mut helper = effective("helper", Some(head.clone()));
    helper.subagent = Some("rename".into());
    recorder.effective(helper).await.unwrap();
    completed(
        &mut recorder,
        "helper",
        "accepted",
        json!({"output_tokens":999}),
    )
    .await;
    recorder
        .effective(effective("unselected", Some(first.clone())))
        .await
        .unwrap();
    completed(
        &mut recorder,
        "unselected",
        "accepted",
        json!({"output_tokens":999}),
    )
    .await;
    let result = query_selected_turn_metadata(&source, &head, &[(2, 3)])
        .await
        .unwrap();
    assert!(result.selected_ancestry_complete);
    assert!(result.selected_identities_complete);
    assert_eq!(result.attempts.len(), 301);
    assert_eq!(result.attempts[0].request_hash, first);
    assert_eq!(result.attempts[0].outcome.as_ref().unwrap(), "rejected");
    assert!(
        result
            .attempts
            .iter()
            .all(|attempt| attempt.sent_request.is_none()
                && attempt.response.is_none()
                && attempt.request_document.is_none())
    );
    assert!(result.attempts[0].transmitted_sequence < result.attempts[1].transmitted_sequence);
    assert!(
        query_selected_turn_metadata(&source, &head, &[(99, 99)])
            .await
            .unwrap()
            .attempts
            .is_empty()
    );
    assert!(
        query_selected_turn_metadata(&source, &head, &vec![(2, 3); 130])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn missing_selected_parent_is_explicitly_incomplete_and_reused_calls_are_ambiguous() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let head = recorder
        .effective(effective("known-suffix", Some("a".repeat(64))))
        .await
        .unwrap();
    completed(
        &mut recorder,
        "known-suffix",
        "accepted",
        json!({"input_tokens":10,"output_tokens":5}),
    )
    .await;
    let result = query_selected_turn_metadata(&source, &head, &[(2, 3)])
        .await
        .unwrap();
    assert!(!result.selected_ancestry_complete);
    assert_eq!(result.attempts.len(), 1);
    let head = recorder
        .effective(effective("known-suffix", Some(head)))
        .await
        .unwrap();
    completed(
        &mut recorder,
        "known-suffix",
        "accepted",
        json!({"input_tokens":20,"output_tokens":7}),
    )
    .await;
    let result = query_selected_turn_metadata(&source, &head, &[(2, 3)])
        .await
        .unwrap();
    assert!(!result.selected_identities_complete);
}

#[tokio::test]
async fn incomplete_transmission_and_contradictory_terminal_usage_are_not_complete_evidence() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let head = recorder
        .effective(effective("not-transmitted", None))
        .await
        .unwrap();
    recorder.publish(json!({"event":"round_completed","call_id":"not-transmitted","outcome":"accepted","usage":{"input_tokens":10,"output_tokens":3}})).await.unwrap();
    let result = query_selected_turn_metadata(&source, &head, &[(2, 3)])
        .await
        .unwrap();
    assert!(!result.selected_identities_complete);
    let head = recorder
        .effective(effective("contradictory", None))
        .await
        .unwrap();
    send(&mut recorder, "contradictory", "same body").await;
    recorder.publish(json!({"event":"round_completed","call_id":"contradictory","usage":{"output_tokens":3}})).await.unwrap();
    recorder.publish(json!({"event":"round_completed","call_id":"contradictory","outcome":"accepted","usage":{"output_tokens":8}})).await.unwrap();
    let result = query_selected_turn_metadata(&source, &head, &[(2, 3)])
        .await
        .unwrap();
    assert!(!result.selected_identities_complete);
}

#[tokio::test]
async fn transmission_order_is_retained_separately_from_preparation_order() {
    let (source, mut recorder) = recording(Retention::Both).await;
    let first = recorder
        .effective(effective("prepared-first", None))
        .await
        .unwrap();
    let head = recorder
        .effective(effective("transmitted-first", Some(first)))
        .await
        .unwrap();
    completed(
        &mut recorder,
        "transmitted-first",
        "rejected",
        json!({"input_tokens":17}),
    )
    .await;
    completed(
        &mut recorder,
        "prepared-first",
        "accepted",
        json!({"input_tokens":42,"output_tokens":3}),
    )
    .await;
    let result = query_selected_turn_metadata(&source, &head, &[(2, 3)])
        .await
        .unwrap();
    assert!(result.attempts[0].sequence < result.attempts[1].sequence);
    assert!(result.attempts[1].transmitted_sequence < result.attempts[0].transmitted_sequence);
}

#[tokio::test]
async fn token_deltas_keep_unknown_fields_and_signed_decreases() {
    let current =
        json!({"input_tokens":10,"output_tokens":8,"cache_read_tokens":null,"total_tokens":18});
    let base = json!({"input_tokens":15,"output_tokens":2,"cache_read_tokens":3,"total_tokens":17});
    let delta = query::token_delta(Some(&current), Some(&base));
    assert_eq!(delta["input_tokens"], -5);
    assert_eq!(delta["output_tokens"], 6);
    assert_eq!(delta["total_tokens"], 1);
    assert!(delta["cache_read_tokens"].is_null());
}
