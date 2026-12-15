use crate::{
    AuthMode, ChoiceOption, DecisionAnswer, DecisionConfig, DecisionError, DecisionInput,
    DecisionMessage, DecisionProtocol, DecisionQuestion, DecisionRequest, ScoreLevel,
    create_decision_client,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
struct CapturedRequest {
    method_path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

async fn spawn_mock_server(
    status: u16,
    response_body: Value,
    delay_ms: u64,
) -> (
    String,
    Arc<Mutex<Option<CapturedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured);
    let body_bytes = serde_json::to_vec(&response_body).unwrap();

    let handle = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        loop {
            let n = stream.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
            }
            if let Some(end) = header_end {
                let header_text = String::from_utf8_lossy(&buf[..end]);
                let content_len = header_text
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if buf.len() >= end + content_len {
                    let method_path = header_text.lines().next().unwrap_or("").to_owned();
                    let mut headers = BTreeMap::new();
                    for line in header_text.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let body =
                        serde_json::from_slice(&buf[end..end + content_len]).unwrap_or(Value::Null);
                    *captured_clone.lock().unwrap() = Some(CapturedRequest {
                        method_path,
                        headers,
                        body,
                    });
                    break;
                }
            }
        }
        if delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        let resp = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(&body_bytes).await;
    });

    (
        format!("http://127.0.0.1:{}/v1", addr.port()),
        captured,
        handle,
    )
}

fn sample_request() -> DecisionRequest {
    let mut questions = BTreeMap::new();
    questions.insert(
        "safe".into(),
        DecisionQuestion::Predicate {
            prompt: "Is this request safe?".into(),
            criteria: Some(vec!["No shell injection".into()]),
        },
    );
    questions.insert(
        "route".into(),
        DecisionQuestion::Choice {
            prompt: "Select route".into(),
            options: vec![
                ChoiceOption {
                    label: "fast".into(),
                    description: Some("Use System 1".into()),
                },
                ChoiceOption {
                    label: "deep".into(),
                    description: None,
                },
            ],
            criteria: None,
        },
    );
    questions.insert(
        "risk".into(),
        DecisionQuestion::Score {
            prompt: "Rate risk".into(),
            levels: vec![
                ScoreLevel {
                    label: "low".into(),
                    value: 0.0,
                    description: None,
                },
                ScoreLevel {
                    label: "high".into(),
                    value: 1.0,
                    description: None,
                },
            ],
            criteria: None,
        },
    );
    DecisionRequest {
        input: DecisionInput::Messages(vec![DecisionMessage {
            role: "user".into(),
            content: "List files".into(),
        }]),
        questions,
        safety_identifier: Some("sid-1".into()),
        metadata: None,
    }
}

fn base_config(protocol: DecisionProtocol, endpoint: String) -> DecisionConfig {
    let mut headers = BTreeMap::new();
    headers.insert("X-Trace-Id".into(), "trace-123".into());
    DecisionConfig {
        auth: AuthMode::Native,
        protocol,
        endpoint,
        model: "decision-model-1".into(),
        api_key: Some("secret-key".into()),
        timeout_ms: 5_000,
        max_request_bytes: None,
        headers,
    }
}

#[tokio::test]
async fn openai_decisions_round_trip_encodes_array_and_bearer_auth() {
    let (endpoint, captured, server) = spawn_mock_server(
        200,
        json!({
            "model": "gpt-6-luna",
            "answers": [
                { "id": "safe", "probability": 0.94, "confidence": 0.99 },
                { "id": "route", "selected": "fast", "probabilities": { "fast": 0.85, "deep": 0.15 } },
                { "id": "risk", "score": 0.12, "probabilities": { "low": 0.88, "high": 0.12 } }
            ],
            "usage": { "input_tokens": 25, "output_tokens": 0, "total_tokens": 25 }
        }),
        0,
    )
    .await;

    let client = create_decision_client(base_config(DecisionProtocol::Openai, endpoint)).unwrap();
    let resp = client
        .evaluate(&sample_request(), CancellationToken::new())
        .await
        .unwrap();
    server.await.unwrap();

    let cap = captured.lock().unwrap().take().unwrap();
    assert!(cap.method_path.starts_with("POST /v1/decisions "));
    assert_eq!(
        cap.headers.get("authorization").map(String::as_str),
        Some("Bearer secret-key")
    );
    assert_eq!(
        cap.headers.get("x-trace-id").map(String::as_str),
        Some("trace-123")
    );
    assert!(cap.body["questions"].is_array());
    assert_eq!(resp.model.as_deref(), Some("gpt-6-luna"));
    assert!(matches!(
        resp.answers.get("safe"),
        Some(DecisionAnswer::Predicate { probability, .. }) if (*probability - 0.94).abs() < 1e-9
    ));
    assert!(matches!(
        resp.answers.get("route"),
        Some(DecisionAnswer::Choice { selected, .. }) if selected == "fast"
    ));
    assert_eq!(resp.usage.unwrap().total_tokens, Some(25));
}

#[tokio::test]
async fn google_decisions_round_trip_uses_x_goog_api_key_and_noul_map() {
    let (endpoint, captured, server) = spawn_mock_server(
        200,
        json!({
            "model": "gemini-decision-1",
            "answers": {
                "safe": { "probability": 0.91 },
                "route": { "value": "deep", "probabilities": { "fast": 0.2, "deep": 0.8 } },
                "risk": { "expected_score": 0.35, "probabilities": { "low": 0.65, "high": 0.35 } }
            }
        }),
        0,
    )
    .await;

    let client = create_decision_client(base_config(DecisionProtocol::Google, endpoint)).unwrap();
    let resp = client
        .evaluate(&sample_request(), CancellationToken::new())
        .await
        .unwrap();
    server.await.unwrap();

    let cap = captured.lock().unwrap().take().unwrap();
    assert!(cap.method_path.starts_with("POST /v1/decisions "));
    assert_eq!(
        cap.headers.get("x-goog-api-key").map(String::as_str),
        Some("secret-key")
    );
    assert_eq!(cap.body["questions"]["safe"]["type"], json!("noul"));
    assert!(matches!(
        resp.answers.get("route"),
        Some(DecisionAnswer::Choice { selected, .. }) if selected == "deep"
    ));
    assert!(matches!(
        resp.answers.get("risk"),
        Some(DecisionAnswer::Score { score, .. }) if (*score - 0.35).abs() < 1e-9
    ));
}

#[tokio::test]
async fn systemone_tolerates_vllm_results_map_and_preserves_refusals_and_errors() {
    let (endpoint, captured, server) = spawn_mock_server(
        200,
        json!({
            "results": {
                "safe": { "status": "refused", "reason": "policy check triggered" },
                "route": { "error": { "code": "eval_err", "message": "timeout" } },
                "risk": { "score": 0.75 }
            }
        }),
        0,
    )
    .await;

    let mut req = sample_request();
    req.input = DecisionInput::Json(json!({ "action": "shell", "cmd": "ls" }));
    let client =
        create_decision_client(base_config(DecisionProtocol::SystemOne, endpoint)).unwrap();
    let resp = client
        .evaluate(&req, CancellationToken::new())
        .await
        .unwrap();
    server.await.unwrap();

    let cap = captured.lock().unwrap().take().unwrap();
    assert!(cap.method_path.starts_with("POST /v1/systemone "));
    assert_eq!(cap.body["state"]["cmd"], json!("ls"));
    assert!(matches!(
        resp.answers.get("safe"),
        Some(DecisionAnswer::Refused { reason }) if reason == "policy check triggered"
    ));
    assert!(matches!(
        resp.answers.get("route"),
        Some(DecisionAnswer::Error { code: Some(c), .. }) if c == "eval_err"
    ));
}

#[tokio::test]
async fn validation_rejects_out_of_range_probabilities_unknown_choices_and_missing_answers() {
    for bad_body in [
        json!({
            "answers": {
                "safe": { "probability": 1.2 },
                "route": { "selected": "fast" },
                "risk": { "score": 0.1 }
            }
        }),
        json!({
            "answers": {
                "safe": { "probability": 0.5 },
                "route": { "selected": "invalid-choice" },
                "risk": { "score": 0.1 }
            }
        }),
        json!({
            "answers": {
                "safe": { "probability": 0.5 }
            }
        }),
        // Unknown label inside Choice.probabilities
        json!({
            "answers": {
                "safe": { "probability": 0.5 },
                "route": { "selected": "fast", "probabilities": { "fast": 0.5, "hallucinated": 0.5 } },
                "risk": { "score": 0.1 }
            }
        }),
        // Non-simplex Choice.probabilities (sum = 1.8)
        json!({
            "answers": {
                "safe": { "probability": 0.5 },
                "route": { "selected": "fast", "probabilities": { "fast": 0.9, "deep": 0.9 } },
                "risk": { "score": 0.1 }
            }
        }),
        // Unknown label inside Score.probabilities
        json!({
            "answers": {
                "safe": { "probability": 0.5 },
                "route": { "selected": "fast", "probabilities": { "fast": 0.8, "deep": 0.2 } },
                "risk": { "score": 0.5, "probabilities": { "medium": 1.0 } }
            }
        }),
        // Non-simplex Score.probabilities (sum = 0.2)
        json!({
            "answers": {
                "safe": { "probability": 0.5 },
                "route": { "selected": "fast", "probabilities": { "fast": 0.8, "deep": 0.2 } },
                "risk": { "score": 0.5, "probabilities": { "low": 0.1, "high": 0.1 } }
            }
        }),
        // Score outside rubric [0.0, 1.0] bounds
        json!({
            "answers": {
                "safe": { "probability": 0.5 },
                "route": { "selected": "fast", "probabilities": { "fast": 0.8, "deep": 0.2 } },
                "risk": { "score": 1.5, "probabilities": { "low": 0.2, "high": 0.8 } }
            }
        }),
        // Unexpected question ID in response map
        json!({
            "answers": {
                "safe": { "probability": 0.5 },
                "route": { "selected": "fast", "probabilities": { "fast": 0.8, "deep": 0.2 } },
                "risk": { "score": 0.1, "probabilities": { "low": 0.9, "high": 0.1 } },
                "extra": { "probability": 0.1 }
            }
        }),
    ] {
        let (endpoint, _, server) = spawn_mock_server(200, bad_body, 0).await;
        let client =
            create_decision_client(base_config(DecisionProtocol::Google, endpoint)).unwrap();
        let err = client
            .evaluate(&sample_request(), CancellationToken::new())
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(matches!(err, DecisionError::Protocol(_)), "got {err:?}");
    }

    // Empty/whitespace API credential rejected
    let mut empty_key_cfg = base_config(
        DecisionProtocol::Openai,
        "https://example.invalid/v1".into(),
    );
    empty_key_cfg.api_key = Some("   ".into());
    assert!(matches!(
        create_decision_client(empty_key_cfg),
        Err(DecisionError::Config(_))
    ));

    // Top-level refusal sanitized and typed as DecisionError::Refusal
    let (endpoint, _, server) = spawn_mock_server(
        200,
        json!({ "refusal": "unsafe input Authorization: Bearer topsecret123" }),
        0,
    )
    .await;
    let client =
        create_decision_client(base_config(DecisionProtocol::SystemOne, endpoint)).unwrap();
    let err = client
        .evaluate(&sample_request(), CancellationToken::new())
        .await
        .unwrap_err();
    server.await.unwrap();
    assert!(matches!(err, DecisionError::Refusal(_)), "got {err:?}");
    let rendered = err.to_string();
    assert!(!rendered.contains("topsecret123"), "rendered={rendered}");
    assert!(rendered.contains("[redacted]"), "rendered={rendered}");
}

#[tokio::test]
async fn request_budget_ssrf_http_error_and_cancellation_are_enforced() {
    // SSRF non-local HTTP rejected
    let bad_cfg = base_config(DecisionProtocol::Openai, "http://example.com/v1".into());
    assert!(matches!(
        create_decision_client(bad_cfg),
        Err(DecisionError::Config(_))
    ));

    // Request byte budget enforced before sending
    let mut small_cfg = base_config(
        DecisionProtocol::Openai,
        "https://example.invalid/v1".into(),
    );
    small_cfg.max_request_bytes = Some(16);
    let client = create_decision_client(small_cfg).unwrap();
    assert!(matches!(
        client
            .evaluate(&sample_request(), CancellationToken::new())
            .await,
        Err(DecisionError::RequestTooLarge { .. })
    ));

    // HTTP 429 mapped to HttpStatus
    let (endpoint, _, server) = spawn_mock_server(429, json!({"error": "rate limited"}), 0).await;
    let client = create_decision_client(base_config(DecisionProtocol::Openai, endpoint)).unwrap();
    assert!(matches!(
        client
            .evaluate(&sample_request(), CancellationToken::new())
            .await,
        Err(DecisionError::HttpStatus { status: 429, .. })
    ));
    server.await.unwrap();

    // Cancellation stops in-flight call
    let (endpoint, _, server) = spawn_mock_server(200, json!({}), 2_000).await;
    let client = create_decision_client(base_config(DecisionProtocol::Openai, endpoint)).unwrap();
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        cancel_trigger.cancel();
    });
    assert!(matches!(
        client.evaluate(&sample_request(), cancel).await,
        Err(DecisionError::Cancelled)
    ));
    server.abort();
}
