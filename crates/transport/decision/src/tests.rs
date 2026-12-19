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

#[test]
fn p1_native_choice_rejects_ambiguous_or_extended_approvals() {
    let duplicate = br#"{"answers":{"action_review":{"choice":"deny","choice":"allow_once"}}}"#;
    assert!(matches!(
        crate::generated::decode_json(duplicate),
        Err(DecisionError::Protocol(_))
    ));
    let mut request = sample_request();
    request.questions = BTreeMap::from([(
        "action_review".into(),
        DecisionQuestion::Choice {
            prompt: "Review one invocation".into(),
            options: ["allow_once", "deny_unexpected_mutation"]
                .map(|label| ChoiceOption {
                    label: label.into(),
                    description: None,
                })
                .into(),
            criteria: None,
        },
    )]);
    let config = |protocol| base_config(protocol, "http://127.0.0.1:1/v1".into());
    let system = crate::SystemOneDecisionClient::new(config(DecisionProtocol::SystemOne)).unwrap();
    let google = crate::GoogleDecisionClient::new(config(DecisionProtocol::Google)).unwrap();
    let openai = crate::OpenAiDecisionClient::new(config(DecisionProtocol::Openai)).unwrap();
    let decode = |mut answer: Value| {
        let map = json!({"answers": {"action_review": answer}});
        answer["name"] = json!("action_review");
        let array = json!({"answers": [answer]});
        [
            system.decode_response(&request, &map),
            google.decode_response(&request, &map),
            openai.decode_response(&request, &array),
        ]
    };
    for field in ["choice", "selected", "value"] {
        for result in decode(json!({(field): "allow_once"})) {
            assert!(result.is_ok(), "{field}: {result:?}");
        }
    }
    let mut accepted = Vec::new();
    for (case, answer) in [
        (
            "conflict",
            json!({"choice":"allow_once", "selected":"deny_unexpected_mutation"}),
        ),
        (
            "grant",
            json!({"selected":"allow_once", "future_grant":true}),
        ),
        ("extra", json!({"value":"allow_once", "extra":"unexpected"})),
        (
            "wrong type",
            json!({"type":"predicate", "choice":"allow_once"}),
        ),
        ("wrong id", json!({"id":"other", "choice":"allow_once"})),
    ] {
        for (protocol, result) in ["systemone", "google", "openai"]
            .into_iter()
            .zip(decode(answer))
        {
            if result.is_ok() {
                accepted.push((protocol, case));
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted invalid approvals: {accepted:?}"
    );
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

#[test]
fn decision_protocol_names_aliases_and_endpoint_idempotence() {
    use std::str::FromStr;

    assert_eq!(
        DecisionProtocol::from_str("systemone").unwrap(),
        DecisionProtocol::SystemOne
    );
    assert_eq!(
        DecisionProtocol::from_str("system-one").unwrap(),
        DecisionProtocol::SystemOne
    );
    assert_eq!(
        DecisionProtocol::from_str("typesafe-decision").unwrap(),
        DecisionProtocol::SystemOne
    );
    assert_eq!(
        DecisionProtocol::from_str("typesafe-decisions").unwrap(),
        DecisionProtocol::SystemOne
    );
    assert_eq!(DecisionProtocol::SystemOne.as_str(), "systemone");

    assert_eq!(
        DecisionProtocol::from_str("openai-decision").unwrap(),
        DecisionProtocol::Openai
    );
    assert_eq!(
        DecisionProtocol::from_str("openai-decisions").unwrap(),
        DecisionProtocol::Openai
    );
    assert_eq!(DecisionProtocol::Openai.as_str(), "openai-decision");

    assert_eq!(
        DecisionProtocol::from_str("google-decision").unwrap(),
        DecisionProtocol::Google
    );
    assert_eq!(
        DecisionProtocol::from_str("google-decisions").unwrap(),
        DecisionProtocol::Google
    );
    assert_eq!(DecisionProtocol::Google.as_str(), "google-decision");

    for bare in ["openai", "google", "gemini", "unknown-proto"] {
        assert!(
            DecisionProtocol::from_str(bare).is_err(),
            "bare or unknown generate protocol `{bare}` must be rejected for native decision"
        );
    }

    let idempotent_cfg = base_config(
        DecisionProtocol::SystemOne,
        "https://opencode.ai/inference/systemone/v1/systemone".into(),
    );
    assert_eq!(
        idempotent_cfg.request_endpoint().unwrap().as_str(),
        "https://opencode.ai/inference/systemone/v1/systemone"
    );
}

#[tokio::test]
async fn upstream_openai_google_and_systemone_wire_schemas_and_refusals() {
    // OpenAI upstream `/v1/decisions`: `name` + `instructions` + `choices`/`levels`, `type: "refusal"`, array probabilities
    {
        let (endpoint, captured, server) = spawn_mock_server(
            200,
            json!({
                "model": "gpt-decision",
                "answers": [
                    { "name": "safe", "type": "refusal", "reason": "policy refusal" },
                    { "name": "route", "choice": "fast", "probabilities": [{"value": "fast", "probability": 0.9}, {"value": "deep", "probability": 0.1}] },
                    { "name": "risk", "score": 0.25 }
                ],
                "usage": { "input_tokens": 11, "output_tokens": 4, "total_tokens": 15 }
            }),
            0,
        )
        .await;
        let client =
            create_decision_client(base_config(DecisionProtocol::Openai, endpoint)).unwrap();
        let resp = client
            .evaluate(&sample_request(), CancellationToken::new())
            .await
            .unwrap();
        server.await.unwrap();
        let cap = captured.lock().unwrap().take().unwrap();
        let qs = cap.body["questions"].as_array().unwrap();
        assert!(
            qs.iter()
                .any(|q| q["name"] == "route" && q["instructions"] == "Select route")
        );
        assert!(qs.iter().any(|q| {
            q["name"] == "safe"
                && q["type"] == "predicate"
                && q["instructions"]
                    .as_str()
                    .unwrap()
                    .contains("No shell injection")
        }));
        assert!(matches!(
            resp.answers.get("safe"),
            Some(DecisionAnswer::Refused { reason }) if reason == "policy refusal"
        ));
        assert!(matches!(
            resp.answers.get("route"),
            Some(DecisionAnswer::Choice { selected, probabilities, .. })
                if selected == "fast" && (probabilities["fast"] - 0.9).abs() < 1e-9
        ));
    }

    // SystemOne & Google upstream map schema: `instructions` + `criteria` map/array + `noul`/`choice` + Google usage tokens
    {
        let (endpoint, captured, server) = spawn_mock_server(
            200,
            json!({
                "model": "jev-1.14",
                "answers": {
                    "safe": { "noul": 0.88 },
                    "route": { "choice": "fast" },
                    "risk": { "score": 0.15 }
                },
                "usage": { "total_input_tokens": 30, "total_output_tokens": 5, "total_cached_tokens": 10 }
            }),
            0,
        )
        .await;
        let client =
            create_decision_client(base_config(DecisionProtocol::Google, endpoint)).unwrap();
        let resp = client
            .evaluate(&sample_request(), CancellationToken::new())
            .await
            .unwrap();
        server.await.unwrap();
        let cap = captured.lock().unwrap().take().unwrap();
        assert_eq!(cap.body["questions"]["safe"]["type"], "noul");
        assert!(
            cap.body["questions"]["safe"]["instructions"]
                .as_str()
                .unwrap()
                .contains("No shell injection")
        );
        assert_eq!(
            cap.body["questions"]["route"]["criteria"]["fast"],
            "Use System 1"
        );
        assert!(cap.body["questions"]["route"]["criteria"]["deep"].is_null());
        assert!(cap.body["questions"]["risk"]["criteria"].is_array());
        assert!(matches!(
            resp.answers.get("safe"),
            Some(DecisionAnswer::Predicate { probability, .. }) if (*probability - 0.88).abs() < 1e-9
        ));
        let usage = resp.usage.unwrap();
        assert_eq!(usage.input_tokens, Some(30));
        assert_eq!(usage.output_tokens, Some(5));
        assert_eq!(usage.cached_tokens, Some(10));
    }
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

#[test]
fn generated_decision_codec_parity_strict_json_and_redaction() {
    use crate::DecisionBackendKind;
    use crate::generated::{
        GENERATED_DECISION_PROMPT_VERSION, GENERATED_DECISION_SYSTEM_PROMPT_V1,
        decode_generated_response, encode_generated_prompt,
    };

    assert!(GENERATED_DECISION_SYSTEM_PROMPT_V1.contains(GENERATED_DECISION_PROMPT_VERSION));

    let multi_questions = BTreeMap::from([
        (
            "pred".to_owned(),
            DecisionQuestion::Predicate {
                prompt: "Should continue?".into(),
                criteria: Some(vec!["tests pass".into()]),
            },
        ),
        (
            "choice".to_owned(),
            DecisionQuestion::Choice {
                prompt: "Select state".into(),
                options: vec![
                    ChoiceOption {
                        label: "ready".into(),
                        description: Some("All green".into()),
                    },
                    ChoiceOption {
                        label: "pending".into(),
                        description: None,
                    },
                ],
                criteria: None,
            },
        ),
        (
            "score".to_owned(),
            DecisionQuestion::Score {
                prompt: "Quality score".into(),
                levels: vec![
                    ScoreLevel {
                        label: "low".into(),
                        value: 0.0,
                        description: None,
                    },
                    ScoreLevel {
                        label: "high".into(),
                        value: 5.0,
                        description: None,
                    },
                ],
                criteria: Some(vec!["clarity".into()]),
            },
        ),
    ]);

    // Parity across Text, Messages, and Json inputs + prompt contains only input and questions.
    for input in [
        DecisionInput::Text("SECRET_PROMPT_TEXT".into()),
        DecisionInput::Messages(vec![DecisionMessage {
            role: "user".into(),
            content: "msg".into(),
        }]),
        DecisionInput::Json(json!({"step": 3, "ok": true})),
    ] {
        let req = DecisionRequest {
            input,
            questions: multi_questions.clone(),
            safety_identifier: None,
            metadata: None,
        };
        let prompt = encode_generated_prompt(&req).unwrap();
        let parsed: Value = serde_json::from_str(&prompt).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.len(), 2);
        assert!(obj.contains_key("input"));
        assert!(obj.contains_key("questions"));
        assert!(!prompt.contains("safety_identifier"));
        assert!(!prompt.contains("metadata"));
        assert!(!prompt.contains("noul"));

        let raw = json!({
            "answers": {
                "pred": { "type": "predicate", "probability": 0.85, "confidence": 0.9 },
                "choice": { "type": "choice", "selected": "pending", "probabilities": { "ready": 0.2, "pending": 0.8 } },
                "score": { "type": "score", "score": 3.5 }
            }
        })
        .to_string();
        let decoded = decode_generated_response(
            &req,
            &raw,
            Some("gen-model".into()),
            Some(crate::DecisionUsage {
                input_tokens: Some(40),
                output_tokens: Some(12),
                total_tokens: Some(52),
                cached_tokens: Some(8),
            }),
        )
        .unwrap();
        assert_eq!(decoded.backend, Some(DecisionBackendKind::Generated));
        assert_eq!(decoded.model.as_deref(), Some("gen-model"));
        assert_eq!(decoded.usage.as_ref().unwrap().total_tokens, Some(52));
        assert!(matches!(
            decoded.answers.get("pred"),
            Some(DecisionAnswer::Predicate { probability, .. }) if (*probability - 0.85).abs() < 1e-9
        ));
        assert!(matches!(
            decoded.answers.get("choice"),
            Some(DecisionAnswer::Choice { selected, .. }) if selected == "pending"
        ));
        assert!(matches!(
            decoded.answers.get("score"),
            Some(DecisionAnswer::Score { score, .. }) if (*score - 3.5).abs() < 1e-9
        ));
    }

    // Unsupported transport policies must be rejected before sending.
    let mut with_safety = DecisionRequest {
        input: DecisionInput::Text("ok".into()),
        questions: multi_questions.clone(),
        safety_identifier: Some("sid-secret".into()),
        metadata: None,
    };
    assert!(matches!(
        encode_generated_prompt(&with_safety),
        Err(DecisionError::Config(_))
    ));
    with_safety.safety_identifier = None;
    with_safety.metadata = Some(BTreeMap::from([("trace".into(), json!("priv"))]));
    assert!(matches!(
        encode_generated_prompt(&with_safety),
        Err(DecisionError::Config(_))
    ));

    let req = DecisionRequest {
        input: DecisionInput::Text("SENSITIVE_INPUT".into()),
        questions: multi_questions,
        safety_identifier: None,
        metadata: None,
    };

    // Explicit Refused & Error variants remain distinct from protocol errors.
    let refused_json = json!({
        "answers": {
            "pred": { "type": "refused", "reason": "policy boundary" },
            "choice": { "type": "error", "code": "eval_err", "message": "ambiguous options" },
            "score": { "type": "score", "score": 2.0 }
        }
    })
    .to_string();
    let refused_resp = decode_generated_response(&req, &refused_json, None, None).unwrap();
    assert!(matches!(
        refused_resp.answers.get("pred"),
        Some(DecisionAnswer::Refused { reason }) if reason == "policy boundary"
    ));
    assert!(matches!(
        refused_resp.answers.get("choice"),
        Some(DecisionAnswer::Error { code: Some(c), message }) if c == "eval_err" && message == "ambiguous options"
    ));

    // Adversarial strict decoding cases (no markdown stripping, no duplicate keys, no unknown fields, no extra prose).
    let adversarial = [
        "",
        "Sure! {\"answers\":{}}",
        "```json\n{\"answers\":{}}\n```",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}{\"extra\":true}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}},\"extra\":1}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}},\"answers\":{}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"pred\":{\"type\":\"predicate\",\"probability\":0.9},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\",\"probabilities\":{\"ready\":0.5,\"ready\":0.5}},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5,\"unknown_field\":1},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0},\"extra_q\":{\"type\":\"predicate\",\"probability\":0.1}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"}}}",
        "{\"answers\":{\"pred\":{\"type\":\"choice\",\"selected\":\"ready\"},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":1.2},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"unknown\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\",\"probabilities\":{\"ready\":0.4,\"pending\":0.4}},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":9.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"predicate\",\"probability\":0.5},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\",\"confidence\":1.5},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"refused\",\"reason\":\"   \"},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":{\"type\":\"error\",\"code\":\"\",\"message\":\"bad\"},\"choice\":{\"type\":\"choice\",\"selected\":\"ready\"},\"score\":{\"type\":\"score\",\"score\":1.0}}}",
        "{\"answers\":{\"pred\":\"SENSITIVE_RAW_ECHO\"",
    ];
    for bad in adversarial {
        let err = decode_generated_response(&req, bad, None, None).unwrap_err();
        let rendered = format!("{} | {:?}", err.diagnostic_reason(), err);
        assert!(
            !rendered.contains("SENSITIVE_RAW_ECHO") && !rendered.contains("SENSITIVE_INPUT"),
            "diagnostic leaked raw prompt/response for payload {bad:?}: {rendered}"
        );
    }
}
