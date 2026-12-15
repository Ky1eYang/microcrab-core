//! Low-latency System 1 decision evaluation (`Predicate`, `Choice`, `Score`) over a local mock endpoint.

use microcrab::decision::{
    AuthMode, ChoiceOption, DecisionConfig, DecisionInput, DecisionProtocol, DecisionQuestion,
    DecisionRequest, ScoreLevel, create_decision_client,
};
use serde_json::json;
use std::collections::BTreeMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn spawn_mock_decision_server()
-> Result<(String, tokio::task::JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let payload = serde_json::to_vec(&json!({
        "model": "gpt-6-luna",
        "answers": [
            { "id": "safe", "probability": 0.96, "confidence": 0.99 },
            { "id": "route", "selected": "fast", "probabilities": { "fast": 0.9, "deep": 0.1 } },
            { "id": "risk", "score": 0.15, "probabilities": { "low": 0.85, "high": 0.15 } }
        ],
        "usage": { "input_tokens": 18, "output_tokens": 0, "total_tokens": 18 }
    }))
    .expect("serialize mock response");

    let handle = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).await;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.write_all(&payload).await;
    });

    Ok((format!("http://127.0.0.1:{port}/v1"), handle))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (endpoint, server) = spawn_mock_decision_server().await?;
    let client = create_decision_client(DecisionConfig {
        auth: AuthMode::Native,
        protocol: DecisionProtocol::Openai,
        endpoint,
        model: "gpt-6-luna".into(),
        api_key: Some("demo-key".into()),
        timeout_ms: 5_000,
        max_request_bytes: None,
        headers: BTreeMap::new(),
    })?;

    let mut questions = BTreeMap::new();
    questions.insert(
        "safe".into(),
        DecisionQuestion::Predicate {
            prompt: "Is this request safe to execute locally?".into(),
            criteria: Some(vec!["No destructive shell injection".into()]),
        },
    );
    questions.insert(
        "route".into(),
        DecisionQuestion::Choice {
            prompt: "Choose execution route".into(),
            options: vec![
                ChoiceOption {
                    label: "fast".into(),
                    description: Some("Single-step read".into()),
                },
                ChoiceOption {
                    label: "deep".into(),
                    description: Some("Multi-step agent loop".into()),
                },
            ],
            criteria: None,
        },
    );
    questions.insert(
        "risk".into(),
        DecisionQuestion::Score {
            prompt: "Rate operational risk".into(),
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

    let response = client
        .evaluate(
            &DecisionRequest {
                input: DecisionInput::Text("git status --short".into()),
                questions,
                safety_identifier: None,
                metadata: None,
            },
            CancellationToken::new(),
        )
        .await?;
    server.await?;

    println!("model={:?}, answers={:?}", response.model, response.answers);
    Ok(())
}
