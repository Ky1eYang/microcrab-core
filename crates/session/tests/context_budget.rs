//! Complete valid content delivery and exact retries before batch effects.
use microcrab_protocol::{Response, ToolCall, ToolDefinition, Usage};
use microcrab_session::context::Content;
use microcrab_session::runtime::execution::ToolOutput;
use microcrab_session::runtime::tool::{AllowTools, Tool, ToolContext};
use microcrab_session::runtime::{Runtime, ToolRegistration, journal::MemoryJournal};
use microcrab_session::{Auditor, Client, Error, LimitKind, Limits, Session};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio_util::sync::CancellationToken;
struct Counted(Arc<AtomicUsize>);
#[async_trait::async_trait]
impl Tool for Counted {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            attachment_types: Vec::new(),
            name: "counted".into(),
            description: "Count effects".into(),
            parameters: json!({"type":"object"}),
        }
    }
    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::text("done"))
    }
}
struct Model {
    count: usize,
    duplicate: bool,
    reject_first_request: bool,
    seen: Arc<Mutex<Vec<Value>>>,
}
#[async_trait::async_trait]
impl Client for Model {
    async fn complete(
        &self,
        content: &Content,
        _: &dyn Auditor,
        _: &dyn microcrab_auditor::VariableView,
        _: CancellationToken,
    ) -> Result<Response, microcrab_generate_transport::Error> {
        let mut seen = self.seen.lock().unwrap();
        seen.push(serde_json::to_value(content).unwrap());
        if self.reject_first_request && seen.len() == 1 {
            return Err(microcrab_generate_transport::Error::RequestTooLarge {
                required: 1001,
                budget: 1000,
                sent: false,
            });
        }
        let response = Response {
            provider_metadata: None,
            content: if self.duplicate && seen.len() == 1 {
                "invalid oversized response".repeat(10_000)
            } else {
                "answer".into()
            },
            tool_calls: if seen.len() == 1 {
                (0..self.count)
                    .map(|n| ToolCall {
                        provider_metadata: None,
                        id: if self.duplicate {
                            "duplicate".into()
                        } else {
                            format!("call-{n}")
                        },
                        name: "counted".into(),
                        arguments: json!({}),
                    })
                    .collect()
            } else {
                vec![]
            },
            usage: Usage::default(),
        };
        Ok(response)
    }
}
fn runtime(effects: Arc<AtomicUsize>) -> Runtime {
    Runtime::new(
        vec![ToolRegistration::External(Arc::new(Counted(effects)))],
        Arc::new(AllowTools::new(["counted"])),
    )
    .unwrap()
}
#[tokio::test]
async fn batch_sizes_do_not_use_the_legacy_call_count_cap() {
    for count in [6, 8, 16] {
        let effects = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(vec![]));
        let session = Session::builder(
            Model {
                count,
                duplicate: false,
                reject_first_request: false,
                seen: seen.clone(),
            },
            runtime(effects.clone()),
        )
        .limits(Limits {
            max_tool_calls_per_round: 1,
            ..Limits::default()
        })
        .build()
        .unwrap();
        assert_eq!(session.submit("run batch").await.unwrap().content, "answer");
        assert_eq!(effects.load(Ordering::SeqCst), count);
        assert_eq!(seen.lock().unwrap().len(), 2);
        session.close().await.unwrap();
    }
}
#[tokio::test]
async fn provider_request_refusal_has_no_effects_and_manual_retry_reuses_prepared_request() {
    for count in [6, 8, 16] {
        let effects = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(vec![]));
        let journal = Arc::new(MemoryJournal::new());
        let session = Session::builder(
            Model {
                count,
                duplicate: false,
                reject_first_request: true,
                seen: seen.clone(),
            },
            runtime(effects.clone()),
        )
        .limits(Limits {
            max_context_bytes: 1024 * 1024,
            max_tool_output_bytes: 64 * 1024,
            ..Limits::default()
        })
        .journal_arc(journal.clone())
        .build()
        .unwrap();
        let Error::Limit(limit) = session.submit("reject before effects").await.unwrap_err() else {
            panic!("expected typed Provider request rejection")
        };
        assert_eq!(limit.kind, LimitKind::ProviderRequest);
        assert!(limit.is_pre_effect());
        assert_eq!(limit.calls, None);
        assert_eq!(limit.required_bytes, Some(1001));
        assert_eq!(limit.budget_bytes, Some(1000));
        assert_eq!(effects.load(Ordering::SeqCst), 0);
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(session.execution_snapshots().is_empty());
        assert!(session.retry_ready());
        let saved = journal.latest().unwrap();
        assert!(saved.continuation.as_ref().unwrap().request_prepared);
        assert!(
            !serde_json::to_string(&saved.context)
                .unwrap()
                .contains("call-0")
        );
        let mut stream = session.retry_stream().await.unwrap();
        while let Some(event) = stream.recv().await {
            event.unwrap();
        }
        {
            let requests = seen.lock().unwrap();
            assert_eq!(requests[0], requests[1]);
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0);
        assert!(!session.retry_ready());
        assert!(session.submit("still usable").await.is_ok());
        session.close().await.unwrap();
    }
}

#[tokio::test]
async fn invalid_oversized_response_remains_protocol_failure_before_admission_and_can_retry() {
    let effects = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(vec![]));
    let journal = Arc::new(MemoryJournal::new());
    let session = Session::builder(
        Model {
            count: 17,
            duplicate: true,
            reject_first_request: false,
            seen: seen.clone(),
        },
        runtime(effects.clone()),
    )
    .journal_arc(journal.clone())
    .build()
    .unwrap();
    assert!(matches!(
        session.submit("reject invalid batch").await,
        Err(Error::Protocol(_))
    ));
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(session.execution_snapshots().is_empty());
    assert!(session.retry_ready());
    let saved = journal.latest().unwrap();
    assert!(saved.continuation.as_ref().unwrap().request_prepared);
    let boundary = serde_json::to_value(session.context_snapshot().unwrap()).unwrap();
    assert_eq!(boundary, serde_json::to_value(&saved.context).unwrap());
    assert!(!boundary.to_string().contains("duplicate"));
    assert_eq!(session.resume().await.unwrap().content, "answer");
    {
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
    }
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    assert!(session.execution_snapshots().is_empty());
    assert!(!session.retry_ready());
    assert!(session.submit("still usable").await.is_ok());
    session.close().await.unwrap();
}

struct FailingCounted(Arc<AtomicUsize>);
#[async_trait::async_trait]
impl Tool for FailingCounted {
    fn definition(&self) -> ToolDefinition {
        Counted(self.0.clone()).definition()
    }
    async fn execute(&self, _: Value, _: ToolContext) -> Result<ToolOutput, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::failed(
            "content with \"escaped bytes\"\n".repeat(100_000),
            microcrab_session::runtime::execution::ToolFailure::failed(
                "fixture",
                "complete failure",
            ),
        ))
    }
}
#[tokio::test]
async fn large_final_failure_is_retained_and_reopens_under_legacy_caps() {
    let effects = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let runtime = Runtime::new(
        vec![ToolRegistration::External(Arc::new(FailingCounted(
            effects.clone(),
        )))],
        Arc::new(AllowTools::new(["counted"])),
    )
    .unwrap();
    let journal = Arc::new(MemoryJournal::new());
    let session = Session::builder(
        Model {
            count: 1,
            duplicate: false,
            reject_first_request: false,
            seen: seen.clone(),
        },
        runtime,
    )
    .limits(Limits {
        max_context_bytes: 64 * 1024,
        max_tool_output_bytes: 1,
        ..Limits::default()
    })
    .journal_arc(journal.clone())
    .build()
    .unwrap();
    assert_eq!(
        session.submit("run failing tool").await.unwrap().content,
        "answer"
    );
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    assert!(!session.is_faulted());
    assert!(!session.retry_ready());
    let recover = journal.latest().unwrap();
    recover.validate().unwrap();
    let reopened = microcrab_session::context::Context::from_snapshot(recover.context).unwrap();
    let result = reopened
        .items()
        .iter()
        .find_map(|item| match item {
            microcrab_session::context::ContentItem::Tool {
                call_id, content, ..
            } if call_id == "call-0" => Some(content),
            _ => None,
        })
        .unwrap();
    {
        let requests = seen.lock().unwrap();
        let sent = requests[1]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["Tool"]["call_id"] == "call-0")
            .unwrap();
        assert_eq!(sent["Tool"]["content"], *result);
    }
    let body: Value = serde_json::from_str(result).unwrap();
    assert_eq!(body["failure"]["code"], "fixture");
    assert_eq!(
        body["content"],
        "content with \"escaped bytes\"\n".repeat(100_000)
    );
    assert_eq!(recover.state.executions[0].result.as_deref(), body["content"].as_str());
    assert!(recover.state.executions[0].invocation_result.as_deref() == Some(result.as_str()));
    assert_eq!(session.execution_snapshots()[0].result_available, Some(true));
    session.close().await.unwrap();
}
