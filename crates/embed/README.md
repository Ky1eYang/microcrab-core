# microcrab-embed

Narrow, FFI-ready embedding layer for MicroCrab (`microcrab-core`). Designed as the single Rust
integration boundary for Python (`PyO3` / `maturin`), TypeScript (`napi-rs`), and native embedders.

## Design Invariants

- **Zero borrowed lifetimes (`'a`) or `wasmtime` types** cross the public API.
- **Owned-DTO async bridges** (`BoxFuture<T>` and `BoxStream<T>`) keep all `'static` callbacks safe
  across GIL and JS event-loop boundaries:
  - [`EmbedAuditor`] — bounded nonblocking `on_audit` observation + async `intervene` rewriting.
  - [`EmbedLogSink`] — Rust-side `tracing` pre-filtering + bounded queue delivery.
  - [`EmbedPermissionReviewer`] — cooperative `Ask` review with cancellation propagation.
  - [`EmbedExternalTool`] — host-language tool execution with structured JSON outputs/errors.
  - [`EmbedModelClient`] — optional custom streaming model provider client.

## Quick Start

```rust,no_run
use microcrab_embed::{
    EmbedAuditor, EmbedAuditorConfig, EmbedEngine, EmbedError, EmbedEvent, EmbedExternalTool,
    EmbedLogFilter, EmbedLogRecord, EmbedLogSink, EmbedModelClient, EmbedModelRequest,
    EmbedModelSource, EmbedPermissionReviewer, EmbedSessionConfig, EmbedStorageConfig,
    EmbedToolCall, EmbedToolOutput, EngineConfig, ModelEvent, PermissionDecision,
    PermissionReviewRequest, ToolDefinition, Usage,
};
use microcrab_embed::{Action, CancellationToken, Matcher, Permission, PermissionConfig};
use serde_json::json;
use std::sync::Arc;

struct PrintAudit;
impl EmbedAuditor for PrintAudit {
    fn on_audit(
        &self,
        record: microcrab_embed::AuditRecord,
    ) -> microcrab_embed::BoxFuture<Result<(), microcrab_embed::AuditorError>> {
        Box::pin(async move {
            println!("audit #{}: {:?}", record.sequence, record.event);
            Ok(())
        })
    }
}

struct PrintLogs;
impl EmbedLogSink for PrintLogs {
    fn on_log(&self, record: EmbedLogRecord) -> microcrab_embed::BoxFuture<()> {
        Box::pin(async move {
            println!("[{:?}] {}: {}", record.level, record.target, record.message);
        })
    }
}

struct AllowReviewer;
impl EmbedPermissionReviewer for AllowReviewer {
    fn review(
        &self,
        req: PermissionReviewRequest,
        _cancel: CancellationToken,
    ) -> microcrab_embed::BoxFuture<Result<PermissionDecision, EmbedError>> {
        Box::pin(async move {
            Ok(PermissionDecision::Allow {
                reason: Some(format!("approved {}", req.tool)),
            })
        })
    }
}

struct EchoTool;
impl EmbedExternalTool for EchoTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "echo".into(),
            description: "Echo message".into(),
            parameters: json!({"type": "object", "properties": {"msg": {"type": "string"}}}),
            attachment_types: Vec::new(),
        }
    }

    fn execute(
        &self,
        call: EmbedToolCall,
        _cancel: CancellationToken,
    ) -> microcrab_embed::BoxFuture<Result<EmbedToolOutput, EmbedError>> {
        Box::pin(async move { Ok(EmbedToolOutput::text(call.arguments.to_string())) })
    }
}

struct StubModel;
impl EmbedModelClient for StubModel {
    fn stream(
        &self,
        _request: EmbedModelRequest,
        _cancel: CancellationToken,
    ) -> microcrab_embed::BoxFuture<
        Result<microcrab_embed::BoxStream<Result<ModelEvent, EmbedError>>, EmbedError>,
    > {
        Box::pin(async move {
            let events = vec![
                Ok(ModelEvent::TextDelta {
                    text: "Ready.".into(),
                }),
                Ok(ModelEvent::Finished {
                    usage: Usage::default(),
                }),
            ];
            Ok(Box::pin(futures_util::stream::iter(events)) as _)
        })
    }
}

fn main() -> Result<(), EmbedError> {
    let engine = EmbedEngine::new(EngineConfig {
        log_filter: Some(EmbedLogFilter::default()),
        log_sink: Some(Arc::new(PrintLogs)),
        default_storage: EmbedStorageConfig::Memory,
        ..EngineConfig::default()
    })?;

    let handle = engine.runtime_handle();
    handle.block_on(async {
        let mut cfg = EmbedSessionConfig::new(
            std::env::temp_dir(),
            EmbedModelSource::Custom(Arc::new(StubModel)),
        );
        cfg.auditor = Some(Arc::new(PrintAudit));
        cfg.auditor_config = EmbedAuditorConfig { queue_capacity: 64 };
        cfg.permission_reviewer = Some(Arc::new(AllowReviewer));
        cfg.external_tools = vec![Arc::new(EchoTool)];
        cfg.permissions = PermissionConfig {
            overrides: vec![Permission {
                agent: None,
                mode: None,
                tool: Some(Matcher::Exact("echo".into())),
                args: Vec::new(),
                action: Action::Ask,
            }],
            ..PermissionConfig::default()
        };

        let session = engine.open_session(cfg).await?;
        session.start().await?;
        let mut turn = session.submit_text("Hi!".into()).await?;
        while let Some(event) = turn.next().await {
            if let EmbedEvent::Finished { outcome } = event? {
                println!("finished: {:?}", outcome.stop_reason);
            }
        }
        session.close().await?;
        engine.shutdown().await?;
        Ok(())
    })
}
```
