//! Rust-filtered, bounded-channel `tracing` log bridge for Python/TS loggers.

use crate::error::EmbedError;
use crate::types::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::oneshot;
use tracing::field::{Field, Visit};
use tracing::{Dispatch, Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Registry;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

/// Log severity level matching `tracing::Level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbedLogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl EmbedLogLevel {
    fn from_tracing(level: Level) -> Self {
        match level {
            Level::ERROR => Self::Error,
            Level::WARN => Self::Warn,
            Level::INFO => Self::Info,
            Level::DEBUG => Self::Debug,
            Level::TRACE => Self::Trace,
        }
    }
}

/// Rust-side pre-filtering configuration so hot-path traces are dropped before FFI crossings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbedLogFilter {
    pub max_level: EmbedLogLevel,
    #[serde(default)]
    pub target_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_filter: Option<String>,
    pub queue_capacity: usize,
}

impl Default for EmbedLogFilter {
    fn default() -> Self {
        Self {
            max_level: EmbedLogLevel::Info,
            target_prefixes: Vec::new(),
            env_filter: None,
            queue_capacity: 1024,
        }
    }
}

/// Owned structured log event delivered asynchronously to [`EmbedLogSink`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedLogRecord {
    pub timestamp_unix_ms: u64,
    pub level: EmbedLogLevel,
    pub target: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
}

/// Object-safe `'static` async log sink implemented by Python/TypeScript/Rust embedders.
pub trait EmbedLogSink: Send + Sync + 'static {
    fn on_log(&self, record: EmbedLogRecord) -> BoxFuture<()>;
}

enum LogCmd {
    Record(EmbedLogRecord),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

struct BridgeState {
    filter: EmbedLogFilter,
    sender: mpsc::Sender<LogCmd>,
    dropped_count: AtomicU64,
    worker_closed: Mutex<bool>,
}

/// Asynchronous, bounded-queue bridge from `tracing` events to an [`EmbedLogSink`].
#[derive(Clone)]
pub struct EmbedLogBridge {
    state: Arc<BridgeState>,
}

impl EmbedLogBridge {
    /// Start the log bridge worker task on `handle`.
    pub fn new(
        filter: EmbedLogFilter,
        sink: Arc<dyn EmbedLogSink>,
        handle: tokio::runtime::Handle,
    ) -> Result<Self, EmbedError> {
        if let Some(expr) = &filter.env_filter {
            EnvFilter::try_new(expr)
                .map_err(|err| EmbedError::Config(format!("invalid env_filter: {err}")))?;
        }
        let capacity = filter.queue_capacity.max(1);
        let (tx, mut rx) = mpsc::channel::<LogCmd>(capacity);

        handle.spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    LogCmd::Record(record) => {
                        sink.on_log(record).await;
                    }
                    LogCmd::Flush(reply) => {
                        let _ = reply.send(());
                    }
                    LogCmd::Shutdown(reply) => {
                        let _ = reply.send(());
                        break;
                    }
                }
            }
        });

        Ok(Self {
            state: Arc::new(BridgeState {
                filter,
                sender: tx,
                dropped_count: AtomicU64::new(0),
                worker_closed: Mutex::new(false),
            }),
        })
    }

    /// Construct a composable `tracing_subscriber::Layer` with no public lifetime parameters.
    pub fn layer(&self) -> EmbedLogLayer {
        EmbedLogLayer {
            state: Arc::clone(&self.state),
        }
    }

    /// Build a `tracing::Dispatch` combining optional `env_filter` with this bridge's layer.
    pub fn dispatch(&self) -> Result<Dispatch, EmbedError> {
        let env = match &self.state.filter.env_filter {
            Some(expr) => Some(
                EnvFilter::try_new(expr)
                    .map_err(|err| EmbedError::Config(format!("invalid env_filter: {err}")))?,
            ),
            None => None,
        };
        let subscriber = Registry::default().with(env).with(self.layer());
        Ok(Dispatch::new(subscriber))
    }

    /// Install this bridge as the process-wide `tracing` global default subscriber.
    pub fn install_global(&self) -> Result<(), EmbedError> {
        let dispatch = self.dispatch()?;
        tracing::dispatcher::set_global_default(dispatch)
            .map_err(|err| EmbedError::Config(format!("failed to install global logger: {err}")))
    }

    /// Count of log events dropped due to queue saturation or shutdown.
    pub fn dropped_count(&self) -> u64 {
        self.state.dropped_count.load(Ordering::Acquire)
    }

    /// Flush all log events already queued prior to this call.
    pub async fn flush(&self) -> Result<(), EmbedError> {
        if *self
            .state
            .worker_closed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        if self.state.sender.send(LogCmd::Flush(tx)).await.is_err() {
            return Err(EmbedError::Runtime("log bridge worker stopped".into()));
        }
        rx.await
            .map_err(|_| EmbedError::Runtime("log bridge dropped flush ack".into()))
    }

    /// Drain queued events and terminate the log worker cleanly.
    pub async fn shutdown(&self) -> Result<(), EmbedError> {
        {
            let mut closed = self
                .state
                .worker_closed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *closed {
                return Ok(());
            }
            *closed = true;
        }
        let (tx, rx) = oneshot::channel();
        if self.state.sender.send(LogCmd::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
        Ok(())
    }
}

/// `tracing_subscriber::Layer` feeding filtered log records into an [`EmbedLogBridge`].
#[derive(Clone)]
pub struct EmbedLogLayer {
    state: Arc<BridgeState>,
}

impl EmbedLogLayer {
    fn accepts(&self, level: Level, target: &str) -> bool {
        let mapped = EmbedLogLevel::from_tracing(level);
        if mapped > self.state.filter.max_level {
            return false;
        }
        if self.state.filter.target_prefixes.is_empty() {
            return true;
        }
        self.state
            .filter
            .target_prefixes
            .iter()
            .any(|prefix| target.starts_with(prefix))
    }
}

impl<S> Layer<S> for EmbedLogLayer
where
    S: Subscriber + for<'span> LookupSpan<'span>,
{
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        self.accepts(*metadata.level(), metadata.target())
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        if !self.accepts(*metadata.level(), metadata.target()) {
            return;
        }
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let message = visitor.message.unwrap_or_default();
        let timestamp_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let record = EmbedLogRecord {
            timestamp_unix_ms,
            level: EmbedLogLevel::from_tracing(*metadata.level()),
            target: metadata.target().to_owned(),
            message,
            fields: visitor.fields,
        };
        match self.state.sender.try_send(LogCmd::Record(record)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                self.state.dropped_count.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

#[derive(Default)]
struct FieldVisitor {
    message: Option<String>,
    fields: BTreeMap<String, Value>,
}

impl Visit for FieldVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.fields.insert(
            field.name().to_owned(),
            serde_json::Number::from_f64(value)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        );
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields
                .insert(field.name().to_owned(), Value::String(value.to_owned()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let rendered = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(rendered);
        } else {
            self.fields
                .insert(field.name().to_owned(), Value::String(rendered));
        }
    }
}
