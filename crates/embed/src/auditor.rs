//! Nonblocking audit observation and owned-context intervention bridge.

use crate::types::{
    AuditBody, AuditRecord, AuditorError, BoxFuture, HookPayload, Injection, Moment,
};
use microcrab_auditor::{Auditor, ChannelAuditor, HookContext};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::oneshot;

/// Configuration for [`EmbedAuditorBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbedAuditorConfig {
    /// Bounded async queue capacity between synchronous `publish` calls and `on_audit`.
    pub queue_capacity: usize,
}

impl Default for EmbedAuditorConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 1024,
        }
    }
}

/// Owned snapshot of `HookContext` passed into [`EmbedAuditor::intervene`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedHookContext {
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_bytes: Option<usize>,
    pub payload: HookPayload,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub variables: BTreeMap<String, Value>,
}

/// Object-safe, `'static` auditor trait designed for Python/TypeScript/FFI callbacks.
///
/// `on_audit` receives records asynchronously from a bounded channel so synchronous runtime paths
/// never block on host-language runtimes or slow sinks.
pub trait EmbedAuditor: Send + Sync + 'static {
    fn is_enabled(&self) -> bool {
        true
    }

    /// Optional variable keys copied into [`EmbedHookContext::variables`] before `intervene`.
    fn watched_variables(&self) -> Vec<String> {
        Vec::new()
    }

    fn on_audit(&self, record: AuditRecord) -> BoxFuture<Result<(), AuditorError>>;

    fn intervene(
        &self,
        _moment: Moment,
        _context: EmbedHookContext,
    ) -> BoxFuture<Result<Injection, AuditorError>> {
        Box::pin(async { Ok(Injection::default()) })
    }

    fn flush(&self) -> BoxFuture<Result<(), AuditorError>> {
        Box::pin(async { Ok(()) })
    }
}

enum AuditCmd {
    Record(Box<AuditRecord>),
    Flush(oneshot::Sender<Result<(), AuditorError>>),
    Close(oneshot::Sender<Result<(), AuditorError>>),
}

struct ProducerSlot {
    channel: ChannelAuditor,
    rx: mpsc::UnboundedReceiver<AuditRecord>,
}

/// Bridges Core's `Auditor` trait to a bounded async [`EmbedAuditor`] worker task.
pub struct EmbedAuditorBridge {
    inner: Arc<dyn EmbedAuditor>,
    producer: Mutex<ProducerSlot>,
    sender: mpsc::Sender<AuditCmd>,
    sticky_error: Arc<Mutex<Option<AuditorError>>>,
    dropped_count: AtomicU64,
    closing: AtomicBool,
    settled: AtomicBool,
}

impl EmbedAuditorBridge {
    /// Construct a bounded async bridge running on `handle`.
    pub fn new(
        inner: Arc<dyn EmbedAuditor>,
        config: EmbedAuditorConfig,
        handle: tokio::runtime::Handle,
    ) -> Arc<Self> {
        let capacity = config.queue_capacity.max(1);
        let (unbounded_tx, unbounded_rx) = mpsc::unbounded_channel();
        let (bounded_tx, mut bounded_rx) = mpsc::channel::<AuditCmd>(capacity);
        let sticky_error = Arc::new(Mutex::new(None));

        let worker_inner = Arc::clone(&inner);
        let worker_error = Arc::clone(&sticky_error);
        handle.spawn(async move {
            while let Some(cmd) = bounded_rx.recv().await {
                match cmd {
                    AuditCmd::Record(record) => {
                        if let Err(err) = worker_inner.on_audit(*record).await {
                            latch_error(&worker_error, err);
                        }
                    }
                    AuditCmd::Flush(reply) => {
                        let flush_res = worker_inner.flush().await;
                        if let Err(err) = flush_res {
                            latch_error(&worker_error, err);
                        }
                        let result = take_sticky_or_ok(&worker_error);
                        let _ = reply.send(result);
                    }
                    AuditCmd::Close(reply) => {
                        let flush_res = worker_inner.flush().await;
                        if let Err(err) = flush_res {
                            latch_error(&worker_error, err);
                        }
                        let result = take_sticky_or_ok(&worker_error);
                        let _ = reply.send(result);
                        break;
                    }
                }
            }
        });

        Arc::new(Self {
            inner,
            producer: Mutex::new(ProducerSlot {
                channel: ChannelAuditor::from_sender(unbounded_tx),
                rx: unbounded_rx,
            }),
            sender: bounded_tx,
            sticky_error,
            dropped_count: AtomicU64::new(0),
            closing: AtomicBool::new(false),
            settled: AtomicBool::new(false),
        })
    }

    /// Number of published audit records dropped because the bounded queue filled or closed.
    pub fn dropped_count(&self) -> u64 {
        self.dropped_count.load(Ordering::Acquire)
    }

    async fn flush_internal(&self, terminal: bool) -> Result<(), AuditorError> {
        if let Some(err) = self.current_error()
            && terminal
            && self.settled.load(Ordering::Acquire)
        {
            return Err(err);
        }

        let (tx, rx) = oneshot::channel();
        let cmd = if terminal {
            AuditCmd::Close(tx)
        } else {
            AuditCmd::Flush(tx)
        };
        if self.sender.send(cmd).await.is_err() {
            return Err(self
                .current_error()
                .unwrap_or_else(|| AuditorError("audit worker terminated before flush".into())));
        }
        rx.await.unwrap_or_else(|_| {
            Err(self
                .current_error()
                .unwrap_or_else(|| AuditorError("audit worker dropped flush reply".into())))
        })
    }

    fn current_error(&self) -> Option<AuditorError> {
        self.sticky_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn latch_error(slot: &Mutex<Option<AuditorError>>, err: AuditorError) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(err);
    }
}

fn take_sticky_or_ok(slot: &Mutex<Option<AuditorError>>) -> Result<(), AuditorError> {
    let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(err) => Err(err.clone()),
        None => Ok(()),
    }
}

impl Auditor for EmbedAuditorBridge {
    fn is_enabled(&self) -> bool {
        !self.closing.load(Ordering::Acquire) && self.inner.is_enabled()
    }

    fn publish(&self, moment: Moment, body: AuditBody) {
        if self.closing.load(Ordering::Acquire) {
            return;
        }
        let record = {
            let mut slot = self.producer.lock().unwrap_or_else(|e| e.into_inner());
            slot.channel.publish(moment, body);
            slot.rx.try_recv().ok()
        };
        let Some(record) = record else {
            return;
        };
        match self.sender.try_send(AuditCmd::Record(Box::new(record))) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                let dropped = self.dropped_count.fetch_add(1, Ordering::AcqRel) + 1;
                latch_error(
                    &self.sticky_error,
                    AuditorError(format!(
                        "audit queue overflow: dropped {dropped} audit record(s)"
                    )),
                );
            }
            Err(TrySendError::Closed(_)) => {
                let dropped = self.dropped_count.fetch_add(1, Ordering::AcqRel) + 1;
                latch_error(
                    &self.sticky_error,
                    AuditorError(format!(
                        "audit worker closed: dropped {dropped} audit record(s)"
                    )),
                );
            }
        }
    }

    fn intervene<'a>(
        &'a self,
        moment: Moment,
        context: HookContext<'a>,
    ) -> microcrab_auditor::BoxFuture<'a, Result<Injection, AuditorError>> {
        let mut variables = BTreeMap::new();
        for key in self.inner.watched_variables() {
            if let Some(value) = context
                .variables
                .get_all(&key)
                .or_else(|| context.variables.get(&key))
            {
                variables.insert(key, value);
            }
        }
        let owned = EmbedHookContext {
            epoch: context.epoch,
            subagent: context.subagent,
            turn: context.turn,
            round: context.round,
            call_id: context.call_id,
            request_body: context.request_body.map(str::to_owned),
            max_request_bytes: context.max_request_bytes,
            payload: context.payload,
            variables,
        };
        self.inner.intervene(moment, owned)
    }

    fn flush(&self) -> microcrab_auditor::BoxFuture<'_, Result<(), AuditorError>> {
        Box::pin(async move { self.flush_internal(false).await })
    }

    fn settle_terminal(&self) -> microcrab_auditor::BoxFuture<'_, Result<(), AuditorError>> {
        Box::pin(async move {
            self.closing.store(true, Ordering::Release);
            let first = !self.settled.swap(true, Ordering::AcqRel);
            if first {
                self.flush_internal(true).await
            } else {
                take_sticky_or_ok(&self.sticky_error)
            }
        })
    }
}
